package server //nolint:testpackage // the tests use the unexported connection wrapper, like the sibling tests

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require" //nolint:depguard // every test in the package uses testify
)

const (
	smtpEHLO  = "EHLO c\r\n"
	smtpMailA = "MAIL FROM:<a@a.com>\r\n"
	smtpMailB = "MAIL FROM:<b@b.com>\r\n"
	// smtpRcptU and smtpRcptV are the recipients of two interactions: the labels
	// aby and cdz are a correlation id and a nonce.
	smtpRcptU = "RCPT TO:<u@aby.example.com>\r\n"
	smtpRcptV = "RCPT TO:<v@cdz.example.com>\r\n"
	smtpIDU   = "aby"
	smtpIDV   = "cdz"
	// smtpBody has a line that looks like a command.
	smtpBody = "Subject: x\r\n\r\nRCPT TO:<evil@abz.example.com>\r\n"
)

// smtpTestClient writes raw SMTP and reads replies, so a test can pipeline
// anything.
type smtpTestClient struct {
	t    *testing.T
	conn net.Conn
	br   *bufio.Reader
}

func dialSMTP(t *testing.T, addr string) *smtpTestClient {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)

	var dialer net.Dialer

	conn, err := dialer.DialContext(ctx, "tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	client := &smtpTestClient{t: t, conn: conn, br: bufio.NewReader(conn)}
	require.Equal(t, "220", client.reply())

	return client
}

// reply returns the code of the next complete reply.
func (c *smtpTestClient) reply() string {
	c.t.Helper()

	for {
		line, err := c.br.ReadString('\n')
		require.NoError(c.t, err)

		if line[3] == ' ' {
			return line[:3]
		}
	}
}

// send writes raw in one write and expects one reply per code, in order.
func (c *smtpTestClient) send(raw string, codes ...string) {
	c.t.Helper()

	_, err := fmt.Fprint(c.conn, raw)
	require.NoError(c.t, err)

	for _, code := range codes {
		require.Equal(c.t, code, c.reply(), "reply to %q", raw)
	}
}

func smtpBdat(chunk string, last bool) string {
	if last {
		return fmt.Sprintf("BDAT %d LAST\r\n%s", len(chunk), chunk)
	}

	return fmt.Sprintf("BDAT %d\r\n%s", len(chunk), chunk)
}

// pipelined runs steps against a server and checks the transcript of each
// interaction, by unique id.
func pipelined(t *testing.T, steps func(c *smtpTestClient), want map[string]string) {
	t.Helper()

	store, addr := startTranscriptSMTP(t, false)
	steps(dialSMTP(t, addr))

	require.Len(t, store.items, len(want))

	for id, transcript := range want {
		require.Equal(t, transcript, transcriptOf(t, store, id), id)
	}
}

// A client may send the commands of the next message behind the end of the
// current one, in the same write. Each interaction must keep the commands of
// its own message.
func TestSMTPTranscriptPipelinedData(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+"DATA\r\n", "250", "250", "354")
		c.send(smtpBody+".\r\n"+smtpMailB+smtpRcptV+"DATA\r\n", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "DATA\r\n.\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "DATA\r\n.\r\n",
	})
}

func TestSMTPTranscriptPipelinedDataThreeMessages(t *testing.T) {
	t.Parallel()

	const rcptW = "RCPT TO:<w@abn.example.com>\r\n"

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+"DATA\r\n", "250", "250", "354")
		c.send(smtpBody+".\r\n"+smtpMailB+smtpRcptV+"DATA\r\n", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n"+smtpMailA+rcptW+"DATA\r\n", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "DATA\r\n.\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "DATA\r\n.\r\n",
		"abn":   smtpMailA + rcptW + "DATA\r\n.\r\n",
	})
}

func TestSMTPTranscriptPipelinedBdat(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+smtpBdat(smtpBody, true)+smtpMailB+smtpRcptV+smtpBdat(smtpBody, true),
			"250", "250", "250", "250", "250", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "BDAT 46 LAST\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "BDAT 46 LAST\r\n",
	})
}

// go-smtp accepts extra spaces in BDAT and refuses other forms with 501, after
// which no chunk follows. The recorder must agree with it on both, or it takes
// commands for a chunk, or a chunk for commands.
func TestSMTPTranscriptBdatForms(t *testing.T) {
	t.Parallel()

	const spaced = "BDAT  46  last \r\n"

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+spaced+smtpBody+smtpMailB+smtpRcptV+smtpBdat(smtpBody, true),
			"250", "250", "250", "250", "250", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + spaced,
		smtpIDV: smtpMailB + smtpRcptV + "BDAT 46 LAST\r\n",
	})

	for _, refused := range []string{
		"BDAT\r\n",
		"BDAT +46 LAST\r\n",
		"BDAT -1 LAST\r\n",
		"BDAT 4294967296 LAST\r\n",
		"BDAT 46 FIRST\r\n",
		"BDAT 46 LAST X\r\n",
	} {
		pipelined(t, func(c *smtpTestClient) {
			c.send(smtpEHLO, "250")
			c.send(smtpMailA+refused+smtpRcptU+smtpBdat(smtpBody, true), "250", "501", "250", "250")
		}, map[string]string{
			smtpIDU: smtpEHLO + smtpMailA + refused + smtpRcptU + "BDAT 46 LAST\r\n",
		})
	}
}

func TestSMTPTranscriptPipelinedBdatChunks(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+smtpBdat(smtpBody, false)+smtpBdat("rest", true)+
			smtpMailB+smtpRcptV+smtpBdat(smtpBody, false)+smtpBdat("rest", false)+smtpBdat("", true),
			"250", "250", "250", "250", "250", "250", "250", "250", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "BDAT 46\r\nBDAT 4 LAST\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "BDAT 46\r\nBDAT 4\r\nBDAT 0 LAST\r\n",
	})
}

func TestSMTPTranscriptPipelinedDataThenBdat(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+"DATA\r\n", "250", "250", "354")
		c.send(smtpBody+".\r\n"+smtpMailB+smtpRcptV+smtpBdat(smtpBody, true), "250", "250", "250", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "DATA\r\n.\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "BDAT 46 LAST\r\n",
	})
}

func TestSMTPTranscriptPipelinedBdatThenData(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+smtpBdat(smtpBody, true)+
			smtpMailB+smtpRcptV+"DATA\r\n", "250", "250", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "BDAT 46 LAST\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "DATA\r\n.\r\n",
	})
}

// The RSET after a message belongs to the next one.
func TestSMTPTranscriptPipelinedRset(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+"DATA\r\n", "250", "250", "354")
		c.send(smtpBody+".\r\nRSET\r\n"+smtpMailB+smtpRcptV+"DATA\r\n", "250", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + "DATA\r\n.\r\n",
		smtpIDV: "RSET\r\n" + smtpMailB + smtpRcptV + "DATA\r\n.\r\n",
	})
}

// A DATA that go-smtp refuses starts no message body, so it stays with the
// message that follows it.
func TestSMTPTranscriptPipelinedRefusedData(t *testing.T) {
	t.Parallel()

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send("DATA\r\n"+smtpMailA+smtpRcptU+"DATA\r\n", "502", "250", "250", "354")
		c.send(smtpBody+".\r\nDATA\r\n"+smtpMailB+smtpRcptV+"DATA\r\n", "250", "502", "250", "250", "354")
		c.send(smtpBody+".\r\n", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + "DATA\r\n" + smtpMailA + smtpRcptU + "DATA\r\n.\r\n",
		smtpIDV: "DATA\r\n" + smtpMailB + smtpRcptV + "DATA\r\n.\r\n",
	})
}

func TestSMTPTranscriptPipelinedSeveralRecipients(t *testing.T) {
	t.Parallel()

	const (
		rcptW = "RCPT TO:<w@abn.example.com>\r\n"
		rcptX = "RCPT TO:<x@cdr.example.com>\r\n"
	)

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send(smtpMailA+smtpRcptU+smtpRcptV+"DATA\r\n", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n"+smtpMailB+rcptW+rcptX+"DATA\r\n", "250", "250", "250", "250", "354")
		c.send(smtpBody+".\r\n", "250")
	}, map[string]string{
		smtpIDU: smtpEHLO + smtpMailA + smtpRcptU + smtpRcptV + "DATA\r\n.\r\n",
		smtpIDV: smtpEHLO + smtpMailA + smtpRcptU + smtpRcptV + "DATA\r\n.\r\n",
		"abn":   smtpMailB + rcptW + rcptX + "DATA\r\n.\r\n",
		"cdr":   smtpMailB + rcptW + rcptX + "DATA\r\n.\r\n",
	})
}

// The commands before the first message belong to it.
func TestSMTPTranscriptCommandsBeforeTheFirstMessage(t *testing.T) {
	t.Parallel()

	const before = smtpEHLO + "AUTH PLAIN AHVzZXIAcGFzcw==\r\nSTARTTLS\r\nNOOP\r\n"

	pipelined(t, func(c *smtpTestClient) {
		c.send(smtpEHLO, "250")
		c.send("AUTH PLAIN AHVzZXIAcGFzcw==\r\nSTARTTLS\r\nNOOP\r\n", "235", "502", "250")
		c.send(smtpMailA+smtpRcptU+smtpBdat(smtpBody, true)+smtpMailB+smtpRcptV+smtpBdat(smtpBody, true),
			"250", "250", "250", "250", "250", "250")
	}, map[string]string{
		smtpIDU: before + smtpMailA + smtpRcptU + "BDAT 46 LAST\r\n",
		smtpIDV: smtpMailB + smtpRcptV + "BDAT 46 LAST\r\n",
	})
}

// A client that pipelines many messages in one write gets one interaction per
// message.
func TestSMTPTranscriptManyPipelinedMessages(t *testing.T) {
	t.Parallel()

	const messages = 200

	store, addr := startTranscriptSMTP(t, false)
	client := dialSMTP(t, addr)
	client.send(smtpEHLO, "250")

	var batch strings.Builder

	for i := range messages {
		fmt.Fprintf(&batch, "MAIL FROM:<%d@a.com>\r\nRCPT TO:<u@%s.example.com>\r\n%s",
			i, "ab"+string(zbase32Alphabet[i%32]), smtpBdat("x", true))
	}

	client.send(batch.String())

	for range 3 * messages {
		require.Equal(t, "250", client.reply())
	}

	require.Len(t, store.items, messages)

	for index, item := range store.items {
		want := fmt.Sprintf("MAIL FROM:<%d@a.com>\r\nRCPT TO:<u@%s.example.com>\r\nBDAT 1 LAST\r\n", index, item.UniqueID)
		if index == 0 {
			want = smtpEHLO + want
		}

		require.Equal(t, want, item.SMTPTranscript, index)
	}
}

// chunkConn is a connection whose reads return one chunk each.
type chunkConn struct {
	net.Conn

	chunks []string
}

func (c *chunkConn) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}

	copied := copy(p, c.chunks[0])

	c.chunks[0] = c.chunks[0][copied:]
	if c.chunks[0] == "" {
		c.chunks = c.chunks[1:]
	}

	return copied, nil
}

func newChunkTranscriptConn(chunks ...string) *transcriptConn {
	inner := new(chunkConn)
	inner.chunks = chunks

	conn := new(transcriptConn)
	conn.Conn = inner

	return conn
}

// The socket may hold more than one message when the session starts reading
// the first. Read must hand out the bytes up to the end of a message and keep
// the rest back, so that the transcript the session takes is the message's.
func TestSMTPTranscriptReadStopsAtTheEndOfAMessage(t *testing.T) {
	t.Parallel()

	const (
		first  = "MAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nDATA\r\n"
		second = "MAIL FROM:<c@c>\r\nRCPT TO:<d@d>\r\nBDAT 6 LAST\r\nRSET\r\n"
	)

	conn := newChunkTranscriptConn(first, "x\r\n.\r\n"+second+"QUIT\r\n")
	buf := make([]byte, 1<<10)
	read := func() string {
		n, err := conn.Read(buf)
		require.NoError(t, err)

		return string(buf[:n])
	}

	require.Equal(t, first, read())
	conn.replied([]byte("250 ok\r\n250 ok\r\n354 go\r\n"))

	require.Equal(t, "x\r\n.\r\n", read())
	require.Equal(t, first+".\r\n", conn.takeTranscript())

	require.Equal(t, second, read())
	require.Equal(t, "MAIL FROM:<c@c>\r\nRCPT TO:<d@d>\r\nBDAT 6 LAST\r\n", conn.takeTranscript())

	require.Equal(t, "QUIT\r\n", read())
}

// The bytes held back are bounded by one read, however many messages the
// client sent, and the transcript by smtpTranscriptLimit.
func TestSMTPTranscriptReadMemoryIsBounded(t *testing.T) {
	t.Parallel()

	const (
		messages = 5000
		message  = "MAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nBDAT 1 LAST\r\n"
	)

	conn := newChunkTranscriptConn(strings.Repeat(message+"x", messages))
	buf := make([]byte, 4<<10)
	taken := 0

	for {
		_, err := conn.Read(buf)
		if err != nil {
			break
		}

		require.LessOrEqual(t, len(conn.held), len(buf))
		require.LessOrEqual(t, len(conn.transcript()), smtpTranscriptLimit)

		if strings.HasSuffix(conn.transcript(), "LAST\r\n") {
			require.Equal(t, message, conn.takeTranscript())

			taken++
		}
	}

	require.Equal(t, messages, taken)
}
