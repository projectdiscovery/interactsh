package server

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSMTPInteractionKeepsTheCommandsSent(t *testing.T) {
	store, addr := startTranscriptSMTP(t, false)
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "250", smtpCmdCode(t, conn, "EHLO sender.test"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com> BODY=8BITMIME"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<victim@aby.example.com>"))
	require.Equal(t, "354", smtpCmdCode(t, conn, "DATA"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "Subject: test\r\n\r\nbody line\r\n."))

	require.Equal(t, "EHLO sender.test\r\nMAIL FROM:<a@a.com> BODY=8BITMIME\r\nRCPT TO:<victim@aby.example.com>\r\nDATA\r\n.\r\n", transcriptOf(t, store, "aby"))
}

func transcriptOf(t *testing.T, store *recordingStorage, uniqueID string) string {
	t.Helper()
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, item := range store.items {
		if item.UniqueID == uniqueID {
			return item.SMTPTranscript
		}
	}
	t.Fatalf("no interaction for %s", uniqueID)
	return ""
}

// startTranscriptSMTP serves SMTP the way listenAndServe does, on a free port.
func startTranscriptSMTP(t *testing.T, implicitTLS bool) (*recordingStorage, string) {
	t.Helper()
	store := &recordingStorage{Storage: newTestStorage(t)}
	registerTestKey(t, store, "ab")
	registerTestKey(t, store, "cd")
	smtpSrv, err := NewSMTPServer(&Options{
		Domains: []string{"example.com"}, ListenIP: "127.0.0.1", Storage: store,
		CorrelationIdLength: 2, CorrelationIdNonceLength: 1, Stats: &Metrics{},
	})
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	served, l := smtpSrv.smtpServer, ln
	if implicitTLS {
		served, l = smtpSrv.smtpAutoTLSServer, tls.NewListener(ln, selfSignedTLSConfig(t))
	}
	go func() { _ = smtpSrv.serve(served, l) }()
	return store, ln.Addr().String()
}

func TestSMTPTranscriptSkipsMessageBodies(t *testing.T) {
	c := &transcriptConn{}
	send := func(s string) {
		for i := range len(s) {
			c.record([]byte{s[i]})
		}
	}
	send("EHLO a\r\n")
	c.replied([]byte("250 Hello a\r\n"))
	send("DATA\r\n")
	c.replied([]byte("554 5.5.1 No recipients\r\n"))
	send("MAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nDATA\r\n")
	c.replied([]byte("250 ok\r\n"))
	c.replied([]byte("250 ok\r\n"))
	c.replied([]byte("354 Go ahead\r\n"))
	send("Subject: x\r\n\r\nRCPT TO:<not@a.command>\r\n.\r\n")
	send("MAIL FROM:<c@c>\r\nRCPT TO:<d@d>\r\nBDAT 13 LAST\r\nRCPT TO:<x>\r\nRSET\r\n")
	require.Equal(t, "EHLO a\r\nDATA\r\nMAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nDATA\r\n.\r\n"+
		"MAIL FROM:<c@c>\r\nRCPT TO:<d@d>\r\nBDAT 13 LAST\r\nRSET\r\n", c.transcript())
}

func TestSMTPTranscriptIsCapped(t *testing.T) {
	c := &transcriptConn{}
	line := []byte("NOOP " + strings.Repeat("a", 1000) + "\r\n")
	for range 2 * smtpTranscriptLimit / len(line) {
		c.record(line)
	}
	require.LessOrEqual(t, len(c.transcript()), smtpTranscriptLimit)
	require.NotEmpty(t, c.transcript())
}

func TestSMTPTranscriptOverImplicitTLS(t *testing.T) {
	store, addr := startTranscriptSMTP(t, true)
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	br := bufio.NewReader(conn)
	_, err = br.ReadString('\n')
	require.NoError(t, err)
	_, err = fmt.Fprint(conn, "EHLO sender.test\r\n")
	require.NoError(t, err)
	for {
		line, err := br.ReadString('\n')
		require.NoError(t, err)
		require.NotContains(t, line, "STARTTLS", "a session already in TLS must not offer STARTTLS")
		if line[3] == ' ' {
			break
		}
	}
	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<victim@aby.example.com>"))
	require.Equal(t, "354", smtpCmdCode(t, conn, "DATA"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "body\r\n."))

	require.True(t, strings.HasPrefix(transcriptOf(t, store, "aby"), "EHLO sender.test\r\nMAIL FROM:<a@a.com>\r\n"))
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.com"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// go-smtp reads the end of a message larger than MaxBodySize after Data
// returns; its closing "." belongs to that message, not to the next one.
func TestSMTPTranscriptOversizedMessageKeepsItsDot(t *testing.T) {
	store := &recordingStorage{Storage: newTestStorage(t)}
	registerTestKey(t, store, "ab")
	registerTestKey(t, store, "cd")
	smtpSrv, err := NewSMTPServer(&Options{
		Domains: []string{"example.com"}, ListenIP: "127.0.0.1", Storage: store, MaxBodySize: 16,
		CorrelationIdLength: 2, CorrelationIdNonceLength: 1, Stats: &Metrics{},
	})
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = smtpSrv.serve(smtpSrv.smtpServer, ln) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	reply := func() string {
		for {
			line, err := br.ReadString('\n')
			require.NoError(t, err)
			if line[3] == ' ' {
				return line[:3]
			}
		}
	}
	send := func(s string) {
		_, err := fmt.Fprint(conn, s)
		require.NoError(t, err)
	}
	require.Equal(t, "220", reply())
	send("EHLO relay.test\r\n")
	require.Equal(t, "250", reply())
	for i, to := range []string{"first@aby.example.com", "second@cdz.example.com"} {
		send("MAIL FROM:<a@a.com>\r\nRCPT TO:<" + to + ">\r\nDATA\r\n")
		require.Equal(t, "250", reply())
		require.Equal(t, "250", reply())
		require.Equal(t, "354", reply())
		body := "short\r\n"
		if i == 0 {
			body = strings.Repeat("long body line\r\n", 4000)
		}
		send(body + ".\r\n")
		require.Equal(t, "250", reply())
	}

	require.Equal(t, "EHLO relay.test\r\nMAIL FROM:<a@a.com>\r\nRCPT TO:<first@aby.example.com>\r\nDATA\r\n.\r\n", transcriptOf(t, store, "aby"))
	require.Equal(t, "MAIL FROM:<a@a.com>\r\nRCPT TO:<second@cdz.example.com>\r\nDATA\r\n.\r\n", transcriptOf(t, store, "cdz"))
}

// A pipelining client (Postfix by default) sends MAIL, RCPT and DATA at once,
// so the replies to MAIL and RCPT come after DATA was read.
func TestSMTPTranscriptSkipsBodyAfterPipelinedData(t *testing.T) {
	c := &transcriptConn{}
	c.replied([]byte("220 example.com ESMTP Service Ready\r\n"))
	c.record([]byte("EHLO a\r\n"))
	c.replied([]byte("250-Hello a\r\n"))
	c.replied([]byte("250 PIPELINING\r\n"))
	c.record([]byte("MAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nDATA\r\n"))
	c.replied([]byte("250 2.0.0 Roger, accepting mail from <a@a>\r\n"))
	c.replied([]byte("250 2.0.0 I'll make sure <b@b> gets this\r\n"))
	c.replied([]byte("354 Go ahead. End your data with <CR><LF>.<CR><LF>\r\n"))
	c.record([]byte("Subject: secret\r\n\r\nBDAT 9999\r\n.\r\n"))
	c.replied([]byte("250 2.0.0 OK: queued\r\n"))
	c.record([]byte("QUIT\r\n"))
	require.Equal(t, "EHLO a\r\nMAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nDATA\r\n.\r\nQUIT\r\n", c.transcript())
}

// A mail server sends queued messages for different recipients over one
// connection; each interaction gets only the commands of its own message.
func TestSMTPTranscriptIsPerMessage(t *testing.T) {
	store := &recordingStorage{Storage: newTestStorage(t)}
	registerTestKey(t, store, "ab")
	registerTestKey(t, store, "cd")
	srv, err := NewSMTPServer(&Options{
		Domains: []string{"example.com"}, Storage: store,
		CorrelationIdLength: 2, CorrelationIdNonceLength: 1, Stats: &Metrics{},
	})
	require.NoError(t, err)
	c := &transcriptConn{}
	s := &interactshSession{srv: srv, remote: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 25}, transcript: c}
	send := func(from, to string) {
		c.record([]byte("MAIL FROM:<" + from + ">\r\n"))
		c.replied([]byte("250 ok\r\n"))
		c.record([]byte("RCPT TO:<" + to + ">\r\n"))
		c.replied([]byte("250 ok\r\n"))
		c.record([]byte("DATA\r\n"))
		c.replied([]byte("354 go ahead\r\n"))
		c.record([]byte("body\r\n.\r\n"))
		require.NoError(t, s.Mail(from, nil))
		require.NoError(t, s.Rcpt(to, nil))
		require.NoError(t, s.Data(strings.NewReader("body\r\n")))
		c.replied([]byte("250 ok\r\n"))
		s.Reset()
	}
	c.record([]byte("EHLO relay.test\r\n"))
	c.replied([]byte("250 hello\r\n"))
	c.record([]byte("AUTH PLAIN AHVzZXIAcGFzcw==\r\n"))
	c.replied([]byte("235 ok\r\n"))
	send("a@a.com", "first@aby.example.com")
	send("b@b.com", "second@cdz.example.com")

	require.Contains(t, transcriptOf(t, store, "aby"), "AUTH PLAIN AHVzZXIAcGFzcw==\r\nMAIL FROM:<a@a.com>\r\nRCPT TO:<first@aby.example.com>")
	require.Equal(t, "MAIL FROM:<b@b.com>\r\nRCPT TO:<second@cdz.example.com>\r\nDATA\r\n.\r\n", transcriptOf(t, store, "cdz"))
}

// Over a real connection: a pipelined batch, then a second message for another
// recipient on the same connection.
func TestSMTPTranscriptPipelinedMessagesOnOneConnection(t *testing.T) {
	store, addr := startTranscriptSMTP(t, false)
	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	reply := func() string {
		for {
			line, err := br.ReadString('\n')
			require.NoError(t, err)
			if line[3] == ' ' {
				return line[:3]
			}
		}
	}
	send := func(s string) {
		_, err := fmt.Fprint(conn, s)
		require.NoError(t, err)
	}
	require.Equal(t, "220", reply())
	send("EHLO relay.test\r\n")
	require.Equal(t, "250", reply())
	for _, to := range []string{"first@aby.example.com", "second@cdz.example.com"} {
		send("MAIL FROM:<a@a.com>\r\nRCPT TO:<" + to + ">\r\nDATA\r\n")
		require.Equal(t, "250", reply())
		require.Equal(t, "250", reply())
		require.Equal(t, "354", reply())
		send("Subject: secret\r\n\r\nbody line\r\n.\r\n")
		require.Equal(t, "250", reply())
	}

	require.Equal(t, "EHLO relay.test\r\nMAIL FROM:<a@a.com>\r\nRCPT TO:<first@aby.example.com>\r\nDATA\r\n.\r\n", transcriptOf(t, store, "aby"))
	require.Equal(t, "MAIL FROM:<a@a.com>\r\nRCPT TO:<second@cdz.example.com>\r\nDATA\r\n.\r\n", transcriptOf(t, store, "cdz"))
}
