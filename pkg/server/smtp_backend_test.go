package server

import (
	"bufio"
	"io"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestSMTPAbandonedBDATTransactions checks that BDAT transactions abandoned
// with RSET leave no goroutine behind once the connections are closed.
// go-smtp reads a BDAT message in a goroutine that is not waited for on
// reset, and when the next BDAT transaction starts before it ends, one of the
// two goroutines blocks for ever (emersion/go-smtp#326).
func TestSMTPAbandonedBDATTransactions(t *testing.T) {
	srv, err := NewSMTPServer(&Options{
		Domains:  []string{"example.com"},
		ListenIP: "127.0.0.1",
		Stats:    &Metrics{},
	})
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.smtpServer.Serve(ln) }()

	baseline := runtime.NumGoroutine()
	script := "EHLO client\r\n" +
		strings.Repeat("MAIL FROM:<a@a.com>\r\nRCPT TO:<b@example.com>\r\nBDAT 1\r\nXRSET\r\n", 60) +
		"QUIT\r\n"
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Write([]byte(script))
			_, _ = io.Copy(io.Discard, conn)
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), baseline, "goroutines left behind after the connections closed")
}

// TestSMTPTransactionsAfterAbandonedOne checks that completed transactions can
// follow each other on one connection, and that MAIL is refused with a 4xx
// reply after a transaction was abandoned.
func TestSMTPTransactionsAfterAbandonedOne(t *testing.T) {
	opts := &Options{
		Domains:  []string{"example.com"},
		ListenIP: "127.0.0.1",
		Stats:    &Metrics{},
	}
	srv, err := NewSMTPServer(opts)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.smtpServer.Serve(ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = bufio.NewReader(conn).ReadString('\n') // banner
	require.NoError(t, err)
	require.Equal(t, "250", smtpCmdCode(t, conn, "EHLO client"))

	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	require.Equal(t, "354", smtpCmdCode(t, conn, "DATA"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "Subject: test\r\n\r\nbody\r\n."))

	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	// smtpCmdCode appends CRLF, so the chunk is "X\r\n".
	require.Equal(t, "250", smtpCmdCode(t, conn, "BDAT 3 LAST\r\nX"))
	require.Equal(t, uint64(2), atomic.LoadUint64(&opts.Stats.Smtp))

	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RSET"))
	require.Equal(t, "451", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
}

// TestSMTPPipelinedBDATAfterQuit checks that a BDAT pipelined after QUIT,
// while a BDAT transaction is open, leaves no goroutine behind. Without a
// read timeout go-smtp still runs the commands it had already read after
// QUIT closed the connection, and the late result of the first
// transaction's goroutine can fill the channel of the second, which blocks
// the connection's handler for ever (emersion/go-smtp#326). With
// ReadTimeout set, setting the deadline on the closed connection fails and
// the command loop ends first. The race is lost on a large share of the
// connections, so 200 connections make a miss very unlikely.
func TestSMTPPipelinedBDATAfterQuit(t *testing.T) {
	srv, err := NewSMTPServer(&Options{
		Domains:  []string{"example.com"},
		ListenIP: "127.0.0.1",
		Stats:    &Metrics{},
	})
	require.NoError(t, err)
	// The second BDAT runs on a closed session and go-smtp logs the panic.
	srv.smtpServer.ErrorLog = log.New(io.Discard, "", 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.smtpServer.Serve(ln) }()

	baseline := runtime.NumGoroutine()
	script := "EHLO client\r\nMAIL FROM:<a@a.com>\r\nRCPT TO:<b@example.com>\r\nBDAT 1\r\nAQUIT\r\nBDAT 1\r\nB"
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Write([]byte(script))
			_, _ = io.Copy(io.Discard, conn)
		}()
	}
	wg.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	require.LessOrEqual(t, runtime.NumGoroutine(), baseline, "goroutines left behind after the connections closed")
}

// TestSMTPMessagesOverTheSizeLimit checks that a message larger than
// MaxBodySize is recorded and acknowledged, by DATA and by BDAT, and that the
// connection can send another message after it. A BDAT transaction abandoned
// after the limit still ends the connection's transactions.
func TestSMTPMessagesOverTheSizeLimit(t *testing.T) {
	opts := &Options{
		Domains:     []string{"example.com"},
		ListenIP:    "127.0.0.1",
		MaxBodySize: 16,
		Stats:       &Metrics{},
	}
	srv, err := NewSMTPServer(opts)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.smtpServer.Serve(ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = bufio.NewReader(conn).ReadString('\n') // banner
	require.NoError(t, err)
	require.Equal(t, "250", smtpCmdCode(t, conn, "EHLO client"))

	body := strings.Repeat("X", 64)
	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	require.Equal(t, "354", smtpCmdCode(t, conn, "DATA"))
	require.Equal(t, "250", smtpCmdCode(t, conn, body+"\r\n."))

	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	// smtpCmdCode appends CRLF, so the chunk is the body plus 2 bytes.
	require.Equal(t, "250", smtpCmdCode(t, conn, "BDAT 66 LAST\r\n"+body))

	require.Equal(t, uint64(2), atomic.LoadUint64(&opts.Stats.Smtp))

	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "BDAT 66\r\n"+body))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RSET"))
	require.Equal(t, "451", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
}
