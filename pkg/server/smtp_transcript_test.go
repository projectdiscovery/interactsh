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
	send("EHLO a\r\nDATA\r\n")
	c.replied([]byte("554 5.5.1 No recipients\r\n"))
	send("MAIL FROM:<a@a>\r\nRCPT TO:<b@b>\r\nDATA\r\n")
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
