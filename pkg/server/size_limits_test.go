package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/stretchr/testify/require"
)

func rootTLDInteractions(t *testing.T, store interface {
	GetInteractionsWithIdForConsumer(id, consumer string) ([]string, error)
}, id string) []Interaction {
	t.Helper()
	raw, err := store.GetInteractionsWithIdForConsumer(id, "consumer")
	require.NoError(t, err)
	out := make([]Interaction, 0, len(raw))
	for _, r := range raw {
		var interaction Interaction
		require.NoError(t, json.Unmarshal([]byte(r), &interaction))
		out = append(out, interaction)
	}
	return out
}

// TestHTTPBodyIsTruncated checks that an HTTP body larger than MaxBodySize
// is not read past the limit, and the interaction is still stored.
func TestHTTPBodyIsTruncated(t *testing.T) {
	store := newTestStorage(t)
	require.NoError(t, store.SetID("example.com"))

	h, err := NewHTTPServer(&Options{
		Domains:                  []string{"example.com"},
		Storage:                  store,
		RootTLD:                  true,
		OriginURL:                "*",
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		MaxBodySize:              1024,
		Stats:                    &Metrics{},
	})
	require.NoError(t, err)

	body := bytes.Repeat([]byte("<"), 64*1024)
	req := httptest.NewRequest(http.MethodPost, "http://abc123.example.com/", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h.nontlsserver.Handler.ServeHTTP(w, req)

	interactions := rootTLDInteractions(t, store, "example.com")
	require.Len(t, interactions, 1)
	require.Equal(t, 1024, strings.Count(interactions[0].RawRequest, "<"))
}

// TestHTTPDirectoryResponseIsTruncated checks that a file served from
// -http-directory reaches the client whole while the interaction keeps at most
// MaxBodySize bytes of it; a smaller file is recorded whole.
func TestHTTPDirectoryResponseIsTruncated(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "big.txt"), bytes.Repeat([]byte("<"), 64*1024), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "small.txt"), bytes.Repeat([]byte("<"), 512), 0o600))

	cases := []struct {
		file         string
		size         int
		expectStored int
	}{
		{file: "big.txt", size: 64 * 1024, expectStored: 1024},
		{file: "small.txt", size: 512, expectStored: 512},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			store := newTestStorage(t)
			require.NoError(t, store.SetID("example.com"))

			h, err := NewHTTPServer(&Options{
				Domains:                  []string{"example.com"},
				Storage:                  store,
				RootTLD:                  true,
				HTTPDirectory:            dir,
				OriginURL:                "*",
				CorrelationIdLength:      3,
				CorrelationIdNonceLength: 3,
				MaxBodySize:              1024,
				Stats:                    &Metrics{},
			})
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://example.com/s/"+tc.file, nil)
			w := httptest.NewRecorder()
			h.nontlsserver.Handler.ServeHTTP(w, req)

			require.Equal(t, http.StatusOK, w.Code)
			require.Equal(t, "text/plain; charset=utf-8", w.Header().Get("Content-Type"))
			require.Equal(t, tc.size, strings.Count(w.Body.String(), "<"), "the client gets the whole file")

			interactions := rootTLDInteractions(t, store, "example.com")
			require.Len(t, interactions, 1)
			require.Equal(t, tc.expectStored, strings.Count(interactions[0].RawResponse, "<"))
			require.True(t, strings.HasPrefix(interactions[0].RawResponse, "HTTP/1.1 200 OK\r\n"))
			require.Contains(t, interactions[0].RawResponse, "Content-Type: text/plain; charset=utf-8\r\n")
		})
	}
}

// TestHTTPLargeResponseIsStreamed checks that a response larger than
// MaxBodySize reaches the client while the handler is still running, instead
// of being buffered in full until the handler returns. Both write paths a
// handler can take (Write and io.WriteString) are covered.
func TestHTTPLargeResponseIsStreamed(t *testing.T) {
	body := strings.Repeat("<", 256*1024)
	writers := map[string]func(w http.ResponseWriter){
		"Write":       func(w http.ResponseWriter) { _, _ = w.Write([]byte(body)) },
		"WriteString": func(w http.ResponseWriter) { _, _ = io.WriteString(w, body) },
	}
	for name, write := range writers {
		t.Run(name, func(t *testing.T) {
			h, err := NewHTTPServer(&Options{
				Domains:                  []string{"example.com"},
				Storage:                  newTestStorage(t),
				OriginURL:                "*",
				CorrelationIdLength:      3,
				CorrelationIdNonceLength: 3,
				MaxBodySize:              1024,
				Stats:                    &Metrics{},
			})
			require.NoError(t, err)

			release := make(chan struct{})
			srv := httptest.NewServer(h.logger(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				write(w)
				<-release
			})))
			defer srv.Close()
			defer close(release)

			client := &http.Client{Timeout: 3 * time.Second}
			resp, err := client.Get(srv.URL)
			require.NoError(t, err, "the client got no response while the handler was still running")
			defer func() { _ = resp.Body.Close() }()

			got := make([]byte, 2048)
			_, err = io.ReadFull(resp.Body, got)
			require.NoError(t, err)
			require.Equal(t, strings.Repeat("<", 2048), string(got))
		})
	}
}

func TestDefaultMaxBodySize(t *testing.T) {
	require.EqualValues(t, DefaultMaxBodySize, (&Options{}).GetMaxBodySize())
	require.EqualValues(t, 10, (&Options{MaxBodySize: 10}).GetMaxBodySize())
}

// TestSMTPDataIsTruncated checks that the SMTP message kept is capped.
func TestSMTPDataIsTruncated(t *testing.T) {
	store := newTestStorage(t)
	require.NoError(t, store.SetID("example.com"))
	srv := &SMTPServer{options: &Options{
		Domains:                  []string{"example.com"},
		Storage:                  store,
		RootTLD:                  true,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		MaxBodySize:              1024,
		Stats:                    &Metrics{},
	}}
	session := &interactshSession{
		srv:    srv,
		remote: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345},
		from:   "sender@example.org",
		to:     []string{"a@example.com"},
	}
	require.NoError(t, session.Data(bytes.NewReader(bytes.Repeat([]byte("~"), 64*1024))))

	interactions := rootTLDInteractions(t, store, "example.com")
	require.Len(t, interactions, 1)
	require.Equal(t, 1024, strings.Count(interactions[0].RawRequest, "~"))
}

// TestSMTPMessageStoredOncePerBucket checks that repeated RCPT lines do not
// multiply the stored message.
func TestSMTPMessageStoredOncePerBucket(t *testing.T) {
	store := newTestStorage(t)
	require.NoError(t, store.SetID("example.com"))
	correlationID := "d82"
	registerTestKey(t, store, correlationID)

	srv := &SMTPServer{options: &Options{
		Domains:                  []string{"example.com"},
		Storage:                  store,
		RootTLD:                  true,
		CorrelationIdLength:      3,
		CorrelationIdNonceLength: 3,
		Stats:                    &Metrics{},
	}}
	recipient := defaultRecipient(correlationID+"yyy", "example.com")
	other := defaultRecipient(correlationID+"zzz", "example.com")
	recipients := []string{recipient, recipient, recipient, recipient, other}
	remote := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	require.NoError(t, srv.defaultHandler(remote, "sender@example.org", recipients, []byte("BODY")))

	// one item per distinct unique id; the body is in only one of them
	interactions, _, err := store.GetInteractions(correlationID, "secret")
	require.NoError(t, err)
	require.Len(t, interactions, 2)

	// one root-tld item per domain
	require.Len(t, rootTLDInteractions(t, store, "example.com"), 1)
}

func TestSMTPServerLimits(t *testing.T) {
	srv, err := NewSMTPServer(&Options{Domains: []string{"example.com"}, ListenIP: "127.0.0.1"})
	require.NoError(t, err)
	for _, s := range []*smtp.Server{srv.smtpServer, srv.smtpsServer, srv.smtpAutoTLSServer} {
		require.Equal(t, smtpMaxRecipients, s.MaxRecipients)
		require.Equal(t, smtpTimeout, s.ReadTimeout)
		require.Equal(t, smtpTimeout, s.WriteTimeout)
	}
}

// TestSMTPLineLimitAfterBDATChunk checks that a command line sent after a
// non-final BDAT chunk is still bounded. go-smtp before v0.25.1 left the line
// limit off after such a chunk (GO-2026-7029), so a client could make the
// server buffer a line of any size.
func TestSMTPLineLimitAfterBDATChunk(t *testing.T) {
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

	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = bufio.NewReader(conn).ReadString('\n') // banner
	require.NoError(t, err)

	require.Equal(t, "250", smtpCmdCode(t, conn, "EHLO client"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "MAIL FROM:<a@a.com>"))
	require.Equal(t, "250", smtpCmdCode(t, conn, "RCPT TO:<b@example.com>"))
	// smtpCmdCode appends CRLF, so the chunk is "X\r\n".
	require.Equal(t, "250", smtpCmdCode(t, conn, "BDAT 3\r\nX"))
	// Twice the default MaxLineLength of 2000 bytes: refused, not buffered.
	require.Equal(t, "500", smtpCmdCode(t, conn, "NOOP "+strings.Repeat("a", 4000)))
}
