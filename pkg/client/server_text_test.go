//nolint:depguard,testpackage,exhaustruct,exhaustruct_v5 // internal tests, like the rest of this package
package client

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"unicode"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
)

// hostileText holds what a server can send to forge client output: a title
// change, a line erase, a carriage return, line breaks (LF and U+2028) and a
// bidi override.
const hostileText = "nope \x1b]0;TITLE\x07\x1b[2K\rlooks like client output\n[INF] forged \u202eline\u2028 end"

const escapedHostileText = `nope \x1b]0;TITLE\a\x1b[2K\rlooks like client output\n[INF] forged \u202eline\u2028 end`

// hostileStatusText is hostileText without the line breaks that would end a
// status line.
const hostileStatusText = "nope \x1b]0;TITLE\x07\x1b[2Klooks like client output \u202eline"

const escapedHostileStatusText = `nope \x1b]0;TITLE\a\x1b[2Klooks like client output \u202eline`

const registerPath = "/register"

// requireEscaped fails unless err carries want and nothing that a terminal
// would act on.
func requireEscaped(t *testing.T, err error, want string) {
	t.Helper()
	require.Error(t, err)

	msg := err.Error()
	require.Contains(t, msg, want)

	for _, char := range msg {
		acts := unicode.IsControl(char) || unicode.In(char, unicode.Cf, unicode.Zl, unicode.Zp)
		require.Falsef(t, acts, "error contains %U: %q", char, msg)
	}
}

func TestEscapeControl(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, in, want string }{
		{"empty", "", ""},
		{"plain text is unchanged", `could not get id: "x" \ y é ü`, `could not get id: "x" \ y é ü`},
		{"trailing newline of a JSON body is dropped", `{"error":"x"}` + "\n", `{"error":"x"}`},
		{"escape sequence", "a\x1b[2Kb", `a\x1b[2Kb`},
		{"line breaks", "a\r\nb\tc", `a\r\nb\tc`},
		{"DEL and C1", "a\x7f\u009bb", `a\x7f\u009bb`},
		{"bidi override and isolate", "a\u202eb\u2066c", `a\u202eb\u2066c`},
		{"zero width and BOM", "a\u200bb\ufeffc", `a\u200bb\ufeffc`},
		{"line and paragraph separator", "a\u2028b\u2029c", `a\u2028b\u2029c`},
		{"invalid UTF-8", "a\xff\x9bb", `a\xff\x9bb`},
		{"real U+FFFD is text", "a\ufffdb", "a\ufffdb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, escapeControl(tt.in))
		})
	}
}

// newHostileClient registers with a server that registers fine and answers
// every other path with handler.
func newHostileClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		if req.URL.Path == registerPath {
			_, _ = writer.Write([]byte(`{"message":"registration successful"}`))

			return
		}

		handler(writer, req)
	}))
	t.Cleanup(srv.Close)

	c, err := New(&Options{ServerURL: srv.URL})
	require.NoError(t, err)

	return c
}

func TestPollErrorEscapesServerText(t *testing.T) {
	t.Parallel()

	c := newHostileClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(hostileText))
	})
	requireEscaped(t, c.getInteractions(func(*types.Interaction) {}), escapedHostileText)
}

func TestPollKeepsMatchingCorrelationIdNotFoundOnRawBody(t *testing.T) {
	t.Parallel()

	c := newHostileClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("\x1b[2K" + storage.ErrCorrelationIdNotFound.Error() + "\n"))
	})
	require.ErrorIs(t, c.getInteractions(func(*types.Interaction) {}), storage.ErrCorrelationIdNotFound)
}

func TestDeregisterErrorEscapesServerText(t *testing.T) {
	t.Parallel()

	c := newHostileClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(hostileText))
	})
	requireEscaped(t, c.Close(), escapedHostileText)
}

func TestRegisterErrorEscapesServerText(t *testing.T) {
	t.Parallel()

	tests := map[string]http.HandlerFunc{
		"status body": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(hostileText))
		},
		"message": func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]string{"message": hostileText}) //nolint:errchkjson // map of strings
		},
	}
	for name, handler := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(handler)
			t.Cleanup(srv.Close)

			c := &Client{httpClient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)}
			requireEscaped(t, c.performRegistration(srv.URL, []byte("{}")), escapedHostileText)
		})
	}
}

func TestUploadErrorEscapesServerText(t *testing.T) {
	t.Parallel()

	c := newUploadClient(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(hostileText))
	}, &types.Capabilities{Upload: true})

	_, err := c.UploadFiles([]string{writeTempFile(t, "payload.txt", []byte("x"))})
	requireEscaped(t, err, escapedHostileText)
}

// TestUploadErrorEscapesStatusText covers the reason phrase of the status line,
// which net/http hands over without validation and which a Go test server
// cannot be made to send.
func TestUploadErrorEscapesStatusText(t *testing.T) {
	t.Parallel()

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		defer func() { _ = conn.Close() }()

		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}

		_ = req.Body.Close()
		_, _ = conn.Write([]byte("HTTP/1.1 400 " + hostileStatusText + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
	}()

	c := newUploadClient(t, func(http.ResponseWriter, *http.Request) {}, &types.Capabilities{Upload: true})
	c.serverURL.Host = listener.Addr().String()

	_, err = c.UploadFiles([]string{writeTempFile(t, "payload.txt", []byte("x"))})
	requireEscaped(t, err, escapedHostileStatusText)
}
