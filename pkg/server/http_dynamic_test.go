package server

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require" //nolint:depguard // the assertion library of every test in this package
)

// The delay must end when the client goes away. A plain time.Sleep kept the
// handler goroutine (and the connection) busy for the whole delay, so a
// request like ?delay=100000 held a goroutine for more than a day per hit.
func TestWriteResponseFromDynamicRequestDelayStopsWhenClientDisconnects(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "http://example.com/?delay=60", nil).WithContext(ctx)
	w := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		writeResponseFromDynamicRequest(w, req)
		close(done)
	}()
	time.AfterFunc(50*time.Millisecond, cancel)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handler kept sleeping after the client disconnected")
	}
}

// dynamicTargets returns the two handler paths that apply the header parameter:
// the dynamic response, and a file served from -http-directory (f.txt).
func dynamicTargets() []struct{ kind, target, body string } {
	return []struct{ kind, target, body string }{
		{"dynamic", "/x?body=hello+world&", "hello world"},
		{"static", "/s/f.txt?", fileBody},
	}
}

// fileBody is the content of f.txt, the file served from -http-directory.
const fileBody = "0123456789abcdef"

// sentLength is the wire form of the Content-Length header the tests send.
const sentLength = "Content-Length: 5\r\n"

// startDynamicHTTPServer serves the real HTTP server (-dynamic-resp and
// -http-directory) on a loopback TCP port and returns its address.
func startDynamicHTTPServer(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f.txt"), []byte(fileBody), 0o600))

	//nolint:exhaustruct,exhaustruct_v5 // every test sets Options partially
	srv, _ := newLoggedHTTPServer(t, &Options{DynamicResp: true, HTTPDirectory: dir})

	var lc net.ListenConfig

	listener, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	go func() { _ = srv.nontlsserver.Serve(listener) }()

	t.Cleanup(func() { _ = srv.nontlsserver.Close() })

	return listener.Addr().String()
}

// reply is a response read by roundTrips, with its body already read.
type reply struct {
	status int
	header http.Header
	body   string
}

// roundTrips sends the requests one after another on a single keep-alive
// connection, as a reverse proxy that pools its upstream connections does, with
// the Range header rng unless it is empty. It returns the parsed responses and
// the raw bytes received. A response whose framing disagrees with the bytes
// written leaves surplus bytes that break the parsing of the next response.
func roundTrips(t *testing.T, addr, rng string, targets ...string) ([]reply, string) {
	t.Helper()

	var dialer net.Dialer

	conn, err := dialer.DialContext(t.Context(), "tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))

	var raw bytes.Buffer

	reader := bufio.NewReader(io.TeeReader(conn, &raw))
	replies := make([]reply, 0, len(targets))

	for _, target := range targets {
		req := "GET " + target + " HTTP/1.1\r\nHost: example.com\r\n"
		if rng != "" {
			req += "Range: " + rng + "\r\n"
		}

		_, err := io.WriteString(conn, req+"\r\n")
		require.NoError(t, err)

		resp, err := http.ReadResponse(reader, nil)
		require.NoError(t, err, "the response to %.60s does not parse; raw so far %q", target, raw.String())

		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())

		replies = append(replies, reply{status: resp.StatusCode, header: resp.Header, body: string(body)})
	}

	return replies, raw.String()
}

// headerQuery builds the query of the header parameters. A leading blank in a
// value is kept, as the server keeps it.
func headerQuery(headers ...string) string {
	return url.Values{"header": headers}.Encode()
}

// A requester must not control the headers that frame the response or manage
// the connection. With them in place the server wrote more bytes than it
// announced, and a pooling proxy handed the surplus to its next client.
func TestDynamicResponseIgnoresFramingHeaders(t *testing.T) {
	t.Parallel()

	addr := startDynamicHTTPServer(t)
	cases := []struct {
		name    string
		headers []string
		leaked  []string // what must not reach the wire
	}{
		{"Content-Length", []string{"Content-Length:5"}, []string{sentLength}},
		{
			"Content-Length lowercase or padded",
			[]string{"content-length: 5", " Content-Length:5", "Content-Length : 5"},
			[]string{sentLength, "Content-Length : 5"},
		},
		{"Transfer-Encoding identity", []string{"Transfer-Encoding:identity"}, []string{"identity"}},
		{
			"Transfer-Encoding chunked",
			[]string{"Transfer-Encoding: chunked"},
			[]string{"Transfer-Encoding: chunked\r\n0\r\n"},
		},
		{"Connection", []string{"Connection: x close", "Connection: close"}, []string{"x close", "Connection: close"}},
		{
			"other hop-by-hop",
			[]string{"Keep-Alive: timeout=0", "Proxy-Connection: close", "Upgrade: x", "TE: trailers", "Trailer: X-A", "X-A: v"},
			[]string{"Keep-Alive:", "Proxy-Connection:", "Upgrade:", "Te:", "Trailer:"},
		},
		{
			"Content-Length, Transfer-Encoding and Connection together",
			[]string{"Content-Length: 5", "Transfer-Encoding:identity", "Connection: x close"},
			[]string{sentLength, "identity", "x close"},
		},
	}

	for _, dyn := range dynamicTargets() {
		for _, tcase := range cases {
			t.Run(dyn.kind+"/"+tcase.name, func(t *testing.T) {
				t.Parallel()

				replies, raw := roundTrips(t, addr, "", dyn.target+headerQuery(tcase.headers...), "/x?body=second")
				require.Equal(t, http.StatusOK, replies[0].status)
				require.Equal(t, dyn.body, replies[0].body)
				require.Equal(t, "second", replies[1].body, "the connection must stay in step for the next request")

				for _, leaked := range tcase.leaked {
					require.NotContains(t, raw, leaked)
				}
			})
		}
	}
}

// Everything but the framing and connection headers reaches the client as the
// requester wrote it.
func TestDynamicResponseKeepsOtherHeaders(t *testing.T) {
	t.Parallel()

	addr := startDynamicHTTPServer(t)
	headers := []string{
		"X-Custom: one", "X-Custom: two", "Content-Type: text/x-test", "Proxy-Authenticate: Basic realm=x", "X-Colon:a:b",
	}

	for _, dyn := range dynamicTargets() {
		t.Run(dyn.kind, func(t *testing.T) {
			t.Parallel()

			replies, _ := roundTrips(t, addr, "", dyn.target+headerQuery(headers...)+"&status=407")
			require.Equal(t, http.StatusProxyAuthRequired, replies[0].status)

			got := replies[0].header
			require.Equal(t, []string{"one", "two"}, got.Values("X-Custom"))
			require.Equal(t, "text/x-test", got.Get("Content-Type"))
			require.Equal(t, "Basic realm=x", got.Get("Proxy-Authenticate"))
			require.Equal(t, "a:b", got.Get("X-Colon"))
		})
	}
}

// addDynamicHeaders keeps the value as written, blank included.
func TestAddDynamicHeadersKeepsValues(t *testing.T) {
	t.Parallel()

	got := http.Header{}
	addDynamicHeaders(got, []string{"x-a: v", "X-A:w:z", "no colon", "CONNECTION:close"})
	require.Equal(t, http.Header{"X-A": {" v", "w:z"}}, got)
}

// The Content-Type of a multipart/byteranges reply is repeated in every part.
// A requester-sized Content-Type multiplied by the number of ranges is the
// size of the reply, so such a request gets the whole file. A request for one
// range, or without a requester-set Content-Type, still gets ranges.
func TestStaticMultiRangeIgnoredWithRequesterContentType(t *testing.T) {
	t.Parallel()

	addr := startDynamicHTTPServer(t)
	multi := "bytes=0-0,1-1,2-2,3-3,4-4"

	t.Run("multi-range with Content-Type", func(t *testing.T) {
		t.Parallel()

		long := "text/" + strings.Repeat("a", 8<<10)
		replies, raw := roundTrips(t, addr, multi, "/s/f.txt?"+headerQuery("Content-Type: "+long))
		require.Equal(t, http.StatusOK, replies[0].status)
		require.Equal(t, fileBody, replies[0].body)
		// One copy of the Content-Type in the header, not one per range.
		require.Less(t, len(raw), 2*len(long))
	})
	t.Run("single range with Content-Type", func(t *testing.T) {
		t.Parallel()

		replies, _ := roundTrips(t, addr, "bytes=2-4", "/s/f.txt?"+headerQuery("Content-Type: text/x-test"))
		require.Equal(t, http.StatusPartialContent, replies[0].status)
		require.Equal(t, "234", replies[0].body)
		require.Equal(t, "text/x-test", replies[0].header.Get("Content-Type"))
	})
	t.Run("multi-range without Content-Type", func(t *testing.T) {
		t.Parallel()

		replies, _ := roundTrips(t, addr, multi, "/s/f.txt?"+headerQuery("X-A: 1"))
		require.Equal(t, http.StatusPartialContent, replies[0].status)
		require.True(t, strings.HasPrefix(replies[0].header.Get("Content-Type"), "multipart/byteranges"))
	})
}
