package server //nolint:testpackage // the tests build the server from unexported constructors, like the sibling tests

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require" //nolint:depguard // every test in the package uses testify
)

// statusParamServer serves the handlers of a -dynamic-resp server over a real
// listener, because httptest.ResponseRecorder does not model what net/http
// writes for a 1xx status.
func statusParamServer(t *testing.T) *httptest.Server {
	t.Helper()

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f.txt"), []byte("hi"), 0o600))

	opts := new(Options)
	opts.DynamicResp = true
	opts.HTTPDirectory = dir
	h, _ := newLoggedHTTPServer(t, opts)

	srv := httptest.NewServer(h.nontlsserver.Handler)
	t.Cleanup(srv.Close)

	return srv
}

// getURL returns the status and body of the final response to a GET request,
// and the 1xx codes that came before it.
func getURL(t *testing.T, client *http.Client, url string) (int, string, []int) {
	t.Helper()

	var informational []int

	trace := new(httptrace.ClientTrace)
	trace.Got1xxResponse = func(code int, _ textproto.MIMEHeader) error {
		informational = append(informational, code)

		return nil
	}

	// A response that never ends would otherwise block until the test binary times out.
	ctx, cancel := context.WithTimeout(httptrace.WithClientTrace(t.Context(), trace), 10*time.Second)
	t.Cleanup(cancel)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	require.NoError(t, err)

	resp, err := client.Do(req)
	require.NoError(t, err, url)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, resp.Body.Close())
	require.NoError(t, err, url)

	return resp.StatusCode, string(body), informational
}

// A 1xx status cannot be the final answer to a request. net/http sends 101 as
// a final status line without a body, so the client waits for a protocol that
// never starts, and it sends the other 1xx codes as interim responses that the
// final 200 follows. The status parameter must ignore all of them, on both
// handler paths that read it.
func TestStatusParamIgnoresInformationalCodes(t *testing.T) {
	t.Parallel()

	srv := statusParamServer(t)

	for _, path := range []string{"/x?body=hi&status=", "/s/f.txt?status="} {
		for _, code := range []int{100, 101, 102, 103, 199} {
			t.Run(path+strconv.Itoa(code), func(t *testing.T) {
				t.Parallel()

				status, body, informational := getURL(t, srv.Client(), srv.URL+path+strconv.Itoa(code))
				require.Equal(t, http.StatusOK, status)
				require.Equal(t, "hi", body)
				require.Empty(t, informational, "sent an interim response")
			})
		}
	}
}

// Every status that can end a response keeps working, including the ones
// without a body.
func TestStatusParamKeepsFinalCodes(t *testing.T) {
	t.Parallel()

	srv := statusParamServer(t)

	for _, code := range []int{200, 201, 204, 301, 304, 404, 500, 599, 999} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			t.Parallel()

			client := *srv.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

			status, _, informational := getURL(t, &client, srv.URL+"/x?body=hi&status="+strconv.Itoa(code))
			require.Equal(t, code, status)
			require.Empty(t, informational)
		})
	}
}
