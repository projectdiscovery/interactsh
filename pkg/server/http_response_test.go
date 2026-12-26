package server

import (
	"encoding/json"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/stretchr/testify/require"
)

// recordingStorage keeps every interaction handed to the store, unencrypted.
type recordingStorage struct {
	storage.Storage
	mu    sync.Mutex
	items []Interaction
}

func (r *recordingStorage) record(data []byte) {
	var in Interaction
	if err := json.Unmarshal(data, &in); err == nil {
		r.mu.Lock()
		r.items = append(r.items, in)
		r.mu.Unlock()
	}
}

func (r *recordingStorage) AddInteraction(correlationID string, data []byte) error {
	r.record(data)
	return nil
}

func (r *recordingStorage) AddInteractionWithId(id string, data []byte) error {
	r.record(data)
	return nil
}

func newLoggedHTTPServer(t *testing.T, opts *Options) (*HTTPServer, *recordingStorage) {
	t.Helper()
	store := &recordingStorage{Storage: newTestStorage(t)}
	// Only ids of a registered correlation id are recorded; the tests use
	// the unique id abc345 of "abc".
	registerTestKey(t, store, "abc")
	opts.Domains = []string{"example.com"}
	opts.Storage = store
	opts.OriginURL = "*"
	opts.CorrelationIdLength = 3
	opts.CorrelationIdNonceLength = 3
	opts.Stats = &Metrics{}
	h, err := NewHTTPServer(opts)
	require.NoError(t, err)
	return h, store
}

func TestHostWithinDomain(t *testing.T) {
	for _, tc := range []struct {
		host, domain string
		want         bool
	}{
		{"example.com", "example.com", true},
		{"EXAMPLE.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"a.example.com:8080", "example.com", true},
		{"example.com:8443", "example.com", true},
		{"a.example.com.", "example.com", true},
		{"notexample.com", "example.com", false},
		{"example.com.evil.net", "example.com", false},
		{"", "example.com", false},
		{"example.com", "", false},
	} {
		require.Equal(t, tc.want, hostWithinDomain(tc.host, tc.domain), "%q in %q", tc.host, tc.domain)
	}
}

// Another domain that merely ends with the configured one is not part of it.
// DNS already matches on whole labels; HTTP and SMTP matched on raw suffix and
// filed such requests under the root domain.
func TestRootTLDIgnoresLookalikeHost(t *testing.T) {
	h, store := newLoggedHTTPServer(t, &Options{RootTLD: true})
	for _, host := range []string{"yyyexample.com", "yyyexample.com:8080"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Host = host
		h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	require.Empty(t, store.items)

	req := httptest.NewRequest(http.MethodGet, "http://example.com:8080/", nil)
	req.Host = "example.com:8080"
	h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)
	require.Len(t, store.items, 1)
}

func TestServerHeaderUsesMatchedDomainWhenHostHasPort(t *testing.T) {
	h, _ := newLoggedHTTPServer(t, &Options{})
	h.options.Domains = []string{"first.test", "second.test"}
	for host, want := range map[string]string{
		"a.second.test:8080":  "second.test",
		"a.second.test":       "second.test",
		"notsecond.test:8080": "first.test",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		req.Host = host
		require.Equal(t, want, extractServerDomain(h, req), host)
	}
}

func TestSMTPRootTLDIgnoresLookalikeRecipients(t *testing.T) {
	store := &recordingStorage{Storage: newTestStorage(t)}
	opts := &Options{Domains: []string{"example.com"}, Storage: store, RootTLD: true, CorrelationIdLength: 3, CorrelationIdNonceLength: 3, Stats: &Metrics{}}
	srv, err := NewSMTPServer(opts)
	require.NoError(t, err)

	srv.storeSMTPRecipients(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 25}, "a@b.c", "raw", "", []string{"x@yyyexample.com", "no-at-sign-example.com"})
	require.Empty(t, store.items)

	srv.storeSMTPRecipients(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 25}, "a@b.c", "raw", "", []string{"x@mail.example.com"})
	require.Len(t, store.items, 1)
}

// With -origin-ip-header, every other interaction records the header value as
// the remote address. The root TLD record shadowed that with the socket peer.
func TestRootTLDInteractionHonorsOriginIPHeader(t *testing.T) {
	h, store := newLoggedHTTPServer(t, &Options{RootTLD: true, OriginIPHeader: "X-Real-IP"})

	req := httptest.NewRequest(http.MethodGet, "http://abc123.example.com/", nil)
	req.RemoteAddr = "10.0.0.1:4444"
	req.Header.Set("X-Real-IP", "203.0.113.9")
	h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)

	require.NotEmpty(t, store.items)
	for _, in := range store.items {
		require.Equal(t, "203.0.113.9", in.RemoteAddress, "%+v", in.UniqueID)
	}
}

// The stored raw response has to match what the client received, including
// headers the handler sets while writing the body.
func TestStoredRawResponseIncludesContentTypeOfJSONAndXML(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"/x.json", "Content-Type: application/json"},
		{"/x.xml", "Content-Type: application/xml"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			h, store := newLoggedHTTPServer(t, &Options{})

			req := httptest.NewRequest(http.MethodGet, "http://abc345.example.com"+tc.path, nil)
			req.Host = "abc345.example.com"
			w := httptest.NewRecorder()
			h.nontlsserver.Handler.ServeHTTP(w, req)
			require.Contains(t, w.Header().Get("Content-Type"), strings.TrimPrefix(tc.want, "Content-Type: "))

			require.NotEmpty(t, store.items)
			require.Contains(t, store.items[0].RawResponse, tc.want)
		})
	}
}

// The b64_body path writes the body, so the status and headers from the query
// must be applied before it. Writing the body first made net/http commit an
// implicit 200 and silently dropped ?status=.
func TestWriteResponseFromDynamicRequestB64PathHonorsStatusAndHeaders(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/b64_body:aGk=?status=201&header=X-A:1", nil)
	w := httptest.NewRecorder()
	writeResponseFromDynamicRequest(w, req)

	resp := w.Result()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, "hi", string(body))
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	require.Equal(t, "1", resp.Header.Get("X-A"))
}

func TestWriteResponseFromDynamicRequestB64PathAndBodyKeepOrder(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://example.com/b64_body:aGk=?status=418&body=+there&b64_body=IQ==", nil)
	w := httptest.NewRecorder()
	writeResponseFromDynamicRequest(w, req)

	body, err := io.ReadAll(w.Result().Body)
	require.NoError(t, err)
	require.Equal(t, "hi there!", string(body))
	require.Equal(t, http.StatusTeapot, w.Result().StatusCode)
}

func TestDynamicDelayFitsInWriteTimeout(t *testing.T) {
	for _, seconds := range []int{math.MaxInt, math.MaxInt32, 100000, int(httpWriteTimeout / time.Second)} {
		require.LessOrEqual(t, dynamicDelay(seconds), maxDynamicDelay, "delay=%d", seconds)
	}
	require.LessOrEqual(t, maxDynamicDelay, httpWriteTimeout/2)
	require.Equal(t, 2*time.Second, dynamicDelay(2))
	require.Zero(t, dynamicDelay(-5))
}

func TestWriteResponseFromDynamicRequestSmallDelayIsHonored(t *testing.T) {
	// The cap is covered by TestDynamicDelayFitsInWriteTimeout and
	// TestDynamicDelayIsCappedOnBothHandlerPaths.
	req := httptest.NewRequest(http.MethodGet, "/?delay=1&body=ok", nil)
	rec := httptest.NewRecorder()
	start := time.Now()
	writeResponseFromDynamicRequest(rec, req)
	require.GreaterOrEqual(t, time.Since(start), time.Second)
	require.Equal(t, "ok", rec.Body.String())
}

// A huge delay is capped on both handler paths that honour it, so a request
// cannot hold a connection slot past the write timeout.
func TestDynamicDelayIsCappedOnBothHandlerPaths(t *testing.T) {
	old := maxDynamicDelay
	maxDynamicDelay = 50 * time.Millisecond
	t.Cleanup(func() { maxDynamicDelay = old })
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f.txt"), []byte("hi"), 0o644))
	h, _ := newLoggedHTTPServer(t, &Options{DynamicResp: true, HTTPDirectory: dir})
	for path, body := range map[string]string{
		"/x?delay=999999999&body=ok": "ok",
		"/s/f.txt?delay=999999999":   "hi",
	} {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rec := httptest.NewRecorder()
			h.nontlsserver.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com"+path, nil))
			done <- rec
		}()
		select {
		case rec := <-done:
			require.Equal(t, http.StatusOK, rec.Code, path)
			require.Equal(t, body, rec.Body.String(), path)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: delay not capped", path)
		}
	}
}
