package client

import (
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// The certificate check must close its response. Otherwise its connection
// stays busy, the client cannot reuse it, and every call to New leaves one
// connection open.
func TestNewTLSVerifyReleasesTheCheckConnection(t *testing.T) {
	var conns atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
			return
		}
		_, _ = w.Write([]byte("interactsh server"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Setenv("INTERACTSH_TLS_VERIFY", "true")

	// a client that keeps connections alive, as a caller's own client may
	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	transport, ok := httpClient.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	transport.TLSClientConfig.RootCAs = roots
	transport.Proxy = nil

	c, err := New(&Options{ServerURL: srv.URL, Token: "test-token", HTTPClient: httpClient})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.Equal(t, int64(1), conns.Load(), "the registration should reuse the certificate check's connection")
}

// A server that stalls in the middle of the verification body must not
// block New when the caller's client has no timeout of its own.
func TestNewTLSVerifyDoesNotHangOnAStalledBody(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
			return
		}
		w.Header().Set("Content-Length", "1000")
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	srv.StartTLS()
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	t.Setenv("INTERACTSH_TLS_VERIFY", "true")

	saved := verifyDrainTimeout
	verifyDrainTimeout = 200 * time.Millisecond
	t.Cleanup(func() { verifyDrainTimeout = saved })

	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	httpClient.HTTPClient.Timeout = 0
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	transport, ok := httpClient.HTTPClient.Transport.(*http.Transport)
	require.True(t, ok)
	transport.TLSClientConfig.RootCAs = roots
	transport.Proxy = nil

	done := make(chan error, 1)
	go func() {
		c, err := New(&Options{ServerURL: srv.URL, Token: "test-token", HTTPClient: httpClient})
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("New blocked on the stalled verification body")
	}
}
