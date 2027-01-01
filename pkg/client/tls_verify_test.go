package client

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestNewTLSVerifyEnv(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	t.Run("default accepts self-signed certificate", func(t *testing.T) {
		c, err := New(&Options{ServerURL: srv.URL, Token: "test-token"})
		require.NoError(t, err)
		_ = c.Close()
	})

	t.Setenv("INTERACTSH_TLS_VERIFY", "true")

	t.Run("untrusted certificate is refused", func(t *testing.T) {
		requests.Store(0)
		_, err := New(&Options{ServerURL: srv.URL, Token: "test-token"})
		require.ErrorContains(t, err, "certificate")
		require.Zero(t, requests.Load(), "a request reached the untrusted server")
	})

	t.Run("trusted certificate is accepted", func(t *testing.T) {
		httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		httpClient.HTTPClient.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots

		c, err := New(&Options{ServerURL: srv.URL, Token: "test-token", HTTPClient: httpClient})
		require.NoError(t, err)
		tr := httpClient.HTTPClient2.Transport.(*http.Transport)
		require.Nil(t, tr.DialTLSContext)
		require.Nil(t, tr.DialTLS) //nolint:staticcheck // DialTLS is deprecated but still used
		require.False(t, tr.TLSClientConfig.InsecureSkipVerify)
		require.Same(t, roots, tr.TLSClientConfig.RootCAs, "the fallback client must trust the primary roots")
		require.True(t, c.disableHTTPFallback, "the cleartext fallback must be off")
		require.Equal(t, []string{"h2", "http/1.1"}, tr.TLSClientConfig.NextProtos, "the fallback client must keep its HTTP/2 ALPN offer")
		_ = c.Close()
	})

	t.Run("cleartext session URL is refused", func(t *testing.T) {
		httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		httpClient.HTTPClient.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots

		_, err := New(&Options{ServerURL: srv.URL, Token: "test-token", HTTPClient: httpClient, SessionInfo: &options.SessionInfo{
			ServerURL: "http://" + srv.Listener.Addr().String(),
			PublicKey: "unused",
		}})
		require.ErrorContains(t, err, "session server URL is not https")
	})
}

// newALPNServer starts a TLS server whose handshake supports only the given
// protocols. With none, it negotiates no protocol at all.
func newALPNServer(t *testing.T, protos []string, http2 bool) *httptest.Server {
	t.Helper()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(resp http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			_, _ = resp.Write([]byte(`{"message":"registration successful"}`))

			return
		}

		_, _ = resp.Write([]byte("interactsh server"))
	}))
	srv.EnableHTTP2 = http2
	srv.TLS = &tls.Config{NextProtos: protos} //nolint:exhaustruct,exhaustruct_v5 // only the ALPN offer matters

	if protos == nil {
		// httptest fills in its own protocols, so hand each client a config without
		srv.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cfg := srv.TLS.Clone()
			cfg.GetConfigForClient = nil
			cfg.NextProtos = nil

			return cfg, nil
		}
	}

	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv
}

// A verifying client must offer an HTTP protocol. A service on the same
// certificate that speaks another protocol, such as FTPS, refuses a client that
// offers only HTTP but accepts one that offers nothing.
func TestNewTLSVerifyOffersAnHTTPProtocol(t *testing.T) {
	t.Setenv("INTERACTSH_TLS_VERIFY", "true")

	//nolint:exhaustruct,exhaustruct_v5 // a case sets only the fields that differ from the zero value
	tests := []struct {
		name    string
		protos  []string // protocols the server supports; nil keeps ALPN off
		http2   bool
		wantErr bool
		wantH2  bool // HTTPClient2 negotiates HTTP/2
	}{
		{name: "ftp only service", protos: []string{"ftp"}, wantErr: true},
		{name: "server without ALPN"},
		{name: "http/1.1 server", protos: []string{"http/1.1"}},
		{name: "h2 server", protos: []string{"h2", "http/1.1"}, http2: true, wantH2: true},
	}
	for _, tcase := range tests { //nolint:paralleltest // t.Setenv cannot be used in a parallel test
		t.Run(tcase.name, func(t *testing.T) {
			srv := newALPNServer(t, tcase.protos, tcase.http2)

			httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())

			primary, ok := httpClient.HTTPClient.Transport.(*http.Transport)
			require.True(t, ok)

			primary.TLSClientConfig.RootCAs = roots

			//nolint:exhaustruct,exhaustruct_v5 // the other options keep their defaults
			c, err := New(&Options{ServerURL: srv.URL, Token: "test-token", HTTPClient: httpClient})
			if err == nil {
				t.Cleanup(func() { _ = c.Close() })
			}

			require.Equal(t, tcase.wantErr, err != nil, "New: %v", err)

			// the fallback client is only reached through Do, so exercise both
			// clients directly
			clients := map[string]*http.Client{"HTTPClient": httpClient.HTTPClient, "HTTPClient2": httpClient.HTTPClient2}
			for name, hc := range clients {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
				require.NoError(t, err)

				resp, err := hc.Do(req)

				if tcase.wantErr {
					require.ErrorContains(t, err, "application protocol", name)

					continue
				}

				require.NoError(t, err, name)

				_ = resp.Body.Close()

				if name == "HTTPClient2" && tcase.wantH2 {
					require.Equal(t, 2, resp.ProtoMajor, "the fallback client must keep HTTP/2")
				}
			}
		})
	}
}

func TestVerifyTLSNextProtos(t *testing.T) {
	t.Parallel()

	t.Run("no TLS config", func(t *testing.T) {
		t.Parallel()

		// a custom dialer keeps net/http from configuring HTTP/2 and a TLS config
		//nolint:exhaustruct,exhaustruct_v5 // only the dialer matters
		verifying, err := verifyTLS(&http.Transport{DialContext: (&net.Dialer{}).DialContext})
		require.NoError(t, err)
		require.NotNil(t, verifying.TLSClientConfig)
		require.Equal(t, []string{"http/1.1"}, verifying.TLSClientConfig.NextProtos)
	})
	t.Run("empty offer", func(t *testing.T) {
		t.Parallel()

		//nolint:exhaustruct,exhaustruct_v5,gosec // only the config matters, and verifyTLS must undo InsecureSkipVerify
		verifying, err := verifyTLS(&http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}})
		require.NoError(t, err)
		require.False(t, verifying.TLSClientConfig.InsecureSkipVerify)
		require.Equal(t, []string{"http/1.1"}, verifying.TLSClientConfig.NextProtos)
	})
	t.Run("caller's own offer is kept", func(t *testing.T) {
		t.Parallel()

		//nolint:exhaustruct,exhaustruct_v5 // only the config matters
		verifying, err := verifyTLS(&http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"h2"}}})
		require.NoError(t, err)
		require.Equal(t, []string{"h2"}, verifying.TLSClientConfig.NextProtos)
	})
}
