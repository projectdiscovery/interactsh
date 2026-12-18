package client

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/stretchr/testify/require"
)

// A session file carries two pieces of crypto material that must both be
// parseable: the public key the server encrypts responses to, and the private
// key the client decrypts them with. New reports a public key it cannot decode,
// but a private key it cannot parse was ignored, leaving privKey nil -- and
// every later use of it (decryption while polling, MarshalPKCS1PrivateKey while
// saving the session) dereferences nil.
func TestNewRejectsUnparsableSessionKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"message":"registration successful"}`))
	}))
	t.Cleanup(srv.Close)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	validPublicKey, err := encodePublicKey(&priv.PublicKey)
	require.NoError(t, err)
	validPrivateKey := string(x509.MarshalPKCS1PrivateKey(priv))

	for _, tc := range []struct {
		name          string
		session       *options.SessionInfo
		expectedError string
	}{
		{
			name: "private-key",
			session: &options.SessionInfo{
				ServerURL:     srv.URL,
				PrivateKey:    "not-a-pkcs1-private-key",
				PublicKey:     validPublicKey,
				CorrelationID: "00000000000000000000",
				SecretKey:     "secret",
			},
			expectedError: "private key",
		},
		{
			name: "public-key",
			session: &options.SessionInfo{
				ServerURL:     srv.URL,
				PrivateKey:    validPrivateKey,
				PublicKey:     "not-a-public-key",
				CorrelationID: "00000000000000000000",
				SecretKey:     "secret",
			},
			expectedError: "public key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var client *Client
			var err error
			require.NotPanics(t, func() {
				client, err = New(&Options{ServerURL: srv.URL, Token: "test-token", SessionInfo: tc.session})
			})
			require.Error(t, err, "an unparsable %s in the session file must be reported", tc.name)
			require.Contains(t, err.Error(), tc.expectedError)
			require.Nil(t, client)
		})
	}
}
