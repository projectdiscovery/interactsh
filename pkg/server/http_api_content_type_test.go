package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestJSONHandlerContentType pins the headers the JSON handlers of the HTTP API
// reply with. jsonBody, registerHandler, uploadHandler and metricsHandler all
// set them, and a client reading a body as JSON is entitled to the same pair
// from every endpoint.
func TestJSONHandlerContentType(t *testing.T) {
	const (
		wantType  = "application/json; charset=utf-8"
		correlID  = "abcdefghij0123456789"
		secretKey = "secret-key"
		freshID   = "0123456789abcdefghij"
	)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pubBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	publicKey := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes}))

	store := newTestStorage(t)
	require.NoError(t, store.SetIDPublicKey(correlID, secretKey, publicKey))

	h, err := NewHTTPServer(&Options{
		Domains:                  []string{"example.com"},
		Storage:                  store,
		OriginURL:                "*",
		CorrelationIdLength:      20,
		CorrelationIdNonceLength: 13,
		Stats:                    &Metrics{},
	})
	require.NoError(t, err)

	registerBody, err := json.Marshal(&RegisterRequest{
		PublicKey:     publicKey,
		SecretKey:     secretKey,
		CorrelationID: freshID,
	})
	require.NoError(t, err)

	tests := []struct {
		name   string
		method string
		target string
		body   []byte
		status int
	}{
		{name: "poll", method: http.MethodGet, target: "/poll?id=" + correlID + "&secret=" + secretKey, status: http.StatusOK},
		{name: "poll missing id", method: http.MethodGet, target: "/poll?secret=" + secretKey, status: http.StatusBadRequest},
		{name: "register", method: http.MethodPost, target: "/register", body: registerBody, status: http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, tt.target, bytes.NewReader(tt.body))
			w := httptest.NewRecorder()
			// Through the real router, so the CORS middleware runs too.
			h.tlsserver.Handler.ServeHTTP(w, req)

			resp := w.Result()
			require.Equal(t, tt.status, resp.StatusCode)
			require.Equal(t, wantType, resp.Header.Get("Content-Type"))
			require.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
		})
	}
}
