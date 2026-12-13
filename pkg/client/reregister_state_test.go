package client

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func newTestClient(t *testing.T) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	c, err := New(&Options{ServerURL: srv.URL, Token: "test-token"})
	require.NoError(t, err)
	return c, srv
}

// The keep-alive routine re-registers the session. When the server accepts it
// (for example after evicting the session) that must not flip a polling client
// back to idle, which makes the polling loop exit without any error.
func TestReRegistrationKeepsPollingState(t *testing.T) {
	c, srv := newTestClient(t)
	c.State.Store(Polling)
	payload, err := encodeRegistrationRequest("pk", c.secretKey, c.correlationID)
	require.NoError(t, err)
	require.NoError(t, c.performRegistration(srv.URL, payload))
	require.Equal(t, Polling, c.State.Load())
}
