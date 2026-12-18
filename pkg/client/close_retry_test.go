package client

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCloseCanBeRetriedAfterFailedDeregister(t *testing.T) {
	var deregisterOK atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/deregister":
			if !deregisterOK.Load() {
				http.Error(w, "try later", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)

	c, err := New(&Options{ServerURL: srv.URL, Token: "test-token"})
	require.NoError(t, err)

	require.Error(t, c.Close(), "deregister is refused")
	require.NotPanics(t, func() {
		require.Error(t, c.Close(), "still refused")
	})

	deregisterOK.Store(true)
	require.NoError(t, c.Close())
	require.Error(t, c.Close(), "already closed")
}
