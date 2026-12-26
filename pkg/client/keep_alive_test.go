package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestCloseWaitsForPendingKeepAlive(t *testing.T) {
	var (
		mu       sync.Mutex
		requests int
		handled  []string
	)
	renewing := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			mu.Lock()
			requests++
			n := requests
			mu.Unlock()
			if n == 2 {
				close(renewing)
				time.Sleep(200 * time.Millisecond)
			}
		}
		mu.Lock()
		handled = append(handled, r.URL.Path)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(&types.RegisterResponse{Message: "registration successful"})
	}))
	t.Cleanup(ts.Close)

	c, err := New(&Options{ServerURL: ts.URL, DisableHTTPFallback: true, KeepAliveInterval: 20 * time.Millisecond})
	require.NoError(t, err)
	<-renewing
	require.NoError(t, c.Close())

	time.Sleep(300 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "/deregister", handled[len(handled)-1])
}
