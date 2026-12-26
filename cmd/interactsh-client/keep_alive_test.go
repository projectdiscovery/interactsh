package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/interactsh/pkg/client"
	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestKeepAliveIntervalFlagRenewsSession(t *testing.T) {
	var registrations atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" {
			registrations.Add(1)
			_ = json.NewEncoder(w).Encode(&types.RegisterResponse{Message: "registration successful"})
		}
	}))
	t.Cleanup(ts.Close)

	c, err := client.New(newClientOptions(&options.CLIClientOptions{
		ServerURL:           ts.URL,
		DisableHTTPFallback: true,
		KeepAliveInterval:   20 * time.Millisecond,
	}, nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	require.Eventually(t, func() bool { return registrations.Load() >= 3 }, 5*time.Second, 10*time.Millisecond)
}
