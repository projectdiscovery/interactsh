package client

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/interactsh/pkg/options"
	"github.com/projectdiscovery/interactsh/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestNewAcceptsServerURLWithOptionalTrailingSlash(t *testing.T) {
	var registrationCount atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "//register":
			// Some deployments canonicalize this path with a redirect that drops the POST body.
			http.Redirect(w, r, "/register", http.StatusMovedPermanently)
		case "/register", "/base%2F/register":
			request := &types.RegisterRequest{}
			if err := json.NewDecoder(r.Body).Decode(request); err != nil {
				http.Error(w, fmt.Sprintf(`{"error":"could not decode json body: %s"}`, err), http.StatusBadRequest)
				return
			}
			registrationCount.Add(1)
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			_, _ = w.Write([]byte(`{"data":[],"extra":[],"aes_key":""}`))
		case "/deregister", "/base%2F/deregister":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})

	testServer := httptest.NewTLSServer(handler)
	t.Cleanup(testServer.Close)

	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
	httpClient.HTTPClient = testServer.Client()

	for _, test := range []struct {
		name   string
		suffix string
	}{
		{name: "without trailing slash"},
		{name: "with trailing slash", suffix: "/"},
		{name: "with percent-encoded slash", suffix: "/base%2F/"},
	} {
		t.Run(test.name, func(t *testing.T) {
			interactshClient, err := New(&Options{
				ServerURL:           testServer.URL + test.suffix,
				DisableHTTPFallback: true,
				HTTPClient:          httpClient,
			})
			require.NoError(t, err)
			require.NoError(t, interactshClient.Close())
		})
	}

	t.Run("resumed session with trailing slash", func(t *testing.T) {
		originalClient, err := New(&Options{
			ServerURL:           testServer.URL,
			DisableHTTPFallback: true,
			HTTPClient:          httpClient,
		})
		require.NoError(t, err)

		publicKey, err := encodePublicKey(originalClient.pubKey)
		require.NoError(t, err)
		sessionInfo := &options.SessionInfo{
			ServerURL:     testServer.URL + "/",
			PrivateKey:    string(x509.MarshalPKCS1PrivateKey(originalClient.privKey)),
			CorrelationID: originalClient.correlationID,
			SecretKey:     originalClient.secretKey,
			PublicKey:     publicKey,
		}
		require.NoError(t, originalClient.Close())

		registrationsBeforeResume := registrationCount.Load()
		resumedClient, err := New(&Options{
			SessionInfo: sessionInfo,
			HTTPClient:  httpClient,
		})
		require.NoError(t, err)
		require.Equal(t, registrationsBeforeResume+1, registrationCount.Load())
		require.NoError(t, resumedClient.getInteractions(func(*types.Interaction) {}))
		require.NoError(t, resumedClient.Close())
	})
}

type testBufferWriter struct {
	buf bytes.Buffer
}

func (w *testBufferWriter) Write(data []byte, level levels.Level) {
	w.buf.Write(data)
}

func TestClient_CustomLogger(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/deregister":
			w.WriteHeader(http.StatusOK)
		case "/poll":
			// Return invalid JSON to trigger a poll decode error
			_, _ = w.Write([]byte(`invalid json`))
		default:
			http.NotFound(w, r)
		}
	})

	testServer := httptest.NewTLSServer(handler)
	t.Cleanup(testServer.Close)

	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
	httpClient.HTTPClient = testServer.Client()

	t.Run("defaults to gologger.DefaultLogger when nil", func(t *testing.T) {
		c, err := New(&Options{
			ServerURL:           testServer.URL,
			DisableHTTPFallback: true,
			HTTPClient:          httpClient,
		})
		require.NoError(t, err)
		require.Equal(t, gologger.DefaultLogger, c.logger)
		require.NoError(t, c.Close())
	})

	t.Run("uses custom caller logger when specified", func(t *testing.T) {
		bw := &testBufferWriter{}
		customLogger := &gologger.Logger{}
		customLogger.SetFormatter(formatter.NewCLI(false))
		customLogger.SetWriter(bw)
		customLogger.SetMaxLevel(levels.LevelVerbose)

		c, err := New(&Options{
			ServerURL:           testServer.URL,
			DisableHTTPFallback: true,
			HTTPClient:          httpClient,
			Logger:              customLogger,
		})
		require.NoError(t, err)
		require.Equal(t, customLogger, c.logger)

		// Poll returns invalid JSON, which should log to customLogger
		err = c.getInteractions(func(*types.Interaction) {})
		require.Error(t, err)
		require.Contains(t, bw.buf.String(), "Could not decode interactions")

		require.NoError(t, c.Close())
	})
}

func TestStartPollingRejectsNonPositiveDuration(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/deregister":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})

	testServer := httptest.NewTLSServer(handler)
	t.Cleanup(testServer.Close)

	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
	httpClient.HTTPClient = testServer.Client()

	c, err := New(&Options{
		ServerURL:           testServer.URL,
		DisableHTTPFallback: true,
		HTTPClient:          httpClient,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	require.Error(t, c.StartPolling(0, func(*types.Interaction) {}))
	require.Equal(t, Idle, c.State.Load())

	require.Error(t, c.StartPolling(-time.Second, func(*types.Interaction) {}))
	require.Equal(t, Idle, c.State.Load())
}

func TestStartPollingStartAndStop(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			_, _ = w.Write([]byte(`{"data":[],"extra":[],"aes_key":""}`))
		case "/deregister":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})

	testServer := httptest.NewTLSServer(handler)
	t.Cleanup(testServer.Close)

	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
	httpClient.HTTPClient = testServer.Client()

	c, err := New(&Options{
		ServerURL:           testServer.URL,
		DisableHTTPFallback: true,
		HTTPClient:          httpClient,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	require.NoError(t, c.StartPolling(20*time.Millisecond, func(*types.Interaction) {}))
	require.Equal(t, Polling, c.State.Load())
	require.NoError(t, c.StopPolling())
	require.Equal(t, Idle, c.State.Load())
}

func TestStartPollingRapidRestart(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			_, _ = w.Write([]byte(`{"message":"registration successful"}`))
		case "/poll":
			_, _ = w.Write([]byte(`{"data":[],"extra":[],"aes_key":""}`))
		case "/deregister":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	})

	testServer := httptest.NewTLSServer(handler)
	t.Cleanup(testServer.Close)

	httpClient := retryablehttp.NewClient(retryablehttp.DefaultOptionsSpraying)
	httpClient.HTTPClient = testServer.Client()

	c, err := New(&Options{
		ServerURL:           testServer.URL,
		DisableHTTPFallback: true,
		HTTPClient:          httpClient,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	require.NoError(t, c.StartPolling(10*time.Millisecond, func(*types.Interaction) {}))
	require.NoError(t, c.StopPolling())
	require.NoError(t, c.StartPolling(10*time.Millisecond, func(*types.Interaction) {}))
	time.Sleep(30 * time.Millisecond)
	require.NoError(t, c.StopPolling())
	require.Equal(t, Idle, c.State.Load())
}

// blockedInPoll reports whether a goroutine is waiting for the read lock inside
// pollUnlessStopped.
func blockedInPoll() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]

	for g := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(g, "sync.RWMutex.RLock") && strings.Contains(g, "(*Client).pollUnlessStopped") {
			return true
		}
	}

	return false
}

// A poll that is due while StopPolling holds the lock must not run once
// StopPolling returns: the server has already deleted what it would fetch, and
// the stopped callback would receive it.
//
//nolint:paralleltest // the stack scan must not see the pollers of other tests
func TestStopPollingIsFinalForAPollWaitingForTheLock(t *testing.T) {
	var (
		polls     atomic.Int64
		delivered atomic.Int64
		started   = make(chan struct{})
		release   = make(chan struct{})
	)
	//nolint:exhaustruct,exhaustruct_v5 // the other options keep their defaults
	httpClient := retryablehttp.NewClient(retryablehttp.Options{RetryMax: 0})
	httpClient.HTTPClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		if polls.Add(1) == 1 {
			close(started)
			<-release
		}

		//nolint:exhaustruct,exhaustruct_v5 // a response needs only a status and a body
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"extra":["{\"protocol\":\"dns\"}"]}`)),
		}, nil
	})
	//nolint:exhaustruct,exhaustruct_v5 // a polling client needs only these fields, as in the other tests
	poller := &Client{
		serverURL:     &url.URL{Scheme: "https", Host: "oast.example.com"}, //nolint:exhaustruct,exhaustruct_v5 // host
		correlationID: "cid",
		secretKey:     "sec",
		httpClient:    httpClient,
		logger:        gologger.DefaultLogger,
	}
	callback := func(*types.Interaction) { delivered.Add(1) }

	require.NoError(t, poller.StartPolling(time.Millisecond, callback))
	<-started

	// Stand in for a second poll, so that StopPolling has to wait for a reader
	// while the first one finishes.
	poller.busy.RLock()

	stopped := make(chan error, 1)

	go func() { stopped <- poller.StopPolling() }()

	// TryRLock fails once a writer is waiting.
	for poller.busy.TryRLock() {
		poller.busy.RUnlock()
		runtime.Gosched()
	}

	// The first poll ends and the ticker is due again. The poller now waits for
	// the read lock behind StopPolling, which waits for ours.
	close(release)

	deadline := time.Now().Add(10 * time.Second)

	for !blockedInPoll() {
		require.True(t, time.Now().Before(deadline), "the poller never waited for the lock")
		runtime.Gosched()
	}

	poller.busy.RUnlock()
	require.NoError(t, <-stopped)

	// Whatever read lock the poller holds is released only after it decided
	// whether to poll.
	poller.busy.Lock()
	poller.busy.Unlock() //nolint:staticcheck // SA2001: the empty critical section waits for the poller

	require.Equal(t, int64(1), polls.Load(), "a poll started after StopPolling returned")
	require.Equal(t, int64(1), delivered.Load(), "a callback ran after StopPolling returned")
}
