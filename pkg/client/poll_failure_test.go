package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/projectdiscovery/interactsh/pkg/types"
)

// recordingLog collects the lines a pollFailures run produces.
type recordingLog struct {
	lines []string
}

func (l *recordingLog) logf(format string, args ...any) {
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

// A run of failures is one line, however many polls it holds, and the recovery
// is one more. Every failed poll used to be dropped unless it was an
// authentication or eviction error, and those were printed on every tick.
func TestPollFailuresReportsOncePerRun(t *testing.T) {
	log := &recordingLog{}
	failures := &failureRun{
		logf:     log.logf,
		failure:  func(err error) string { return fmt.Sprintf("Could not poll interactions: %v", err) },
		recovery: "Polling works again after %d failed attempt(s)",
	}

	for i := range 5 {
		failures.failed(errors.New("connection refused"))
		require.Len(t, log.lines, 1, "line %d: one line for the whole run", i)
	}
	require.Contains(t, log.lines[0], "Could not poll interactions")
	require.Contains(t, log.lines[0], "connection refused")

	failures.recovered()
	require.Len(t, log.lines, 2)
	require.Contains(t, log.lines[1], "Polling works again after 5 failed attempt(s)")

	// a new run is reported again
	failures.failed(errors.New("connection refused"))
	require.Len(t, log.lines, 3)

	// recovery without a failure says nothing
	log = &recordingLog{}
	failures = &failureRun{
		logf:     log.logf,
		failure:  func(err error) string { return fmt.Sprintf("Could not poll interactions: %v", err) },
		recovery: "Polling works again after %d failed attempt(s)",
	}
	failures.recovered()
	require.Empty(t, log.lines)

	// a run with no recovery message ends quietly
	log = &recordingLog{}
	quiet := &failureRun{
		logf:    log.logf,
		failure: func(err error) string { return fmt.Sprintf("Could not renew the session: %v", err) },
	}
	quiet.failed(errors.New("connection refused"))
	require.Len(t, log.lines, 1)
	quiet.recovered()
	require.Len(t, log.lines, 1, "no recovery line when the run has none")
}

// The two causes that were reported before keep their own words.
func TestPollFailuresKeepsTheKnownCauses(t *testing.T) {
	for _, tt := range []struct {
		name        string
		err         error
		want        string
		keepsTrying bool
	}{
		// an evicted correlation id is not something the next poll can fix, so
		// its message does not promise that polling keeps trying
		{"auth", errAuth, "Could not authenticate to the server", true},
		{"evicted", storage.ErrCorrelationIdNotFound, "The correlation id was not found (probably evicted due to inactivity)", false},
		{"other", errors.New("boom"), "Could not poll interactions", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := &recordingLog{}
			c := &Client{secretKey: "session-secret", correlationID: "correlation-id", token: "token-value"}
			failures := &failureRun{logf: log.logf, failure: c.pollFailureLine}
			failures.failed(tt.err)
			require.Len(t, log.lines, 1)
			require.Contains(t, log.lines[0], tt.want)
			require.Equal(t, tt.keepsTrying, strings.Contains(log.lines[0], "polling keeps trying"))
		})
	}
}

// End to end: a server that answers 500 is reported once, and its recovery once,
// however many polls happen in between.
func TestStartPollingReportsOutageAndRecoveryOnce(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream is down"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":null}`))
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	log := &captureWriter{}
	c := &Client{
		serverURL:     u,
		correlationID: "cid",
		secretKey:     "sec",
		httpClient:    retryablehttp.NewClient(retryablehttp.Options{RetryMax: 0}),
		logger:        testLogger(log),
	}

	var interactions atomic.Int64
	require.NoError(t, c.StartPolling(5*time.Millisecond, func(*types.Interaction) { interactions.Add(1) }))
	t.Cleanup(func() { _ = c.StopPolling() })

	require.Eventually(t, func() bool {
		return failingLines(log.String()) > 0
	}, 2*time.Second, 5*time.Millisecond, "a failed poll must be reported")
	time.Sleep(60 * time.Millisecond) // many more failed polls
	require.Equal(t, 1, failingLines(log.String()), "one line for the whole outage: %s", log.String())

	failing.Store(false)
	require.Eventually(t, func() bool {
		return recoveryLines(log.String()) == 1
	}, 2*time.Second, 5*time.Millisecond, "the recovery must be reported once: %s", log.String())
	time.Sleep(60 * time.Millisecond) // many more good polls
	require.Equal(t, 1, recoveryLines(log.String()), "one line for the recovery: %s", log.String())
	require.Equal(t, 1, failingLines(log.String()))
}

// failingLines counts the outage lines in captured log output.
func failingLines(out string) int {
	return strings.Count(out, "Could not poll interactions")
}

// recoveryLines counts the recovery lines in captured log output.
func recoveryLines(out string) int {
	return strings.Count(out, "Polling works again after")
}

// A keep-alive attempt that cannot reach the server is reported once, and a
// registration the server refuses because the id is already registered is not
// reported at all: that answer means the session is alive.
func TestKeepAliveReportsUnreachableServerOnce(t *testing.T) {
	var (
		duplicate   atomic.Bool
		unreachable atomic.Bool
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" && unreachable.Load() {
			// drop the connection without answering: the attempt never reaches
			// the server, which is what an outage looks like from here
			if hijacker, ok := w.(http.Hijacker); ok {
				if conn, _, err := hijacker.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/register" && duplicate.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"message":"could not set id and public key: correlation-id provided already exists"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&types.RegisterResponse{Message: "registration successful"})
	}))
	t.Cleanup(ts.Close)

	log := &captureWriter{}
	c, err := New(&Options{
		ServerURL:           ts.URL,
		DisableHTTPFallback: true,
		KeepAliveInterval:   10 * time.Millisecond,
		Logger:              testLogger(log),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	// the server refuses the duplicate: the session is alive, so nothing is reported
	duplicate.Store(true)
	time.Sleep(80 * time.Millisecond)
	require.Zero(t, renewalLines(log.String()), "a duplicate rejection is not a failure to renew: %s", log.String())

	// the server stops answering: reported once however many attempts
	duplicate.Store(false)
	unreachable.Store(true)
	require.Eventually(t, func() bool {
		return renewalLines(log.String()) > 0
	}, 2*time.Second, 5*time.Millisecond, "an unreachable server must be reported")
	time.Sleep(80 * time.Millisecond)
	require.Equal(t, 1, renewalLines(log.String()), "one line for the whole outage: %s", log.String())
}

// An answer that reaches the server but does not renew the session is a failure:
// only the duplicate rejection confirms the session is alive.
func TestKeepAliveReportsServerError(t *testing.T) {
	var registrations atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/register" && registrations.Add(1) > 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("upstream is down"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&types.RegisterResponse{Message: "registration successful"})
	}))
	t.Cleanup(ts.Close)

	log := &captureWriter{}
	c, err := New(&Options{
		ServerURL:           ts.URL,
		DisableHTTPFallback: true,
		KeepAliveInterval:   10 * time.Millisecond,
		Logger:              testLogger(log),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	require.Eventually(t, func() bool {
		return renewalLines(log.String()) > 0
	}, 2*time.Second, 5*time.Millisecond, "a 500 from the renewal endpoint must be reported: %s", log.String())
	time.Sleep(60 * time.Millisecond)
	require.Equal(t, 1, renewalLines(log.String()), "one line for the run: %s", log.String())
}

// renewalLines counts the keep-alive outage lines in captured log output.
func renewalLines(out string) int {
	return strings.Count(out, "Could not renew the session")
}

// The poll request carries the correlation id and the secret key in its query,
// and a transport error quotes the URL it failed on. The failure line must not
// write the secret anywhere.
func TestPollFailureLogKeepsTheSecretOut(t *testing.T) {
	u, err := url.Parse("http://127.0.0.1:1")
	require.NoError(t, err)

	const secret = "s3cr3t-session-value"
	log := &captureWriter{}
	c := &Client{
		serverURL:     u,
		correlationID: "correlation-value",
		secretKey:     secret,
		httpClient:    retryablehttp.NewClient(retryablehttp.Options{RetryMax: 0}),
		logger:        testLogger(log),
	}

	require.NoError(t, c.StartPolling(5*time.Millisecond, func(*types.Interaction) {}))
	t.Cleanup(func() { _ = c.StopPolling() })

	require.Eventually(t, func() bool {
		return failingLines(log.String()) > 0
	}, 2*time.Second, 5*time.Millisecond, "a transport failure must be reported: %s", log.String())

	out := log.String()
	require.NotContains(t, out, secret, "the session secret must never be logged: %s", out)
	require.NotContains(t, out, "correlation-value", "the correlation id is a credential too: %s", out)
	require.Contains(t, out, "[redacted]")
}

// A poll response that does not decode is reported once per run of failures,
// not once per attempt plus once per run.
func TestPollDecodeFailureReportedOnce(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{not json"))
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	log := &captureWriter{}
	c := &Client{
		serverURL:     u,
		correlationID: "cid",
		secretKey:     "sec",
		httpClient:    retryablehttp.NewClient(retryablehttp.Options{RetryMax: 0}),
		logger:        testLogger(log),
	}

	require.NoError(t, c.StartPolling(5*time.Millisecond, func(*types.Interaction) {}))
	t.Cleanup(func() { _ = c.StopPolling() })

	require.Eventually(t, func() bool {
		return strings.Contains(log.String(), "could not decode the poll response")
	}, 2*time.Second, 5*time.Millisecond, "the decode failure must be reported: %s", log.String())
	time.Sleep(60 * time.Millisecond)

	require.Equal(t, 1, strings.Count(log.String(), "could not decode the poll response"),
		"one line for the whole run: %s", log.String())
}

// A renewal the server answers with 401 did not renew the session, so it must be
// reported rather than closing the failure run as if it had worked.
func TestKeepAliveReportsRejectedToken(t *testing.T) {
	var unauthorized atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if unauthorized.Load() && r.URL.Path == "/register" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&types.RegisterResponse{Message: "registration successful"})
	}))
	t.Cleanup(ts.Close)

	log := &captureWriter{}
	c, err := New(&Options{
		ServerURL:           ts.URL,
		DisableHTTPFallback: true,
		KeepAliveInterval:   10 * time.Millisecond,
		Logger:              testLogger(log),
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	unauthorized.Store(true)
	require.Eventually(t, func() bool {
		return renewalLines(log.String()) > 0
	}, 2*time.Second, 5*time.Millisecond, "a rejected renewal must be reported: %s", log.String())
	time.Sleep(60 * time.Millisecond)
	require.Equal(t, 1, renewalLines(log.String()), "one line for the run: %s", log.String())
	require.Contains(t, log.String(), "invalid token")
}

// Neither the server URL's password, the session secret, the correlation id nor
// the token may reach a log line.
func TestFailureLinesHideEveryCredential(t *testing.T) {
	u, err := url.Parse("https://user:server-password@interactsh.example")
	require.NoError(t, err)
	c := &Client{
		serverURL:     u,
		secretKey:     "session-secret",
		correlationID: "correlation-id",
		token:         "token-value",
	}

	renewal := c.renewalFailureLine(errors.New(`Post "https://interactsh.example/register?secret=session-secret": connection refused`))
	require.NotContains(t, renewal, "server-password")
	require.Contains(t, renewal, "user:xxxxx@interactsh.example", "the user name stays, the password does not")
	require.NotContains(t, renewal, "session-secret")
	require.Contains(t, renewal, "[redacted]")

	poll := c.pollFailureLine(errors.New(`Get "https://interactsh.example/poll?id=correlation-id&secret=session-secret": Authorization: token-value`))
	require.NotContains(t, poll, "session-secret")
	require.NotContains(t, poll, "correlation-id")
	require.NotContains(t, poll, "token-value")
}

// A credential can appear escaped in a quoted URL. A URL password containing a
// colon is escaped differently inside userinfo than in a query value, and a
// hand-edited session secret can contain a quote.
func TestRedactSessionValuesCoversEscapedForms(t *testing.T) {
	u, err := url.Parse("https://user:pa:ss:word@interactsh.example")
	require.NoError(t, err)
	const secret = `quoted"secret`
	c := &Client{serverURL: u, secretKey: secret, correlationID: "correlation-id", token: "token-value"}

	escapedPassword := url.UserPassword("", "pa:ss:word").String() // :pa%3Ass%3Aword@
	message := `Post "https://user` + escapedPassword + `interactsh.example/register?secret=` +
		url.QueryEscape(secret) + `": connection refused`

	got := c.redactSessionValues(message)
	require.NotContains(t, got, "pa%3Ass%3Aword", "the escaped URL password must go")
	require.NotContains(t, got, "pa:ss:word", "the raw URL password must go")
	require.NotContains(t, got, url.QueryEscape(secret), "the escaped secret must go")
	require.Contains(t, got, redactedValue)
}
