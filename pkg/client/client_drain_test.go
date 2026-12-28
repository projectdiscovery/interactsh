package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/interactsh/pkg/types"
)

type trackingBody struct {
	io.ReadCloser
	closed          atomic.Bool
	readBeforeClose atomic.Int64
}

func (b *trackingBody) Read(p []byte) (int, error) {
	if b.closed.Load() {
		return 0, http.ErrBodyReadAfterClose
	}
	n, err := b.ReadCloser.Read(p)
	b.readBeforeClose.Add(int64(n))
	return n, err
}

func (b *trackingBody) Close() error {
	b.closed.Store(true)
	return b.ReadCloser.Close()
}

func TestGetInteractionsDrainsBodyBeforeClose(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write(payload)
	}))
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var body *trackingBody
	httpClient := retryablehttp.NewClient(retryablehttp.Options{RetryMax: 0})
	base := srv.Client().Transport
	httpClient.HTTPClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(req)
		if err != nil {
			return nil, err
		}
		body = &trackingBody{ReadCloser: resp.Body}
		resp.Body = body
		return resp, nil
	})

	c := &Client{
		serverURL:     u,
		correlationID: "cid",
		secretKey:     "sec",
		privKey:       priv,
		pubKey:        &priv.PublicKey,
		httpClient:    httpClient,
		logger:        gologger.DefaultLogger,
	}

	err = c.getInteractions(func(*types.Interaction) {})
	require.ErrorIs(t, err, errAuth)
	require.NotNil(t, body)
	require.Equal(t, int64(len(payload)), body.readBeforeClose.Load(), "response body must be drained before Close()")
	require.True(t, body.closed.Load(), "response body must be closed")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type stalledBody struct {
	ctx    context.Context
	closed atomic.Bool
}

func (b *stalledBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *stalledBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestDrainAndCloseCapsBytes(t *testing.T) {
	large := bytes.Repeat([]byte("y"), 128*1024)
	body := &trackingBody{ReadCloser: io.NopCloser(bytes.NewReader(large))}
	resp := &http.Response{Body: body}
	_, cancel := context.WithCancel(context.Background())
	defer cancel()

	drainAndClose(resp, cancel)
	require.Equal(t, int64(64*1024), body.readBeforeClose.Load())
	require.True(t, body.closed.Load())
}

func TestDrainAndCloseCancelsStalledBody(t *testing.T) {
	saved := verifyDrainTimeout
	verifyDrainTimeout = 50 * time.Millisecond
	t.Cleanup(func() { verifyDrainTimeout = saved })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &stalledBody{ctx: ctx}
	resp := &http.Response{Body: body}

	start := time.Now()
	drainAndClose(resp, cancel)
	require.Less(t, time.Since(start), 2*time.Second)
	require.ErrorIs(t, ctx.Err(), context.Canceled)
	require.True(t, body.closed.Load())
}
