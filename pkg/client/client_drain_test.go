package client

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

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
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
