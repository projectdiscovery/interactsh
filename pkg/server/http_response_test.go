package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/stretchr/testify/require"
)

// recordingStorage keeps every interaction handed to the store, unencrypted.
type recordingStorage struct {
	storage.Storage
	mu    sync.Mutex
	items []Interaction
}

func (r *recordingStorage) record(data []byte) {
	var in Interaction
	if err := json.Unmarshal(data, &in); err == nil {
		r.mu.Lock()
		r.items = append(r.items, in)
		r.mu.Unlock()
	}
}

func (r *recordingStorage) AddInteraction(correlationID string, data []byte) error {
	r.record(data)
	return nil
}

func (r *recordingStorage) AddInteractionWithId(id string, data []byte) error {
	r.record(data)
	return nil
}

func newLoggedHTTPServer(t *testing.T, opts *Options) (*HTTPServer, *recordingStorage) {
	t.Helper()
	store := &recordingStorage{Storage: newTestStorage(t)}
	opts.Domains = []string{"example.com"}
	opts.Storage = store
	opts.OriginURL = "*"
	opts.CorrelationIdLength = 3
	opts.CorrelationIdNonceLength = 3
	opts.Stats = &Metrics{}
	h, err := NewHTTPServer(opts)
	require.NoError(t, err)
	return h, store
}

// With -origin-ip-header, every other interaction records the header value as
// the remote address. The root TLD record shadowed that with the socket peer.
func TestRootTLDInteractionHonorsOriginIPHeader(t *testing.T) {
	h, store := newLoggedHTTPServer(t, &Options{RootTLD: true, OriginIPHeader: "X-Real-IP"})

	req := httptest.NewRequest(http.MethodGet, "http://abc123.example.com/", nil)
	req.RemoteAddr = "10.0.0.1:4444"
	req.Header.Set("X-Real-IP", "203.0.113.9")
	h.nontlsserver.Handler.ServeHTTP(httptest.NewRecorder(), req)

	require.NotEmpty(t, store.items)
	for _, in := range store.items {
		require.Equal(t, "203.0.113.9", in.RemoteAddress, "%+v", in.UniqueID)
	}
}
