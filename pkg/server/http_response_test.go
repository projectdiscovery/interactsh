package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

// The stored raw response has to match what the client received, including
// headers the handler sets while writing the body.
func TestStoredRawResponseIncludesContentTypeOfJSONAndXML(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"/x.json", "Content-Type: application/json"},
		{"/x.xml", "Content-Type: application/xml"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			h, store := newLoggedHTTPServer(t, &Options{})

			req := httptest.NewRequest(http.MethodGet, "http://abc345.example.com"+tc.path, nil)
			req.Host = "abc345.example.com"
			w := httptest.NewRecorder()
			h.nontlsserver.Handler.ServeHTTP(w, req)
			require.Contains(t, w.Header().Get("Content-Type"), strings.TrimPrefix(tc.want, "Content-Type: "))

			require.NotEmpty(t, store.items)
			require.Contains(t, store.items[0].RawResponse, tc.want)
		})
	}
}
