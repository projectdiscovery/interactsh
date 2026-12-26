package server

import (
	"errors"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/stretchr/testify/require"
)

// failingLookupStorage answers every GetCacheItem with err.
type failingLookupStorage struct {
	storage.Storage
	err error
}

func (f failingLookupStorage) GetCacheItem(string) (*storage.CorrelationData, error) {
	return nil, f.err
}

type captureWriter struct {
	mu   sync.Mutex
	logs []string
}

func (c *captureWriter) Write(data []byte, _ levels.Level) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logs = append(c.logs, string(data))
}

func TestIsRegisteredCorrelationIDLogsLookupFailures(t *testing.T) {
	capture := &captureWriter{}
	gologger.DefaultLogger.SetWriter(capture)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	miss := &Options{Storage: failingLookupStorage{err: storage.ErrCorrelationIdNotFound}}
	require.False(t, miss.isRegisteredCorrelationID("abc"))
	require.Empty(t, capture.logs, "a miss is not an error")

	broken := &Options{Storage: failingLookupStorage{err: errors.New("redis HGetAll failed: connection refused")}}
	require.False(t, broken.isRegisteredCorrelationID("abc"))
	require.Len(t, capture.logs, 1)
	require.Contains(t, capture.logs[0], "connection refused")
}

func TestStorageCacheMissIsErrCorrelationIdNotFound(t *testing.T) {
	_, err := newTestStorage(t).GetCacheItem("unknown")
	require.ErrorIs(t, err, storage.ErrCorrelationIdNotFound)
}
