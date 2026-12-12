package server

import (
	"errors"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/interactsh/pkg/settings"
	"github.com/projectdiscovery/interactsh/pkg/storage"
	"github.com/stretchr/testify/require"
)

func TestIsCorrelationID_DefaultLengths(t *testing.T) {
	opts := &Options{
		CorrelationIdLength:      settings.CorrelationIdLengthDefault,
		CorrelationIdNonceLength: settings.CorrelationIdNonceLengthDefault,
	}

	require.True(t, opts.isCorrelationID("c6rj61aciaeutn2ae680cg5ugboyyyyyn"))
	require.False(t, opts.isCorrelationID("too-short"))
	require.False(t, opts.isCorrelationID("c6rj61aciaeutn2ae680cg5ugboyyyy!!"))
}

func TestIsCorrelationID_ShortLengthsRejectDomainLabelFalsePositives(t *testing.T) {
	opts := &Options{CorrelationIdLength: 3, CorrelationIdNonceLength: 3}

	const exampleLabel = "example"
	candidates := []string{exampleLabel[:6], exampleLabel[1:7], "google"}
	for _, candidate := range candidates {
		require.False(t, opts.isCorrelationID(candidate), "%q must not be treated as a correlation id", candidate)
	}

	require.True(t, opts.isCorrelationID("d82yyy"), "valid xid+zbase32 preamble must still match")
}

func TestIsCorrelationID_AlphabetBoundaries(t *testing.T) {
	opts := &Options{CorrelationIdLength: 3, CorrelationIdNonceLength: 3}

	require.False(t, opts.isCorrelationID("xyzbnd"), "xid prefix must reject chars outside 0-9a-v")
	require.False(t, opts.isCorrelationID("abclmv"), "zbase32 suffix must reject chars outside its alphabet")
}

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
