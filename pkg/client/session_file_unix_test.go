//go:build unix

//nolint:testpackage // the tests use unexported helpers
package client

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require" //nolint:depguard // test dependency
)

// A session file that is not a regular file, such as a FIFO or a device, is
// written in place: replacing it would break whatever reads it.
func TestSaveSessionToWritesSpecialFileInPlace(t *testing.T) {
	t.Parallel()

	sessionClient, _ := newTestClient(t)
	fifo := filepath.Join(t.TempDir(), "session.fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))

	received := make(chan string, 1)

	go func() {
		data, err := os.ReadFile(fifo) //nolint:gosec // a path in the test's temporary directory
		if err != nil {
			data = []byte(err.Error())
		}

		received <- string(data)
	}()

	saved := make(chan error, 1)

	go func() { saved <- sessionClient.SaveSessionTo(fifo) }()

	select {
	case err := <-saved:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("SaveSessionTo did not return")
	}

	info, err := os.Lstat(fifo)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeNamedPipe, "the FIFO was replaced by a regular file")

	select {
	case data := <-received:
		require.Contains(t, data, sessionClient.correlationID)
	case <-time.After(10 * time.Second):
		t.Fatal("the reader of the FIFO got nothing")
	}
}
