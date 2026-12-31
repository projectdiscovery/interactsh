//go:build unix

//nolint:testpackage // the tests use unexported helpers
package client

import (
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require" //nolint:depguard // test dependency
)

// A save that fails part-way, such as on a full disk, must leave the previous
// session file as it was: it is the only copy of the session's keys. The file
// size limit stands in for the full disk. It covers the whole process, including
// the log that go test keeps, so the test sets it in a subprocess.
func TestSaveSessionToKeepsPreviousFileOnWriteError(t *testing.T) { //nolint:paralleltest // a process-wide limit
	const limitedEnv = "INTERACTSH_TEST_FILE_SIZE_LIMIT"
	if os.Getenv(limitedEnv) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$") //nolint:gosec // this test binary

		cmd.Env = append(os.Environ(), limitedEnv+"=1")

		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))

		return
	}

	sessionClient, _ := newTestClient(t)
	dir := t.TempDir()
	file := filepath.Join(dir, sessionFileName)

	const previous = "previous session"

	require.NoError(t, os.WriteFile(file, []byte(previous), 0o600))

	var limit syscall.Rlimit

	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit))
	signal.Ignore(syscall.SIGXFSZ)

	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: 64, Max: limit.Max}))

	err := sessionClient.SaveSessionTo(file)

	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit))
	signal.Reset(syscall.SIGXFSZ)

	require.Error(t, err)

	data, readErr := os.ReadFile(file) //nolint:gosec // a path in the test's temporary directory
	require.NoError(t, readErr)
	require.Equal(t, previous, string(data))
	require.Equal(t, []string{sessionFileName}, dirNames(t, dir))
}
