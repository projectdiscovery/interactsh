package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require" //nolint:depguard // test dependency
)

func skipWithoutUnixPermissions(t *testing.T) {
	t.Helper()

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions and a non-root user")
	}
}

// The output file holds decrypted interactions, which can include credentials,
// so it must not be readable by other users whatever the umask.
func TestCreateOutputFile(t *testing.T) {
	skipWithoutUnixPermissions(t)
	t.Parallel()

	t.Run("new file is private", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "out.txt")
		file, err := createOutputFile(path)
		require.NoError(t, err)
		require.NoError(t, file.Close())

		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("existing file keeps its mode and is truncated", func(t *testing.T) {
		t.Parallel()

		path := filepath.Join(t.TempDir(), "out.txt")
		require.NoError(t, os.WriteFile(path, []byte("old output"), 0o600))
		require.NoError(t, os.Chmod(path, 0o644)) //nolint:gosec // the test needs a readable file

		file, err := createOutputFile(path)
		require.NoError(t, err)
		require.NoError(t, file.Close())

		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o644), info.Mode().Perm())
		require.Zero(t, info.Size())
	})

	t.Run("device files still open", func(t *testing.T) {
		t.Parallel()

		file, err := createOutputFile(os.DevNull)
		require.NoError(t, err)
		require.NoError(t, file.Close())
	})
}
