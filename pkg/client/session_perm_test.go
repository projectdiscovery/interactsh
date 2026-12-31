package client

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The session file holds the RSA private key, so it must not be readable by
// other users.
func TestSaveSessionToIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix file modes")
	}
	c, _ := newTestClient(t)
	file := filepath.Join(t.TempDir(), "session.yaml")
	require.NoError(t, c.SaveSessionTo(file))
	info, err := os.Stat(file)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0o077, "session file mode is %v", info.Mode().Perm())
}

const sessionFileName = "session.yaml"

func dirNames(t *testing.T, dir string) []string {
	t.Helper()

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}

	return names
}

// Saving over a session file writes through a symlink, as a plain write does,
// and leaves nothing behind but the file.
func TestSaveSessionToFollowsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}

	t.Parallel()

	sessionClient, _ := newTestClient(t)
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.yaml")
	link := filepath.Join(dir, "link.yaml")

	require.NoError(t, os.WriteFile(realFile, []byte("stale"), 0o600))
	require.NoError(t, os.Symlink(realFile, link))

	require.NoError(t, sessionClient.SaveSessionTo(link))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the symlink was replaced by a regular file")

	data, err := os.ReadFile(realFile) //nolint:gosec // a path in the test's temporary directory
	require.NoError(t, err)
	require.Contains(t, string(data), sessionClient.correlationID)
	require.ElementsMatch(t, []string{"real.yaml", "link.yaml"}, dirNames(t, dir))
}

func TestSaveSessionToLeavesNoTempFile(t *testing.T) {
	t.Parallel()

	sessionClient, _ := newTestClient(t)
	dir := t.TempDir()
	file := filepath.Join(dir, sessionFileName)
	require.NoError(t, sessionClient.SaveSessionTo(file))
	require.NoError(t, sessionClient.SaveSessionTo(file))
	require.Equal(t, []string{sessionFileName}, dirNames(t, dir))

	missing := filepath.Join(dir, "no-such-dir", sessionFileName)
	require.Error(t, sessionClient.SaveSessionTo(missing))
	require.Equal(t, []string{sessionFileName}, dirNames(t, dir))
}

// A session file that is writable but sits in a directory that is not must
// still be saved, as before the file was replaced through a temporary file.
func TestSaveSessionToWritableFileInReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs unix permissions and a non-root user")
	}

	t.Parallel()

	sessionClient, _ := newTestClient(t)
	dir := t.TempDir()
	file := filepath.Join(dir, sessionFileName)
	require.NoError(t, os.WriteFile(file, []byte("stale"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500))       //nolint:gosec // the test needs a read-only directory
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // the directory must be removable

	require.NoError(t, sessionClient.SaveSessionTo(file))

	data, err := os.ReadFile(file) //nolint:gosec // a path in the test's temporary directory
	require.NoError(t, err)
	require.Contains(t, string(data), sessionClient.correlationID)
	require.Equal(t, []string{sessionFileName}, dirNames(t, dir))
}

// A dangling symlink is not resolved: the save creates its target, as a plain
// write does, and the link stays.
func TestSaveSessionToDanglingSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges")
	}

	t.Parallel()

	sessionClient, _ := newTestClient(t)
	dir := t.TempDir()
	target := filepath.Join(dir, "target.yaml")
	link := filepath.Join(dir, "link.yaml")
	require.NoError(t, os.Symlink(target, link))

	require.NoError(t, sessionClient.SaveSessionTo(link))

	info, err := os.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, info.Mode()&os.ModeSymlink, "the symlink was replaced by a regular file")

	data, err := os.ReadFile(target) //nolint:gosec // a path in the test's temporary directory
	require.NoError(t, err)
	require.Contains(t, string(data), sessionClient.correlationID)
	require.ElementsMatch(t, []string{"target.yaml", "link.yaml"}, dirNames(t, dir))
}

// A failure to create the temporary file other than a refused permission must
// not fall back to truncating the file, which is how a full disk loses it. The
// file name is too long for the temporary name that goes with it.
func TestSaveSessionToKeepsFileWhenTempFileCannotBeCreated(t *testing.T) {
	t.Parallel()

	sessionClient, _ := newTestClient(t)
	dir := t.TempDir()
	file := filepath.Join(dir, strings.Repeat("s", 250))
	require.NoError(t, os.WriteFile(file, []byte("previous"), 0o600))

	require.Error(t, sessionClient.SaveSessionTo(file))

	data, err := os.ReadFile(file) //nolint:gosec // a path in the test's temporary directory
	require.NoError(t, err)
	require.Equal(t, "previous", string(data))
}
