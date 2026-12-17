package client

import (
	"os"
	"path/filepath"
	"runtime"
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
