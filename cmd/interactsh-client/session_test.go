package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/interactsh/pkg/client" //nolint:depguard // test dependency
	"github.com/projectdiscovery/interactsh/pkg/types"  //nolint:depguard // test dependency
	"github.com/projectdiscovery/retryablehttp-go"      //nolint:depguard // test dependency
	"github.com/stretchr/testify/require"               //nolint:depguard // test dependency
)

const (
	registerPath   = "/register"
	deregisterPath = "/deregister"
	registeredMsg  = "registration successful"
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

func TestLoadSession(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		return path
	}

	t.Run("no file asked for", func(t *testing.T) {
		t.Parallel()

		info, err := loadSession("")
		require.NoError(t, err)
		require.Nil(t, info)
	})

	// These all mean a new session.
	for name, path := range map[string]string{
		"missing":         filepath.Join(dir, "missing.yaml"),
		"empty":           write("empty.yaml", ""),
		"only whitespace": write("blank.yaml", "\n  \n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			info, err := loadSession(path)
			require.NoError(t, err)
			require.Nil(t, info)
		})
	}

	t.Run("saved session", func(t *testing.T) {
		t.Parallel()

		path := write("ok.yaml", "server-url: https://oast.test\ncorrelation-id: abc\nnotes:\n  abc: hello\n")
		info, err := loadSession(path)
		require.NoError(t, err)
		require.Equal(t, "abc", info.CorrelationID)
		require.Equal(t, "https://oast.test", info.ServerURL)
		require.Equal(t, map[string]string{"abc": "hello"}, info.Notes)
	})
}

// Saving the new session would overwrite these, so they must stop the run.
func TestLoadSessionFailures(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

		return path
	}

	t.Run("unparseable file is an error", func(t *testing.T) {
		t.Parallel()

		_, err := loadSession(write("garbage.yaml", "server-url: [unclosed\n\tnot yaml"))
		require.Error(t, err)
	})

	t.Run("directory is an error", func(t *testing.T) {
		t.Parallel()

		_, err := loadSession(dir)
		require.Error(t, err)
	})

	t.Run("unreadable file is an error", func(t *testing.T) {
		skipWithoutUnixPermissions(t)
		t.Parallel()

		path := write("locked.yaml", "correlation-id: abc\n")
		require.NoError(t, os.Chmod(path, 0))
		t.Cleanup(func() { _ = os.Chmod(path, 0o600) })

		_, err := loadSession(path)
		require.Error(t, err)
	})
}

// newSessionClient returns a registered client and a counter of the
// deregister requests its server received.
func newSessionClient(t *testing.T) (*client.Client, *atomic.Int32) {
	t.Helper()

	var deregistered atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case registerPath:
			//nolint:exhaustruct,exhaustruct_v5 // only the message matters
			_ = json.NewEncoder(resp).Encode(&types.RegisterResponse{Message: registeredMsg})
		case deregisterPath:
			deregistered.Add(1)

			_ = json.NewEncoder(resp).Encode(map[string]string{"message": "deregistration successful"})
		default:
			http.NotFound(resp, req)
		}
	}))
	t.Cleanup(srv.Close)

	//nolint:exhaustruct,exhaustruct_v5 // the other options have usable zero values
	sessionClient, err := client.New(&client.Options{
		ServerURL:           srv.URL,
		DisableHTTPFallback: true,
		HTTPClient:          retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle),
	})
	require.NoError(t, err)

	return sessionClient, &deregistered
}

// A new session is shown to the user only once its keys are on disk. When they
// cannot be, nobody could poll it, so it is deregistered.
func TestSaveSession(t *testing.T) {
	t.Parallel()

	unwritable := filepath.Join(t.TempDir(), "no-such-dir", "session.yaml")

	t.Run("saved", func(t *testing.T) {
		t.Parallel()

		sessionClient, deregistered := newSessionClient(t)
		path := filepath.Join(t.TempDir(), "session.yaml")
		require.NoError(t, saveSession(sessionClient, path, false))
		require.FileExists(t, path)
		require.Zero(t, deregistered.Load())
	})

	t.Run("new session that cannot be saved is deregistered", func(t *testing.T) {
		t.Parallel()

		sessionClient, deregistered := newSessionClient(t)
		require.Error(t, saveSession(sessionClient, unwritable, false))
		require.EqualValues(t, 1, deregistered.Load())
	})

	// The file from the earlier run still names the session.
	t.Run("resumed session that cannot be saved is not fatal", func(t *testing.T) {
		t.Parallel()

		sessionClient, deregistered := newSessionClient(t)
		require.NoError(t, saveSession(sessionClient, unwritable, true))
		require.Zero(t, deregistered.Load())
	})
}
