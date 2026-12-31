package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/interactsh/pkg/types" //nolint:depguard // test dependency
	"github.com/stretchr/testify/require"              //nolint:depguard // test dependency
)

const (
	helperMainEnv = "INTERACTSH_TEST_RUN_MAIN"
	hostedPath    = "/f/x.dtd"
)

// TestHelperMain runs main in a subprocess of the test binary. The arguments
// follow "--".
func TestHelperMain(t *testing.T) { //nolint:paralleltest // runs main, which sets process-wide state
	if os.Getenv(helperMainEnv) == "" {
		t.Skip("runs only as a subprocess")
	}

	// main polls until it is stopped, so it must not outlive the test.
	time.AfterFunc(time.Minute, func() { os.Exit(2) })

	args := os.Args
	for i, arg := range args {
		if arg == "--" {
			os.Args = append([]string{"interactsh-client"}, args[i+1:]...)

			break
		}
	}

	main()
}

type fakeServer struct {
	*httptest.Server

	// sessionAtUpload is set by the upload handler: whether the session file
	// held data when the upload request arrived.
	sessionAtUpload atomic.Int32
	deregistered    atomic.Int32
}

// newFakeServer returns a server that accepts registrations and, for upload,
// answers with status. It records whether sessionFile existed at upload time.
//
//nolint:exhaustruct,exhaustruct_v5 // the responses carry only the fields the client reads
func newFakeServer(t *testing.T, sessionFile string, uploadStatus int) *fakeServer {
	t.Helper()

	fake := &fakeServer{Server: nil, sessionAtUpload: atomic.Int32{}, deregistered: atomic.Int32{}}
	fake.Server = httptest.NewServer(http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case registerPath:
			_ = json.NewEncoder(resp).Encode(&types.RegisterResponse{
				Message:      registeredMsg,
				Capabilities: &types.Capabilities{Upload: true},
			})
		case "/upload":
			data, err := os.ReadFile(sessionFile) //nolint:gosec // a path in the test's temporary directory
			if err == nil && len(data) > 0 {
				fake.sessionAtUpload.Store(1)
			}

			if uploadStatus != http.StatusOK {
				http.Error(resp, "no", uploadStatus)

				return
			}

			_ = json.NewEncoder(resp).Encode(&types.UploadResponse{
				Files: []types.UploadedFileResponse{{Name: "x.dtd", HTTPPath: hostedPath, FTPPath: hostedPath}},
			})
		case deregisterPath:
			fake.deregistered.Add(1)
		case "/poll":
			_ = json.NewEncoder(resp).Encode(&types.PollResponse{Data: []string{}, Extra: []string{}})
		default:
			http.NotFound(resp, req)
		}
	}))
	t.Cleanup(fake.Close)

	return fake
}

// runMain starts main in a subprocess. Every variable that locates the user's
// home or config directory points to a temporary one.
func runMain(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()

	testArgs := append([]string{"-test.run=^TestHelperMain$", "--"}, args...)

	cmd := exec.CommandContext(t.Context(), os.Args[0], testArgs...) //nolint:gosec // re-runs the test binary

	cmd.Env = append(os.Environ(), helperMainEnv+"=1")

	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "USERPROFILE", "AppData", "LocalAppData"} {
		cmd.Env = append(cmd.Env, name+"="+t.TempDir())
	}

	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})

	return cmd
}

// The session must be on disk before anything else is asked of the server, so
// that a registered session can always be resumed. Notes are added after the
// upload, so the file is written again with them.
func TestMainSavesSessionBeforeUpload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sessionFile := filepath.Join(dir, "session.yaml")
	hosted := filepath.Join(dir, "x.dtd")
	require.NoError(t, os.WriteFile(hosted, []byte("<!ENTITY a 'b'>"), 0o600))
	fake := newFakeServer(t, sessionFile, http.StatusOK)

	runMain(t, "-duc", "-auth=false", "-s", fake.URL, "-nf", "-fl", hosted, "-note", "xxe", "-sf", sessionFile)

	require.Eventually(t, func() bool {
		data, err := os.ReadFile(sessionFile) //nolint:gosec // a path in the test's temporary directory

		return err == nil && strings.Contains(string(data), "xxe")
	}, 30*time.Second, 50*time.Millisecond, "the notes were not saved")
	require.EqualValues(t, 1, fake.sessionAtUpload.Load(), "the session file did not exist when the upload arrived")
}

// A failed upload leaves the session registered and saved, to resume it.
func TestMainKeepsSavedSessionWhenUploadFails(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	sessionFile := filepath.Join(dir, "session.yaml")
	hosted := filepath.Join(dir, "x.dtd")
	require.NoError(t, os.WriteFile(hosted, []byte("<!ENTITY a 'b'>"), 0o600))
	fake := newFakeServer(t, sessionFile, http.StatusInternalServerError)

	cmd := runMain(t, "-duc", "-auth=false", "-s", fake.URL, "-nf", "-fl", hosted, "-sf", sessionFile)

	var exitErr *exec.ExitError

	require.ErrorAs(t, cmd.Wait(), &exitErr)
	require.Equal(t, 1, exitErr.ExitCode(), "the upload error did not end the run")
	require.EqualValues(t, 1, fake.sessionAtUpload.Load(), "the session file did not exist when the upload arrived")
	require.FileExists(t, sessionFile)
	require.Zero(t, fake.deregistered.Load())
}
