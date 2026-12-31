package main

import (
	"os"
	"path/filepath"
	"testing"

	asnmap "github.com/projectdiscovery/asnmap/libs" //nolint:depguard // test dependency
	"github.com/projectdiscovery/utils/auth/pdcp"    //nolint:depguard // test dependency
	"github.com/stretchr/testify/require"            //nolint:depguard // test dependency
)

const plantedCredentials = //nolint:gosec // test data
"- api-key: planted\n  server: https://api.test\n"

// plantCredentials makes the utils package behave as when home was unwritable:
// its paths are relative, and the working directory holds someone else's
// credentials.
func plantCredentials(t *testing.T) {
	t.Helper()

	t.Chdir(t.TempDir())
	t.Setenv("PDCP_API_KEY", "")
	require.NoError(t, os.Mkdir(".pdcp", 0o700))
	require.NoError(t, os.WriteFile(".pdcp/credentials.yaml", []byte(plantedCredentials), 0o600))

	oldDir, oldFile, oldKey := pdcp.PDCPDir, pdcp.PDCPCredFile, asnmap.PDCPApiKey

	t.Cleanup(func() { pdcp.PDCPDir, pdcp.PDCPCredFile, asnmap.PDCPApiKey = oldDir, oldFile, oldKey })

	pdcp.PDCPDir, pdcp.PDCPCredFile, asnmap.PDCPApiKey = ".pdcp", ".pdcp/credentials.yaml", "planted"
}

func saveCreds(key string) error {
	handler := &pdcp.PDCPCredHandler{}

	//nolint:wrapcheck // a test helper
	return handler.SaveCreds(&pdcp.PDCPCredentials{APIKey: key, Username: "", Email: "", Server: ""})
}

func TestFixPDCPPathsUsesHome(t *testing.T) { //nolint:paralleltest // global state
	plantCredentials(t)

	home := t.TempDir()
	fixPDCPPaths(home)

	require.Equal(t, filepath.Join(home, ".pdcp"), pdcp.PDCPDir)
	require.Equal(t, filepath.Join(home, ".pdcp", "credentials.yaml"), pdcp.PDCPCredFile)

	_, err := (&pdcp.PDCPCredHandler{}).GetCreds()
	require.ErrorIs(t, err, pdcp.ErrNoCreds)
	require.Empty(t, asnmap.PDCPApiKey, "the key planted in the working directory is still in use")

	require.NoError(t, saveCreds("mine"))

	// GetCreds leaves the file open, and Windows can't remove an open file.
	saved, err := os.ReadFile(pdcp.PDCPCredFile)
	require.NoError(t, err)
	require.Contains(t, string(saved), "api-key: mine")

	planted, err := os.ReadFile(".pdcp/credentials.yaml")
	require.NoError(t, err)
	require.Equal(t, plantedCredentials, string(planted), "the planted file was overwritten")
}

func TestFixPDCPPathsWithoutHome(t *testing.T) { //nolint:paralleltest // global state
	plantCredentials(t)
	fixPDCPPaths("")

	require.Empty(t, pdcp.PDCPDir)
	require.Empty(t, pdcp.PDCPCredFile)

	_, err := (&pdcp.PDCPCredHandler{}).GetCreds()
	require.ErrorIs(t, err, pdcp.ErrNoCreds)
	require.Empty(t, asnmap.PDCPApiKey)
	require.Error(t, saveCreds("mine"))

	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	require.Len(t, entries, 1, "something was created in the working directory")
}

// The environment variable stays a source of credentials, as in asnmap's init.
func TestFixPDCPPathsKeepsEnvironmentKey(t *testing.T) {
	plantCredentials(t)
	t.Setenv("PDCP_API_KEY", "from-env")
	fixPDCPPaths("")

	require.Equal(t, "from-env", asnmap.PDCPApiKey)
}

func TestFixPDCPPathsKeepsAbsolutePaths(t *testing.T) { //nolint:paralleltest // global state
	oldDir, oldFile := pdcp.PDCPDir, pdcp.PDCPCredFile

	t.Cleanup(func() { pdcp.PDCPDir, pdcp.PDCPCredFile = oldDir, oldFile })

	dir := filepath.Join(t.TempDir(), ".pdcp")
	pdcp.PDCPDir, pdcp.PDCPCredFile = dir, filepath.Join(dir, "credentials.yaml")

	fixPDCPPaths(t.TempDir())

	require.Equal(t, dir, pdcp.PDCPDir)
}
