//nolint:testpackage // the tests use unexported helpers
package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/goflags" //nolint:depguard // test dependency
	"github.com/stretchr/testify/require" //nolint:depguard // test dependency
)

const goosWindows = "windows"

// newTestFlagSet mirrors the flags the commands read from a config file: a
// string and a slice, plus a flag that tests pass to Parse without touching
// either option.
func newTestFlagSet(token *string, domains *goflags.StringSlice) *goflags.FlagSet {
	flagSet := goflags.NewFlagSet()
	flagSet.BoolVar(new(bool), "noop", false, "does nothing")
	flagSet.StringVarP(token, "token", "t", "", "token")
	flagSet.StringSliceVarP(domains, "domain", "d", nil, "domains", goflags.CommaSeparatedStringSliceOptions)

	return flagSet
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

// chmod sets the mode of path and restores a usable one when the test ends.
func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()

	require.NoError(t, os.Chmod(path, mode))
	t.Cleanup(func() { _ = os.Chmod(path, 0o700) }) //nolint:gosec // the directory must be removable
}

func skipWithoutUnixPermissions(t *testing.T) {
	t.Helper()

	if runtime.GOOS == goosWindows || os.Geteuid() == 0 {
		t.Skip("needs unix permissions and a non-root user")
	}
}

func TestDefaultConfigPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	want := filepath.Join(home, ".config", "interactsh-server", "config.yaml")
	require.Equal(t, want, DefaultConfigPath("interactsh-server"))
}

// A relative $HOME must never turn the default into a path under the working
// directory, whether or not the account database offers another home.
func TestDefaultConfigPathIsNeverRelative(t *testing.T) {
	t.Setenv("HOME", ".")
	t.Setenv("USERPROFILE", ".")

	got := DefaultConfigPath("interactsh-client")
	require.True(t, got == "" || filepath.IsAbs(got), "default config path %q is relative", got)
}

// With the home directory unwritable, the default must still point at the
// home directory: reading a config does not need to write to it.
func TestDefaultConfigPathDoesNotNeedWritableHome(t *testing.T) {
	skipWithoutUnixPermissions(t)

	home := t.TempDir()
	chmod(t, home, 0o500)
	t.Setenv("HOME", home)

	want := filepath.Join(home, ".config", "interactsh-client", "config.yaml")
	require.Equal(t, want, DefaultConfigPath("interactsh-client"))
}

// Without a home or config directory goflags falls back to a config file
// under the working directory: it reads whatever is planted there and creates
// one when missing.
func TestPrepareConfigIgnoresWorkingDirectory(t *testing.T) {
	if runtime.GOOS == goosWindows || runtime.GOOS == "plan9" {
		t.Skip("the config directory comes from other variables")
	}

	cwd := t.TempDir()
	t.Chdir(cwd)
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")

	name := filepath.Base(os.Args[0])
	writeFile(t, filepath.Join(cwd, name, "config.yaml"), "token: planted\n")
	writeFile(t, filepath.Join(cwd, ".config", name, "config.yaml"), "token: planted\n")

	var (
		token   string
		domains goflags.StringSlice
	)

	flagSet := newTestFlagSet(&token, &domains)
	PrepareConfig(flagSet)
	require.NoError(t, flagSet.Parse("-noop"))
	require.Empty(t, token)

	entries, err := os.ReadDir(cwd)
	require.NoError(t, err)
	require.Len(t, entries, 2, "Parse changed the working directory")
}

func TestPrepareConfigDisablesMigration(t *testing.T) { //nolint:paralleltest // sets a package variable
	t.Cleanup(func() { goflags.DisableAutoConfigMigration = false })
	PrepareConfig(goflags.NewFlagSet())
	require.True(t, goflags.DisableAutoConfigMigration)
}

// A relative $HOME gives a relative config directory without an error, and
// goflags would read and create a config file in the working directory.
func TestPrepareConfigIgnoresRelativeConfigDirectory(t *testing.T) {
	if runtime.GOOS == goosWindows || runtime.GOOS == "plan9" {
		t.Skip("the config directory comes from other variables")
	}

	cwd := t.TempDir()
	t.Chdir(cwd)
	t.Setenv("HOME", ".")
	t.Setenv("XDG_CONFIG_HOME", "")

	var (
		token   string
		domains goflags.StringSlice
	)

	flagSet := newTestFlagSet(&token, &domains)
	PrepareConfig(flagSet)
	require.NoError(t, flagSet.Parse("-noop"))

	path, err := flagSet.GetConfigFilePath()
	require.NoError(t, err)
	require.Equal(t, os.DevNull, path)

	entries, err := os.ReadDir(cwd)
	require.NoError(t, err)
	require.Empty(t, entries, "Parse changed the working directory")
}
