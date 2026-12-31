// Package runner holds the code shared by the interactsh commands.
package runner

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"

	"github.com/projectdiscovery/goflags" //nolint:depguard // flag library
)

// HomeDir returns the user's home directory, or "" when it is unknown or not
// absolute. It does not test writability: reading a file does not need it.
func HomeDir() string {
	home, err := os.UserHomeDir()
	if err == nil && filepath.IsAbs(home) {
		return home
	}

	account, err := user.Current()
	if err == nil && filepath.IsAbs(account.HomeDir) {
		return account.HomeDir
	}

	return ""
}

// DefaultConfigPath returns the config file a tool reads by default, or "" when
// the home directory is unknown.
func DefaultConfigPath(tool string) string {
	home := HomeDir()
	if home == "" {
		return ""
	}

	return filepath.Join(home, ".config", tool, "config.yaml")
}

// PrepareConfig keeps goflags away from the working directory. Without an
// absolute user config directory it reads, and creates, a config file there.
// With an unwritable home its migration copies ./.config/<tool> into the config
// directory. The commands merge DefaultConfigPath themselves, so the migration
// is redundant.
func PrepareConfig(flagSet *goflags.FlagSet) {
	goflags.DisableAutoConfigMigration = true

	// A relative $HOME gives a relative directory and no error.
	dir, err := os.UserConfigDir()
	if err != nil || !filepath.IsAbs(dir) {
		flagSet.SetConfigFilePath(os.DevNull)
	}
}

// MergeConfigFile merges the -config file after Parse. goflags reads
// <config dir>/<binary name>/config.yaml, which differs from defaultPath on
// macOS, with XDG_CONFIG_HOME set, and for a renamed binary, so Parse alone can
// miss the default file. Merging a file twice does not change the result.
//
// Only a missing defaultPath is skipped. An unreadable file is an error, since
// skipping it would drop its token.
func MergeConfigFile(flagSet *goflags.FlagSet, path, defaultPath string) error {
	if path == "" {
		return nil
	}

	if path == defaultPath {
		_, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
	}

	//nolint:wrapcheck // goflags names the file in its error
	return flagSet.MergeConfigFile(path)
}
