// Package runner holds the code shared by the interactsh commands.
package runner

import (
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
