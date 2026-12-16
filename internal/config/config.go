// Package config loads and validates the gseer configuration file.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
)

// Config is the user configuration (config.toml inside the gseer home).
type Config struct {
	Home   string `toml:"-"`
	Update struct {
		// Source is a dataset pack: a directory, a .pack.tar.gz file, or an
		// https URL serving one.
		Source            string `toml:"source"`
		TimeoutSeconds    int    `toml:"timeout_seconds"`
		FreshnessWarnDays int    `toml:"freshness_warn_days"`
	} `toml:"update"`
	Search struct {
		Limit    int `toml:"limit"`
		MaxLimit int `toml:"max_limit"`
	} `toml:"search"`
}

// DefaultHome returns the default gseer home directory.
func DefaultHome() string {
	if h := os.Getenv("GSEER_HOME"); h != "" {
		return h
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".gseer"
	}
	return filepath.Join(home, ".gseer")
}

// LoadForSetup loads configuration without requiring update.source (setup is
// the command that writes it).
func LoadForSetup(home string) (*Config, error) {
	cfg, err := loadFrom(home)
	if err != nil {
		return nil, err
	}
	if cfg.Home == "" {
		return nil, fmt.Errorf("home is empty")
	}
	return cfg, nil
}

// Load reads and validates the config for normal commands (update.source
// required).
func Load(home string) (*Config, error) {
	cfg, err := loadFrom(home)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %v", filepath.Join(home, "config.toml"), err)
	}
	return cfg, nil
}

func loadFrom(home string) (*Config, error) {
	cfg := &Config{Home: home}
	cfg.Update.TimeoutSeconds = 300
	cfg.Update.FreshnessWarnDays = 30
	cfg.Search.Limit = 20
	cfg.Search.MaxLimit = 200

	path := filepath.Join(home, "config.toml")
	// #nosec G304 -- path is config.toml inside the gseer home
	// (GSEER_HOME or ~/.gseer), never user-supplied URL input.
	if b, err := os.ReadFile(path); err == nil {
		if err := toml.Unmarshal(b, cfg); err != nil {
			return nil, fmt.Errorf("parse %s: %v", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if cfg.Update.TimeoutSeconds <= 0 {
		cfg.Update.TimeoutSeconds = 300
	}
	if cfg.Update.FreshnessWarnDays <= 0 {
		cfg.Update.FreshnessWarnDays = 30
	}
	if cfg.Search.Limit <= 0 {
		cfg.Search.Limit = 20
	}
	if cfg.Search.MaxLimit <= 0 {
		cfg.Search.MaxLimit = 200
	}
	if cfg.Search.Limit > cfg.Search.MaxLimit {
		cfg.Search.Limit = cfg.Search.MaxLimit
	}
	return cfg, nil
}

// Validate checks semantic rules.
func (c *Config) Validate() error {
	if c.Home == "" {
		return fmt.Errorf("home is empty")
	}
	if strings.TrimSpace(c.Update.Source) == "" {
		return fmt.Errorf("update.source is not configured (run: gseer setup --pack <pack path>)")
	}
	if c.Update.Source != "" && !IsFileSource(c.Update.Source) &&
		!strings.HasPrefix(c.Update.Source, "https://") {
		return fmt.Errorf("update.source %q must be a local path or https:// URL", c.Update.Source)
	}
	return nil
}

// IsFileSource reports whether the source is a local path (dir or archive).
func IsFileSource(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "./") ||
		strings.HasPrefix(s, "../") || s == "." || s == ".."
}

// DBPath is the location of the search database.
func (c *Config) DBPath() string { return filepath.Join(c.Home, "data", "gseer.db") }

// PreviousDBPath is the rolled-back-able copy of the last database.
func (c *Config) PreviousDBPath() string {
	return filepath.Join(c.Home, "data", "gseer.db.previous")
}

// JournalPath is the update journal used for crash recovery.
func (c *Config) JournalPath() string {
	return filepath.Join(c.Home, "data", "update.journal")
}

// WriteDefault writes a documented default config (without source) to home.
func WriteDefault(home string) error {
	if err := os.MkdirAll(home, 0o750); err != nil {
		return err
	}
	path := filepath.Join(home, "config.toml")
	if _, err := os.Stat(path); err == nil {
		return nil // never overwrite user config silently
	}
	content := `# gseer configuration (created by gseer setup)
# The update.source is written by setup when a pack is provided.

[update]
# source points at a dataset pack: a directory, a .pack.tar.gz file, or an
# https:// URL. Example:
#   source = "/opt/gseer-dataset/pack"
source = ""
timeout_seconds = 300
freshness_warn_days = 30

[search]
limit = 20
max_limit = 200
`
	return os.WriteFile(path, []byte(content), 0o600)
}
