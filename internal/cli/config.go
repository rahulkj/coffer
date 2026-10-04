package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Config is what `keyring login` remembers.
//
// It holds a bearer token, which is a live credential: anyone who reads this
// file can act as the user until the token expires. That single fact drives
// every decision in this file — the 0700 directory, the 0600 file, the refusal
// to fall back to a world-readable location, and the fact that no command ever
// writes the token anywhere else.
//
// It is plain JSON rather than something opaque so it can be inspected when a
// login "did not work", copied between machines, or deleted by hand. An
// encrypted config would need a passphrase to read, and the passphrase would
// have to be stored beside it.
type Config struct {
	Server    string `json:"server"`
	Token     string `json:"token,omitempty"`
	Username  string `json:"username,omitempty"`
	UserID    string `json:"user_id,omitempty"`
	Role      string `json:"role,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

// defaultServer is used only when nothing else supplies one. It is a
// placeholder rather than a real host on purpose: pointing a secrets CLI at a
// server the operator did not choose is a worse failure than refusing to
// start, so an unset URL must produce an actionable error, not a connection
// attempt to somebody else's machine.
const defaultServer = ""

// envOr reads a variable with a fallback, for callers that want the override
// semantics without repeating the lookup.
func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// configPath resolves where the config lives.
//
// COFFER_CONFIG wins so that tests and multi-profile shells can point at a
// scratch file without touching the real one. Otherwise it is the standard
// per-user config directory, which is why the path is derived rather than
// hardcoded to $HOME — XDG_CONFIG_HOME and macOS's Library layout both put it
// somewhere else, and a CLI that ignores that writes to a surprising place.
func configPath() string {
	if p := os.Getenv("COFFER_CONFIG"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		// Last resort rather than a failure: the caller still has every
		// COFFER_* override available, and refusing to run at all because
		// $HOME is unset would break container use where nothing is
		// persisted anyway.
		dir = "."
	}
	return filepath.Join(dir, "coffer", "config.json")
}

// loadConfig reads the stored config and applies environment overrides.
//
// Environment wins over the file for every field. That ordering is what makes
// `COFFER_TOKEN=... keyring get x` work in CI with no config file at all, and
// it means a shell profile can pin a server without editing anything.
//
// A missing or unreadable file is not an error here — most commands are run
// before any login, and `keyring status` should be able to say "not signed
// in" rather than fail. Commands that need a token check for it themselves.
func loadConfig() Config {
	cfg := Config{Server: defaultServer}

	if raw, err := os.ReadFile(configPath()); err == nil {
		var stored Config
		if json.Unmarshal(raw, &stored) == nil {
			cfg = stored
		}
		// A parse failure is deliberately swallowed into the defaults:
		// reporting it on every command would make a corrupt file break
		// `keyring status`, which is the command you run to diagnose the
		// corrupt file.
	}

	if v := os.Getenv("COFFER_SERVER"); v != "" {
		cfg.Server = v
	} else if v := os.Getenv("COFFER_URL"); v != "" {
		// COFFER_URL accepted as the more common spelling for scripts.
		cfg.Server = v
	}
	if v := os.Getenv("COFFER_TOKEN"); v != "" {
		cfg.Token = v
	}
	if v := os.Getenv("COFFER_USERNAME"); v != "" {
		cfg.Username = v
	}
	if v := os.Getenv("COFFER_ROLE"); v != "" {
		cfg.Role = v
	}

	cfg.Server = strings.TrimRight(cfg.Server, "/")
	return cfg
}

// saveConfig writes the config with the permissions it must have.
//
// Two details are load-bearing:
//
//   - The directory is created 0700 before the file exists, so there is no
//     window where the parent is traversable by others while the file is
//     being written.
//   - The file is written 0600 and then re-chmodded. os.WriteFile only
//     applies the mode on creation — if a previous run (or a copy from
//     another machine) left it 0644, WriteFile would preserve that. The
//     explicit Chmod closes that gap, because a token readable by the other
//     accounts on a shared box is a token that has already leaked.
func saveConfig(cfg Config) error {
	path := configPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("lock down config directory: %w", err)
	}

	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("write config: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("lock down config: %w", err)
	}
	return nil
}

// clearToken removes the credential while keeping the server URL.
//
// Keeping the server matters: after `keyring logout`, the natural next step
// is `keyring login`, and having to retype the URL each time is a small
// annoyance that trains people to leave a token sitting in the file instead.
func clearToken(cfg Config) error {
	cfg.Token = ""
	cfg.Username = ""
	cfg.UserID = ""
	cfg.Role = ""
	cfg.ExpiresAt = ""
	return saveConfig(cfg)
}

// tokenExpired reports whether the stored token is past its expiry.
//
// It is checked before requests so a stale token produces "your session
// expired, run `keyring login`" instead of a bare 401 from deep inside a
// command. An unparsable or absent expiry is treated as not-expired: the
// server is the authority on that, and guessing "expired" would push people
// to re-login on every run against a server that does not send the field.
func (c Config) tokenExpired() bool {
	if c.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil {
		return false
	}
	return time.Now().After(t)
}
