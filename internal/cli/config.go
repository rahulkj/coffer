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
	// TokenKind is "session" when the stored token came from a password
	// login (the only kind allowed to mint/revoke API tokens). It is a
	// hint for pre-flight messaging only — the server enforces it, and a
	// COFFER_TOKEN of unknown kind is sent as-is.
	TokenKind string `json:"token_kind,omitempty"`
	// Namespace is the current namespace: relative paths resolve under
	// /<namespace>/… . Set by `keyring namespace use`, overridden per
	// invocation by --namespace / COFFER_NAMESPACE. Empty means the
	// legacy behaviour — a path typed without a leading slash is rooted
	// at /, exactly as before namespaces existed.
	Namespace         string `json:"namespace,omitempty"`
	PreviousNamespace string `json:"previous_namespace,omitempty"`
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
// scratch file without touching the real one.
//
// Otherwise it is `$HOME/.coffer/config.json` — a dotfile in the home
// directory, not the platform config directory.
//
// # Why not os.UserConfigDir
//
// It is the more conventional choice, and it was the previous one. It was
// wrong for this particular file for two reasons.
//
// The first is that it is not one path. `os.UserConfigDir` returns
// `~/.config` on Linux and `~/Library/Application Support` on macOS, so the
// same command, the same config and the same docs describe a different file
// on every machine. A dotfile is the same string everywhere, which matters for
// something a person has to find when a login has not worked — and for
// support, where "what does `keyring status` print" is the first question and
// the path in it is usually the answer.
//
// The second is that this file holds a bearer token, and the home directory is
// where a person already looks for their credentials: `.aws/credentials`,
// `.ssh/`, `.netrc`, `.docker/config.json`. Coffer being one more dotfile
// there is a feature — it is discoverable, it is backed up with the rest of
// the operator's credentials, and it does not need a second location to
// remember. macOS's Application Support directory is neither discoverable nor
// in the set people sync.
//
// The directory is created 0700 and the file 0600 either way; see saveConfig,
// which is where that is enforced.
func configPath() string {
	if p := os.Getenv("COFFER_CONFIG"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		// Last resort rather than a failure: the caller still has every
		// COFFER_* override available, and refusing to run at all because $HOME
		// is unset would break container use, where nothing is persisted
		// anyway. `.config` is the fallback because it is the least surprising
		// relative path, and the error it eventually produces names the
		// variable to set.
		return filepath.Join(".coffer", "config.json")
	}
	return filepath.Join(home, ".coffer", "config.json")
}

// legacyConfigPath is where the config lived before it moved to $HOME.
//
// Kept as a read-only fallback, and that is the whole of its job. Someone
// upgrading an existing install has a token in this file, and a path change
// that does not look here leaves them logged out with a server URL they no
// longer have — which is a bad first impression of a tool whose entire
// subject is not losing credentials. So: read from here when the new path is
// absent, write only to the new one.
//
// Removed once no released version writes it.
func legacyConfigPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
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

	path := configPath()
	raw, err := os.ReadFile(path)
	if err != nil && os.Getenv("COFFER_CONFIG") == "" {
		// Not where we look now. If it is where we used to look, this is a
		// CLI that changed its mind and would otherwise have silently logged
		// everybody out.
		raw, err = os.ReadFile(legacyConfigPath())
	}
	if err == nil {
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
	if v := os.Getenv("COFFER_NAMESPACE"); v != "" {
		cfg.Namespace = v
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
	cfg.TokenKind = ""
	// Namespace deliberately survives logout: it is a working-folder
	// choice, not a credential, and re-choosing it after every login is
	// friction with no security in it.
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
