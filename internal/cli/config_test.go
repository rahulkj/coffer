package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The config holds a live bearer token, so where it lives is a security
// property and not just a preference. The permissions are asserted here
// rather than only in the end-to-end test because these are the two things
// that must never regress: the path, and 0600 in a 0700 directory.
func TestSaveConfigPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".coffer", "config.json")
	t.Setenv("COFFER_CONFIG", path)

	if err := saveConfig(Config{Server: "https://coffer.example.com", Token: "a-token"}); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config file mode = %o, want 600 — it holds a live bearer token", perm)
	}

	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if perm := dir.Mode().Perm(); perm != 0o700 {
		t.Errorf("config dir mode = %o, want 700 — no window where the parent is traversable", perm)
	}
}

// os.WriteFile only applies a mode on creation, so a file that already existed
// with looser permissions keeps them. This is that path.
func TestSaveConfigRechmodsAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CONFIG", path)

	if err := saveConfig(Config{Server: "s", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("an overwritten config is mode %o, want 600", perm)
	}
}

// A directory left loose by an earlier run is tightened, not trusted.
func TestSaveConfigRechmodsAnExistingDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".coffer")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CONFIG", filepath.Join(dir, "config.json"))

	if err := saveConfig(Config{Server: "s", Token: "t"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("config dir mode = %o, want 700", perm)
	}
}

// The default path is a dotfile in $HOME and nothing else. Asserted rather
// than assumed because the alternatives are all plausible: os.UserConfigDir
// would give ~/.config on Linux and ~/Library/Application Support on macOS,
// which is two different files for one command and one set of docs.
func TestConfigPathIsADotfileInHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("COFFER_CONFIG", "")

	got := configPath()
	want := filepath.Join(home, ".coffer", "config.json")
	if got != want {
		t.Errorf("configPath() = %q, want %q", got, want)
	}

	// And it must not be the platform directory on either OS.
	for _, forbidden := range []string{"Library/Application Support", ".config/coffer", "AppData"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("configPath() = %q, which is the platform config directory, not a $HOME dotfile", got)
		}
	}
}

// COFFER_CONFIG is the override for tests and multi-profile shells, and it
// must beat $HOME entirely — otherwise a test that sets it would still write
// to the developer's real credentials.
func TestConfigPathPrefersTheOverride(t *testing.T) {
	t.Setenv("HOME", "/nonexistent-home")
	t.Setenv("COFFER_CONFIG", "/tmp/explicit.json")
	if got := configPath(); got != "/tmp/explicit.json" {
		t.Errorf("configPath() = %q, want the COFFER_CONFIG value", got)
	}
}

// A missing $HOME must not stop the CLI. Containers have no home, and nothing
// is persisted there anyway; the COFFER_* overrides still work.
func TestConfigPathSurvivesNoHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("COFFER_CONFIG", "")
	got := configPath()
	if got == "" {
		t.Fatal("configPath() returned an empty path")
	}
	if !strings.Contains(got, "coffer") {
		t.Errorf("configPath() = %q, want a relative fallback naming coffer", got)
	}
}

// seedLegacyConfig writes a config where the pre-v1.0.0 build would have put
// it, and returns that path.
//
// It asks legacyConfigPath() rather than building the path itself, because the
// old path was platform-dependent and — as the darwin implementation of
// os.UserConfigDir shows — not overridable with XDG_CONFIG_HOME. A test that
// spelled out `$XDG_CONFIG_HOME/coffer/config.json` would pass on Linux and
// silently test nothing on macOS, which is the more expensive half of the
// matrix here.
func seedLegacyConfig(t *testing.T) string {
	t.Helper()
	legacy := legacyConfigPath()
	if legacy == "" {
		t.Skip("this platform has no user config directory")
	}
	if err := os.MkdirAll(filepath.Dir(legacy), 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Config{Server: "https://legacy.example.com", Token: "old-token"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return legacy
}

// Upgrading must not log anybody out. A pre-v1.0.0 build wrote the config to
// the platform directory, and a path change that does not look there leaves
// someone with a token they can no longer find and a server URL they no
// longer have.
func TestConfigIsReadFromTheLegacyPathWhenTheNewOneIsAbsent(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // so legacyConfigPath() lands in the sandbox
	t.Setenv("COFFER_CONFIG", "")

	seedLegacyConfig(t)

	// The new path genuinely does not exist, or this test proves nothing.
	if _, err := os.Stat(configPath()); !os.IsNotExist(err) {
		t.Fatalf("the new config exists at %s, so the fallback is not being exercised", configPath())
	}

	cfg := loadConfig()
	if cfg.Server != "https://legacy.example.com" {
		t.Errorf("server = %q, want the legacy value — an upgrade must not log the user out", cfg.Server)
	}
	if cfg.Token != "old-token" {
		t.Error("the token from the legacy config was not read")
	}
}

// The new path wins when both exist. Otherwise a stale file in the old
// location would keep resurrecting a session after a deliberate `logout`.
func TestNewConfigBeatsLegacy(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("COFFER_CONFIG", "")
	seedLegacyConfig(t)

	if err := saveConfig(Config{Server: "https://new.example.com", Token: "new-token"}); err != nil {
		t.Fatal(err)
	}

	cfg := loadConfig()
	if cfg.Server != "https://new.example.com" || cfg.Token != "new-token" {
		t.Errorf("loaded %q/%q, want the new config to win over the legacy one", cfg.Server, cfg.Token)
	}
}

// With COFFER_CONFIG set there is no legacy fallback at all: the caller named
// the file, so reading anywhere else would be reading a file nobody pointed
// at.
func TestLegacyFallbackIsSkippedWhenOverridden(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	seedLegacyConfig(t)

	scratch := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("COFFER_CONFIG", scratch)

	if cfg := loadConfig(); cfg.Token != "" || cfg.Server != "" {
		t.Errorf("loaded %q/%q, want nothing — COFFER_CONFIG must not fall back to the legacy path",
			cfg.Server, cfg.Token)
	}
}

// A corrupt config must not break `keyring status`, which is the command you
// run to diagnose a corrupt config.
func TestCorruptConfigFallsBackToDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CONFIG", path)

	if cfg := loadConfig(); cfg.Server != "" || cfg.Token != "" {
		t.Errorf("loaded %+v from a corrupt file, want zero values", cfg)
	}
}

// Environment beats the file, for every field. This is what makes
// `COFFER_TOKEN=... keyring get x` work in CI with no config file at all.
func TestEnvironmentBeatsTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	raw, _ := json.Marshal(Config{Server: "https://file.example.com", Token: "file-token", Username: "fileuser"})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("COFFER_CONFIG", path)

	t.Setenv("COFFER_SERVER", "https://env.example.com/")
	t.Setenv("COFFER_TOKEN", "env-token")
	t.Setenv("COFFER_USERNAME", "envuser")

	cfg := loadConfig()
	// Trailing slash trimmed, so a URL from the environment is as usable as
	// one typed at the prompt.
	if cfg.Server != "https://env.example.com" {
		t.Errorf("server = %q, want the environment value with the slash trimmed", cfg.Server)
	}
	if cfg.Token != "env-token" {
		t.Errorf("token = %q, want the environment value", cfg.Token)
	}
	if cfg.Username != "envuser" {
		t.Errorf("username = %q, want the environment value", cfg.Username)
	}
}

// logout keeps the server and drops the credential, so the next login does not
// need the URL retyped — which is what stops people leaving a token in the
// file instead.
func TestClearTokenKeepsTheServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	t.Setenv("COFFER_CONFIG", path)

	if err := saveConfig(Config{
		Server: "https://coffer.example.com", Token: "t", Username: "u",
		UserID: "id", Role: "admin", ExpiresAt: "2030-01-01T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if err := clearToken(Config{Server: "https://coffer.example.com", Token: "t", Username: "u", UserID: "id", Role: "admin", ExpiresAt: "x"}); err != nil {
		t.Fatal(err)
	}

	cfg := loadConfig()
	if cfg.Server != "https://coffer.example.com" {
		t.Errorf("server = %q after logout, want it kept", cfg.Server)
	}
	if cfg.Token != "" || cfg.Username != "" || cfg.UserID != "" || cfg.Role != "" || cfg.ExpiresAt != "" {
		t.Errorf("credential fields survived logout: %+v", cfg)
	}
}
