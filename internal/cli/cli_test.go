package cli

import (
	"bytes"
	"context"
	"flag"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rahulkj/coffer/internal/crypto"
	"github.com/rahulkj/coffer/internal/server"
	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

// env is a test environment: a real server on a random port and a config
// file in a temp directory.
//
// A real server rather than a mocked HTTP handler, because the interesting
// failures in a CLI are in how it interprets a real response — status codes,
// error envelopes, ordering. A mock would assert that the CLI agrees with
// itself about a shape it invented.
type env struct {
	t      *testing.T
	server *httptest.Server
	cfg    string
}

func newEnv(t *testing.T) *env {
	t.Helper()

	ctx := context.Background()
	st, err := store.Open(ctx, store.DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ring, err := crypto.NewRing("k1", key, nil)
	if err != nil {
		t.Fatalf("ring: %v", err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := server.Config{
		Addr:              ":0",
		TokenTTL:          timeHour,
		BootstrapAdmin:    "admin",
		BootstrapPassword: "correct-horse-battery-staple",
	}
	if _, err := server.Bootstrap(ctx, st, cfg, log); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	ts := httptest.NewServer(server.New(cfg, st, ring, log).Handler())
	t.Cleanup(ts.Close)

	e := &env{t: t, server: ts, cfg: filepath.Join(t.TempDir(), "config.json")}

	// Each test gets its own config file and points the CLI at this
	// server. Setting the environment per-test is what makes the tests
	// parallel-safe: cli.Run reads the process environment, so any shared
	// value would leak between them.
	t.Setenv("COFFER_CONFIG", e.cfg)
	t.Setenv("COFFER_SERVER", ts.URL)
	t.Setenv("COFFER_JSON", "")
	t.Setenv("COFFER_PASSWORD", "")
	t.Setenv("COFFER_USERNAME", "")
	t.Setenv("COFFER_TOKEN", "")
	// Never colorize in tests: the assertions compare strings, and a
	// terminal-detecting CLI would emit escapes in one environment and
	// not another.
	t.Setenv("NO_COLOR", "1")
	useColor = false

	return e
}

const timeHour = 60 * 60 * 1000000000 // 1h, as a time.Duration

// run executes the CLI and returns the exit code plus everything it wrote.
func (e *env) run(args ...string) (code int, stdout, stderr string) {
	e.t.Helper()

	outR, outW, err := os.Pipe()
	if err != nil {
		e.t.Fatalf("pipe: %v", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		e.t.Fatalf("pipe: %v", err)
	}

	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = outW, errW

	var so, se bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(&so, outR) }()
	go func() { defer wg.Done(); io.Copy(&se, errR) }()

	code = Run(args)

	os.Stdout, os.Stderr = oldOut, oldErr
	outW.Close()
	errW.Close()
	// BOTH readers must finish before the buffers are read. Waiting on
	// only the stdout copy — as this originally did — let the test race
	// the stderr copy, so a command that failed fast reported an empty
	// stderr and the assertion about its message flaked.
	wg.Wait()
	outR.Close()
	errR.Close()

	return code, so.String(), se.String()
}

// mustRun executes the CLI and fails the test if it did not exit 0.
func (e *env) mustRun(args ...string) (stdout, stderr string) {
	e.t.Helper()
	code, stdout, stderr := e.run(args...)
	if code != 0 {
		e.t.Fatalf("keyring %s = exit %d, want 0\n  stdout: %s\n  stderr: %s",
			strings.Join(args, " "), code, stdout, stderr)
	}
	return stdout, stderr
}

// login performs an interactive-equivalent login using the environment, the
// way a script would.
func (e *env) login(user, pass string) {
	e.t.Helper()
	e.t.Setenv("COFFER_USERNAME", user)
	e.t.Setenv("COFFER_PASSWORD", pass)
	e.mustRun("login")
	e.t.Setenv("COFFER_USERNAME", "")
	e.t.Setenv("COFFER_PASSWORD", "")
}

const adminPass = "correct-horse-battery-staple"

// ---------------------------------------------------------------------------
// End-to-end
// ---------------------------------------------------------------------------

func TestBundleFieldsValidation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ok.pem")
	if err := os.WriteFile(p, []byte("data\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing "=" separator.
	if _, err := bundleFields([]string{"cert.pem"}); err == nil {
		t.Error("bundleFields accepted an entry without name=path")
	}
	// Bad key characters.
	if _, err := bundleFields([]string{"bad name=" + p}); err == nil {
		t.Error("bundleFields accepted a key with a space")
	}
	// Duplicate name.
	if _, err := bundleFields([]string{"cert=" + p, "cert=" + p}); err == nil {
		t.Error("bundleFields accepted a duplicated key")
	}
	// Only the provided entries appear — the others are "optional".
	got, err := bundleFields([]string{"cert=" + p})
	if err != nil {
		t.Fatalf("bundleFields: %v", err)
	}
	if !strings.Contains(got, `"cert"`) || strings.Contains(got, `"ca"`) {
		t.Errorf("bundle JSON = %s, want only the provided key", got)
	}
}

func TestCertBundleRoundTrip(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	dir := t.TempDir()
	certPEM := "-----BEGIN CERTIFICATE-----\nMIIBfakecert\n-----END CERTIFICATE-----\n"
	keyPEM := "-----BEGIN PRIVATE KEY-----\nZmFrZWtleQ==\n-----END PRIVATE KEY-----\n"
	certP := filepath.Join(dir, "cert.pem")
	keyP := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certP, []byte(certPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyP, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	// Optional entries: two of the three we were asked about.
	e.mustRun("set", "services/tls/server", "--field", "cert="+certP, "--field", "key="+keyP)

	// One secret, one path — the stored value is ONE JSON object.
	stdout, _ := e.mustRun("get", "services/tls/server", "--raw")
	if !strings.Contains(stdout, `"cert"`) || !strings.Contains(stdout, `"key"`) || strings.Contains(stdout, `"ca"`) {
		t.Errorf("stored bundle = %s, want a JSON object with cert+key only", stdout)
	}

	// Each piece can be pulled out individually — and getting a piece does
	// not leak its siblings.
	stdout, _ = e.mustRun("get", "services/tls/server", "--field", "cert")
	if !strings.HasPrefix(stdout, "-----BEGIN CERTIFICATE-----") {
		t.Errorf("cert = %q, want the PEM", stdout)
	}
	if strings.Contains(stdout, "PRIVATE KEY") {
		t.Error("cert read leaked the private key text")
	}

	stdout, _ = e.mustRun("get", "services/tls/server", "--field", "key")
	if !strings.HasPrefix(stdout, "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("key = %q, want the private key PEM", stdout)
	}

	// A missing bundle key names the keys that DO exist (plus metadata).
	_, _, stderr := e.run("get", "services/tls/server", "--field", "ca")
	if !strings.Contains(stderr, `"ca"`) && !strings.Contains(stderr, "no field \"ca\"") {
		t.Errorf("get --field ca stderr = %q, want a no-fiel d message naming available keys", stderr)
	}
	if !strings.Contains(stderr, "cert (in value)") {
		t.Errorf("typo help should list cert (in value), got: %s", stderr)
	}

	// A metadata key still wins, per the old contract.
	stdout, _ = e.mustRun("get", "services/tls/server", "--field", "version")
	if stdout != "1\n" {
		t.Errorf("--field version = %q, want 1", stdout)
	}

	// Sources are mutually exclusive.
	if code, _, stderr := e.run("set", "services/tls/other", "--value", "x", "--field", "cert="+certP); code != 2 {
		t.Errorf("--value with --field = exit %d (stderr %q), want 2", code, stderr)
	}
	if code, _, _ := e.run("set", "services/tls/other", "--username", "alice"); code != 2 {
		t.Errorf("--username alone = exit %d, want 2 — must pair with --password, else use --field", code)
	}

	// Username and password travel together as one bundle, one path.
	e.mustRun("set", "services/app/db_admin", "--username", "dbadmin", "--password", "correct-horse-battery-staple")
	stdout, _ = e.mustRun("get", "services/app/db_admin", "--field", "username")
	if strings.TrimSpace(stdout) != "dbadmin" {
		t.Errorf("username = %q, want dbadmin", stdout)
	}
	stdout, _ = e.mustRun("get", "services/app/db_admin", "--field", "password")
	if strings.TrimSpace(stdout) != "correct-horse-battery-staple" {
		t.Errorf("password = %q, want the stored value", stdout)
	}
}

func TestShortFlagAliases(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	// set with short flags
	e.mustRun("set", "services/api/db/password", "--value", "alias-test")
	stdout, _ := e.mustRun("get", "services/api/db/password", "-f", "value")
	if strings.TrimSpace(stdout) != "alias-test" {
		t.Errorf("get -f value = %q, want alias-test", stdout)
	}

	// get with -r (raw)
	stdout, _ = e.mustRun("get", "services/api/db/password", "-r")
	if stdout != "alias-test" {
		t.Errorf("get -r = %q, want alias-test", stdout)
	}

	// set with -v (value)
	e.mustRun("set", "services/api/db/password2", "-v", "short-val")
	stdout, _ = e.mustRun("get", "services/api/db/password2", "-f", "value")
	if strings.TrimSpace(stdout) != "short-val" {
		t.Errorf("set -v / get -f value = %q, want short-val", stdout)
	}

	// set with -u/-p (username/password bundle)
	e.mustRun("set", "services/api/creds", "-u", "alice", "-p", "secret123")
	stdout, _ = e.mustRun("get", "services/api/creds", "-f", "username")
	if strings.TrimSpace(stdout) != "alice" {
		t.Errorf("get -f username = %q, want alice", stdout)
	}
	stdout, _ = e.mustRun("get", "services/api/creds", "-f", "password")
	if strings.TrimSpace(stdout) != "secret123" {
		t.Errorf("get -f password = %q, want secret123", stdout)
	}

	// set with -f (field bundle)
	bundleFile := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(bundleFile, []byte("fake-cert-data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.mustRun("set", "services/api/tls", "-f", "cert="+bundleFile)
	stdout, _ = e.mustRun("get", "services/api/tls", "-f", "cert")
	if !strings.Contains(stdout, "fake-cert-data") {
		t.Errorf("get -f cert = %q, want file content", stdout)
	}

	// rm with -y (force)
	e.mustRun("rm", "services/api/tls", "-y")

	// ls with -l (long)
	stdout, _ = e.mustRun("ls", "/", "-l")
	if !strings.Contains(stdout, "VER") {
		t.Errorf("ls -l = %q, want header with VER", stdout)
	}

	// audit with -a (actor) and -l (limit)
	e.mustRun("audit", "-a", "admin", "-l", "5")

	// keygen with -e (env)
	stdout, _ = e.mustRun("keygen", "-e")
	if !strings.Contains(stdout, "COFFER_MASTER_KEY") {
		t.Errorf("keygen -e = %q, want export line", stdout)
	}

	// users create with -r (role) and -p (password)
	e.mustRun("users", "create", "aliasuser", "-r", "user", "-p", "alias-pass-123")
	stdout, _ = e.mustRun("users", "show", "aliasuser")
	if !strings.Contains(stdout, "aliasuser") {
		t.Errorf("users show aliasuser = %q, want aliasuser", stdout)
	}

	// users update with -p (new password)
	e.mustRun("users", "update", "aliasuser", "-p", "new-pass-456")

	// users delete with -y (force)
	e.mustRun("users", "delete", "aliasuser", "-y")

	// global -j (json)
	stdout, _ = e.mustRun("get", "services/api/db/password", "-j")
	if !strings.Contains(stdout, `"path"`) {
		t.Errorf("get -j = %q, want JSON", stdout)
	}
}

func TestCertgen(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	// Generate a self-signed cert with SANs and store it
	e.mustRun("certgen", "--cn", "*.example.com",
		"--dns", "*.example.com", "--dns", "example.com",
		"--ip", "10.0.0.1",
		"--days", "365",
		"--store", "/prod/tls/wildcard")

	// The stored bundle should have cert and key fields
	stdout, _ := e.mustRun("get", "/prod/tls/wildcard", "--field", "cert")
	if !strings.Contains(stdout, "BEGIN CERTIFICATE") {
		t.Errorf("cert field = %q, want PEM certificate", stdout)
	}
	stdout, _ = e.mustRun("get", "/prod/tls/wildcard", "--field", "key")
	if !strings.Contains(stdout, "PRIVATE KEY") {
		t.Errorf("key field = %q, want PEM private key", stdout)
	}

	// Generate to files
	certFile := filepath.Join(t.TempDir(), "cert.pem")
	keyFile := filepath.Join(t.TempDir(), "key.pem")
	e.mustRun("certgen", "--cn", "api.example.com",
		"--dns", "api.example.com",
		"--out-cert", certFile, "--out-key", keyFile)

	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(certPEM), "BEGIN CERTIFICATE") {
		t.Errorf("cert file = %q, want PEM", certPEM)
	}
	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(keyPEM), "PRIVATE KEY") {
		t.Errorf("key file = %q, want PEM", keyPEM)
	}

	// Missing --cn should fail
	if code, _, _ := e.run("certgen", "--store", "/prod/tls/x"); code != 2 {
		t.Errorf("certgen without --cn = exit %d, want 2", code)
	}

	// Missing all outputs should fail
	if code, _, _ := e.run("certgen", "--cn", "x.com"); code != 2 {
		t.Errorf("certgen without output = exit %d, want 2", code)
	}
}

func TestFullLifecycle(t *testing.T) {
	e := newEnv(t)

	// Before login, an authenticated command must say how to fix it rather
	// than fail with a transport error.
	code, _, stderr := e.run("ls", "/")
	if code != 1 {
		t.Errorf("ls before login = exit %d, want 1 (a failure, not a usage error)", code)
	}
	if !strings.Contains(stderr, "keyring login") {
		t.Errorf("ls before login stderr = %q, want it to name `keyring login`", stderr)
	}

	e.login("admin", adminPass)

	// The config file must not be world-readable: it holds a live token.
	info, err := os.Stat(e.cfg)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config mode = %o, want 600 — it holds a live token", perm)
	}
	dirInfo, err := os.Stat(filepath.Dir(e.cfg))
	if err != nil {
		t.Fatalf("stat config dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("config dir mode = %o, want 700", perm)
	}

	// Write from stdin, exactly as a pipe does.
	e.setStdin("s3cr3t-value", "set", "services/api/db/password")

	stdout, _ := e.mustRun("get", "services/api/db/password")
	if stdout != "s3cr3t-value\n" {
		t.Errorf("get stdout = %q, want the value and one newline", stdout)
	}

	// --raw must emit the value with NO trailing newline, or a checksum
	// taken through it would differ from one taken off the stored file.
	stdout, _ = e.mustRun("get", "services/api/db/password", "--raw")
	if stdout != "s3cr3t-value" {
		t.Errorf("get --raw stdout = %q, want exactly the value", stdout)
	}

	// Listing must never carry the value.
	stdout, _ = e.mustRun("ls", "/", "--json")
	if strings.Contains(stdout, "s3cr3t-value") {
		t.Error("ls --json leaked the secret value into a metadata listing")
	}
	if !strings.Contains(stdout, "/services/api/db/password") {
		t.Errorf("ls --json = %s, want the path", stdout)
	}

	// Overwrite bumps the version.
	e.setStdin("rotated", "set", "services/api/db/password", "--force")
	stdout, _ = e.mustRun("get", "services/api/db/password", "--raw")
	if stdout != "rotated" {
		t.Errorf("after overwrite, get --raw = %q, want %q", stdout, "rotated")
	}

	// Delete, then 404.
	e.mustRun("rm", "services/api/db/password", "--force")
	code, _, stderr = e.run("get", "services/api/db/password")
	if code != 1 {
		t.Errorf("get after delete = exit %d, want 1", code)
	}
	if !strings.Contains(stderr, "secret not found or not accessible (access denied)") {
		t.Errorf("get after delete stderr = %q, want it to say the path is missing", stderr)
	}

	// Deleting again with --if-exists is a success, so a deploy script
	// that removes a secret on every run does not fail on its second run.
	e.mustRun("rm", "services/api/db/password", "--force", "--if-exists")
}

// setStdin runs a command with the given value on stdin, which is how every
// scripted write happens.
func (e *env) setStdin(value string, args ...string) {
	e.t.Helper()

	inR, inW, err := os.Pipe()
	if err != nil {
		e.t.Fatalf("pipe: %v", err)
	}
	old := os.Stdin
	os.Stdin = inR
	go func() { io.WriteString(inW, value+"\n"); inW.Close() }()

	code, stdout, stderr := e.run(args...)

	os.Stdin = old
	inR.Close()
	if code != 0 {
		e.t.Fatalf("keyring %s = exit %d, want 0\n  stdout: %s\n  stderr: %s",
			strings.Join(args, " "), code, stdout, stderr)
	}
}

// ---------------------------------------------------------------------------
// Exit codes
// ---------------------------------------------------------------------------

// Exit codes are a contract with scripts: 2 means the invocation was wrong,
// 1 means it was right and something refused it. Branching on that is the
// difference between retrying and giving up.
func TestExitCodes(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"unknown command", []string{"frobnicate"}, 2},
		{"missing path", []string{"get"}, 2},
		{"too many paths", []string{"get", "a", "b"}, 2},
		{"path traversal", []string{"get", "a/../../etc/passwd"}, 2},
		{"double slash", []string{"get", "a//b"}, 2},
		{"trailing slash on a secret", []string{"get", "a/"}, 2},
		{"bad grant mode", []string{"users", "create", "x", "--grant", "/a:nonsense"}, 2},
		{"contradictory flags", []string{"users", "update", "x", "--enable", "--disable"}, 2},
		{"help", []string{"get", "-h"}, 0},
		{"version", []string{"--version"}, 0},
		{"no args", nil, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := e.run(tc.args...)
			if code != tc.want {
				t.Errorf("keyring %v = exit %d, want %d", tc.args, code, tc.want)
			}
		})
	}
}

// A path refused by the client must never reach the server: the point of
// validating client-side is that a traversal attempt is a usage error, not a
// request somebody has to find in the server's log.
func TestBadPathsNeverLeaveTheClient(t *testing.T) {
	e := newEnv(t)
	e.login("admin", adminPass)

	for _, p := range []string{
		"../etc/passwd",
		"/a/../../etc/passwd",
		"a//b",
		"a/./b",
		"a/b/",
		"a b",
		"a\x00b",
	} {
		code, _, stderr := e.run("get", p)
		if code != 2 {
			t.Errorf("get %q = exit %d, want 2 (a usage error)", p, code)
		}
		if !strings.Contains(stderr, "invalid path") && !strings.Contains(stderr, "empty path") {
			t.Errorf("get %q stderr = %q, want an explanation naming the path", p, stderr)
		}
	}
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

func TestNormalizePrefixAcceptsRoot(t *testing.T) {
	// `ls /` is the single most common invocation there is, and it is a
	// valid prefix — unlike `get /`, which names nothing. An earlier
	// version routed both through the same validator and made the most
	// used command in the CLI fail with "must not end with /".
	cases := map[string]string{
		"":         "/",
		"/":        "/",
		"team_a":   "/team_a",
		"/team_a":  "/team_a",
		"/team_a/": "/team_a", // trailing slash matches the server's rule
		"//":       "",        // rejected
	}
	for in, want := range cases {
		got, err := normalizePrefix(in)
		if want == "" {
			if err == nil {
				t.Errorf("normalizePrefix(%q) = %q, want an error", in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalizePrefix(%q) = %v, want %q", in, err, want)
			continue
		}
		if got != want {
			t.Errorf("normalizePrefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeArgPath(t *testing.T) {
	good := map[string]string{
		"services/api/db": "/services/api/db",
		"/services/api":   "/services/api",
		"a.b_c_d":         "/a.b_c_d",
	}
	for in, want := range good {
		got, err := normalizeArgPath(in)
		if err != nil {
			t.Errorf("normalizeArgPath(%q) = %v, want %q", in, err, want)
		} else if got != want {
			t.Errorf("normalizeArgPath(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{
		"",                       // empty
		"/",                      // a prefix, not a secret
		"a//b",                   // empty segment
		"a/../b",                 // traversal
		"a/./b",                  // not a literal segment
		"a b",                    // whitespace
		"a\nb",                   // control character
		"a/\x00b",                // NUL
		strings.Repeat("x", 600), // over the limit
	}
	for _, in := range bad {
		if got, err := normalizeArgPath(in); err == nil {
			t.Errorf("normalizeArgPath(%q) = %q, want an error", in, got)
		}
	}
}

// escapePath must escape each segment but leave the separators alone, or the
// server's routing and the ACL would see different boundaries than the CLI.
func TestEscapePath(t *testing.T) {
	cases := map[string]string{
		"/a/b":        "a/b",
		"/a b/c":      "a%20b/c",
		"/a.b_c/d":    "a.b_c/d", // the whole alphabet is unreserved
		"/a?b#c":      "a%3Fb%23c",
		"/api/v1/x.y": "api/v1/x.y",
	}
	for in, want := range cases {
		if got := escapePath(in); got != want {
			t.Errorf("escapePath(%q) = %q, want %q", in, got, want)
		}
	}
	// The round trip through url.PathUnescape must return the original,
	// which is the property the server relies on to recover the path.
	for in := range cases {
		unescaped, err := unescapePath(escapePath(in))
		if err != nil {
			t.Errorf("unescape(escape(%q)) error: %v", in, err)
			continue
		}
		if unescaped != strings.TrimPrefix(in, "/") {
			t.Errorf("unescape(escape(%q)) = %q, want %q", in, unescaped, strings.TrimPrefix(in, "/"))
		}
	}
}

// ---------------------------------------------------------------------------
// Grant parsing
// ---------------------------------------------------------------------------

func TestParseGrants(t *testing.T) {
	got, err := parseGrants([]string{"/team_a:read", "/team_b:read,write", "team_c:w"})
	if err != nil {
		t.Fatalf("parseGrants: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d grants, want 3", len(got))
	}
	if got[0]["prefix"] != "/team_a" || got[0]["can_read"] != true || got[0]["can_write"] != false {
		t.Errorf("grant 0 = %v, want read-only /team_a", got[0])
	}
	// write implies read — the server treats a write grant as implying
	// read, so storing only `can_write` would make `keyring whoami`
	// disagree with what the account can actually do.
	if got[2]["prefix"] != "/team_c" || got[2]["can_read"] != true || got[2]["can_write"] != true {
		t.Errorf("grant 2 = %v, want write to imply read", got[2])
	}

	bad := []string{
		"/team_a",          // no mode
		":read",            // no prefix
		"/team_a:nonsense", // unknown mode
		"/team_a:",         // grants nothing
	}
	for _, spec := range bad {
		if g, err := parseGrants([]string{spec}); err == nil {
			t.Errorf("parseGrants(%q) = %v, want an error", spec, g)
		}
	}
}

// ---------------------------------------------------------------------------
// Argument plumbing
// ---------------------------------------------------------------------------

// Go's flag package stops at the first non-flag token, so flags after a
// positional must be lifted ahead of it. Without that, `keyring get p --raw`
// silently ignores --raw and prints a decorated value into a redirect.
func TestReorderArgs(t *testing.T) {
	fs := newGetFlagSet()
	got := reorderArgs(fs, []string{"some/path", "--raw"})

	if len(got) != 2 || got[0] != "--raw" || got[1] != "some/path" {
		t.Errorf("reorderArgs = %v, want [--raw some/path]", got)
	}

	// A value-taking flag must carry its value with it, or the value is
	// mistaken for a positional and the flag reads as empty.
	fs2 := newGetFlagSet()
	got2 := reorderArgs(fs2, []string{"some/path", "--field", "value"})
	want2 := []string{"--field", "value", "some/path"}
	if strings.Join(got2, " ") != strings.Join(want2, " ") {
		t.Errorf("reorderArgs = %v, want %v", got2, want2)
	}

	// After --, everything is positional: that is how a path beginning
	// with a dash can still be named.
	fs3 := newGetFlagSet()
	got3 := reorderArgs(fs3, []string{"--", "-not-a-flag"})
	if strings.Join(got3, " ") != "-- -not-a-flag" {
		t.Errorf("reorderArgs after -- = %v, want [-- -not-a-flag]", got3)
	}
}

// newGetFlagSet builds a flag set with `get`'s actual flags, so the reorder
// test exercises the real definitions rather than stand-ins that might not
// report IsBoolFlag the same way.
func newGetFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("get", flag.ContinueOnError)
	fs.Bool("raw", false, "")
	fs.String("field", "", "")
	return fs
}

// ---------------------------------------------------------------------------
// Password strength
// ---------------------------------------------------------------------------

// The rule the strength check must NOT have: rejecting a substring that
// happens to be a banned word. This is the same class of bug as banning
// "admin" from a passphrase, which is why it is asserted against here too.
func TestNoCompositionRuleOnUsernames(t *testing.T) {
	for _, name := range []string{"admin", "administrator", "a.admin.user", "not-admin"} {
		if err := validateUsernameArg(name); err != nil {
			t.Errorf("validateUsernameArg(%q) = %v, want it accepted", name, err)
		}
	}
	for _, name := range []string{"", "has/slash", "has space", "has\ttab", strings.Repeat("x", 65)} {
		if err := validateUsernameArg(name); err == nil {
			t.Errorf("validateUsernameArg(%q) = nil, want an error", name)
		}
	}
}

// The config must survive a round trip with its permissions intact, because
// a token written 0644 is a token leaked to every account on the box.
func TestConfigRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	t.Setenv("COFFER_CONFIG", path)

	want := Config{Server: "https://coffer.example", Token: "tok", Username: "alice", Role: "user"}
	if err := saveConfig(want); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	got := loadConfig()
	if got.Server != want.Server || got.Token != want.Token || got.Username != want.Username {
		t.Errorf("round trip = %+v, want %+v", got, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("config mode = %o, want 600", perm)
	}

	// Environment wins over the file — that is what makes CI work with no
	// config file at all.
	t.Setenv("COFFER_TOKEN", "from-env")
	if got := loadConfig(); got.Token != "from-env" {
		t.Errorf("COFFER_TOKEN did not win: got %q", got.Token)
	}

	// A corrupt file must not break the commands that diagnose it.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadConfig(); got.Token != "from-env" {
		t.Errorf("corrupt config changed the environment override: %+v", got)
	}
}

// clearToken must keep the server URL. After logout the next thing anyone
// types is `keyring login`, and having to recall the URL each time is the
// small friction that leaves a token in the file instead.
func TestClearTokenKeepsServer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	t.Setenv("COFFER_CONFIG", path)
	t.Setenv("COFFER_SERVER", "")
	t.Setenv("COFFER_TOKEN", "")

	if err := saveConfig(Config{Server: "https://s", Token: "t", Username: "u"}); err != nil {
		t.Fatal(err)
	}
	if err := clearToken(loadConfig()); err != nil {
		t.Fatal(err)
	}
	got := loadConfig()
	if got.Token != "" {
		t.Errorf("token = %q, want it cleared", got.Token)
	}
	if got.Server != "https://s" {
		t.Errorf("server = %q, want it kept", got.Server)
	}
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

// The audit table must render newest at the top.
//
// The entries are supplied in the order the SERVER returns them — newest
// first, because the audit table's id is auto-increment and ORDER BY id DESC
// is chronological. The regression this guards is an earlier version that
// reversed the slice "to be sure" of the order, turning a correct
// newest-first listing into oldest-first and burying the most recent event
// at the bottom of the one view people scroll to.
func TestAuditOrderingIsNewestFirst(t *testing.T) {
	// Capture stdout the way run() does, via a pipe.
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = outW

	entries := []auditEntry{
		{At: "2026-10-04T18:05:00Z", Actor: "alice", Action: "secret.write", Path: "/x", Outcome: "deny"},
		{At: "2026-10-04T18:00:00Z", Actor: "admin", Action: "auth.login", Outcome: "allow"},
	}
	printAudit(entries)

	os.Stdout = old
	outW.Close()
	var buf bytes.Buffer
	io.Copy(&buf, outR)
	outR.Close()

	got := buf.String()
	iDeny := strings.Index(got, "secret.write")
	iLogin := strings.Index(got, "auth.login")
	if iLogin < 0 || iDeny < 0 {
		t.Fatalf("both entries should appear, got:\n%s", got)
	}
	if iDeny > iLogin {
		t.Errorf("audit reordered what the server sent — the 18:05 deny must stay above the 18:00 login:\n%s", got)
	}
	if strings.Contains(got, "\x1b[") {
		t.Error("audit output contains ANSI escapes under NO_COLOR")
	}
}

// A table footer must not claim "1 secrets": a count that reads like a
// template bug makes every other number on the screen suspect. footer()
// returns only the noun — the count is printed by Print alongside it.
func TestTablePluralization(t *testing.T) {
	for _, tc := range []struct {
		noun string
		n    int
		want string
	}{
		{"secrets", 1, "secret"},
		{"secrets", 2, "secrets"},
		{"entries", 1, "entry"},
		{"users", 1, "user"},
		{"grants", 1, "grant"},
		{"grants", 5, "grants"},
	} {
		tbl := NewTable("PATH")
		tbl.Noun = tc.noun
		for i := 0; i < tc.n; i++ {
			tbl.Add("/x")
		}
		if got := tbl.footer(); got != tc.want {
			t.Errorf("footer(%s, %d) = %q, want %q", tc.noun, tc.n, got, tc.want)
		}
	}
}

// JSON decoding of the server's error envelope must preserve both the status
// and the message, because a script branches on the status while a person
// reads the message.
func TestDecodeAPIError(t *testing.T) {
	err := decodeAPIError(403, "/api/v1/secrets/x",
		[]byte(`{"error":{"code":"Forbidden","message":"no grant covers read of /x"}}`))
	apiErr, ok := err.(*APIError)
	if !ok {
		t.Fatalf("got %T, want *APIError", err)
	}
	if apiErr.Status != 403 || apiErr.Message != "no grant covers read of /x" {
		t.Errorf("got %+v, want status 403 and the server's message", apiErr)
	}
	if !apiErr.IsForbidden() {
		t.Error("IsForbidden = false for a 403")
	}

	// A proxy's HTML error page must not be reported as a JSON parse
	// failure — that sends the reader looking for a bug in the client.
	html := decodeAPIError(502, "/api/v1/users", []byte("<html><body>Bad Gateway</body></html>"))
	if !strings.Contains(html.Error(), "Bad Gateway") {
		t.Errorf("HTML error = %q, want the body quoted", html.Error())
	}
	if strings.Contains(html.Error(), "invalid character") {
		t.Errorf("HTML error = %q, want no JSON parsing complaint", html.Error())
	}
}

// The login path must be uniform: an unknown user and a wrong password give
// the identical response, or the CLI becomes a username oracle.
func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	e.t.Setenv("COFFER_PASSWORD", "")

	run := func(user, pass string) (int, string) {
		e.t.Setenv("COFFER_USERNAME", user)
		e.t.Setenv("COFFER_PASSWORD", pass)
		// A fresh config each time, so a previous success cannot mask
		// this attempt.
		_ = os.Remove(e.cfg)
		code, _, stderr := e.run("login")
		e.t.Setenv("COFFER_USERNAME", "")
		e.t.Setenv("COFFER_PASSWORD", "")
		return code, stderr
	}

	codeGhost, msgGhost := run("ghost", adminPass)
	codeWrong, msgWrong := run("admin", "definitely-not-the-password")

	if codeGhost != 1 || codeWrong != 1 {
		t.Fatalf("exit codes = %d and %d, want both 1", codeGhost, codeWrong)
	}
	// The server's messages are identical by design; the CLI's wrapping
	// must be too, so that nothing in the chain distinguishes them.
	if msgGhost != msgWrong {
		t.Errorf("login failures differ, which would reveal which usernames exist:\n  unknown: %s\n  wrong pw: %s",
			msgGhost, msgWrong)
	}
	if !strings.Contains(msgGhost, "deliberately does not say which") {
		t.Errorf("login error = %q, want it to explain why the message is vague", msgGhost)
	}
}
