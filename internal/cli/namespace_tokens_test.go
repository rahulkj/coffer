package cli

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rahulkj/coffer/internal/ttl"
)

func TestResolveArgPathWithNamespace(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	t.Setenv("COFFER_CONFIG", cfgPath)
	t.Setenv("COFFER_NAMESPACE", "prod")

	if got, err := resolveArgPath("db/password"); err != nil || got != "/prod/db/password" {
		t.Errorf("relative under env namespace = %q, %v", got, err)
	}
	if got, err := resolveArgPath("/other/thing"); err != nil || got != "/other/thing" {
		t.Errorf("absolute path was rewritten to %q, %v", got, err)
	}
	if _, err := resolveArgPath("../escape"); err == nil {
		t.Error("traversal under a namespace was accepted")
	}
	if _, err := resolveArgPath("a//b"); err == nil {
		t.Error("double slash under a namespace was accepted")
	}

	// No namespace anywhere: the legacy root-relative reading, unchanged.
	t.Setenv("COFFER_NAMESPACE", "")
	if got, err := resolveArgPath("db/password"); err != nil || got != "/db/password" {
		t.Errorf("no namespace: %q, %v (want legacy /db/password)", got, err)
	}
	if got, err := resolvePrefixArg(""); err != nil || got != "/" {
		t.Errorf("empty prefix with no namespace = %q, %v", got, err)
	}

	// A stored namespace (config file) applies when the env is silent, and
	// resolvePrefixArg("") defaults to it.
	if err := os.WriteFile(cfgPath, []byte(`{"server":"http://x","namespace":"storedns"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := resolveArgPath("db/password"); err != nil || got != "/storedns/db/password" {
		t.Errorf("relative under stored namespace = %q, %v", got, err)
	}
	if got, err := resolvePrefixArg(""); err != nil || got != "/storedns" {
		t.Errorf("empty prefix = %q, %v, want /storedns", got, err)
	}
	if got, err := resolvePrefixArg("api"); err != nil || got != "/storedns/api" {
		t.Errorf("relative prefix = %q, %v", got, err)
	}
	if got, err := resolvePrefixArg("/"); err != nil || got != "/" {
		t.Errorf("root prefix = %q, %v", got, err)
	}
}

func TestParseTTLFlag(t *testing.T) {
	// Omitted is never — the documented default.
	if d, err := parseTTLFlag(""); err != nil || d != ttl.Never {
		t.Errorf("omitted = %v, %v", d, err)
	}
	cases := map[string]time.Duration{
		"720h": 720 * time.Hour,
		"30d":  30 * 24 * time.Hour,
		"1y":   365 * 24 * time.Hour,
		"5y":   5 * 365 * 24 * time.Hour,
	}
	for in, want := range cases {
		if d, err := parseTTLFlag(in); err != nil || d != want {
			t.Errorf("parseTTLFlag(%q) = %v, %v; want %v", in, d, err, want)
		}
	}
	if d, err := parseTTLFlag("unlimited"); err != nil || d != ttl.Never {
		t.Errorf("unlimited = %v, %v", d, err)
	}
	if _, err := parseTTLFlag("whenever"); err == nil {
		t.Error("bogus ttl accepted")
	}
	if _, err := parseTTLFlag("-1y"); err == nil {
		t.Error("negative ttl accepted")
	}
}

func TestExtractGlobalsNamespacePlacement(t *testing.T) {
	// Before the sub-command: global. After it: the command's own flag
	// (`tokens create --namespace` is a token scope, not the working
	// namespace) and must survive untouched.
	rest, global, err := extractGlobals([]string{
		"--namespace", "prod", "tokens", "create", "--namespace", "dev", "--name", "ci",
	})
	if err != nil {
		t.Fatal(err)
	}
	if global.namespace != "prod" {
		t.Errorf("global namespace = %q, want prod", global.namespace)
	}
	joined := ""
	for _, a := range rest {
		joined += a + " "
	}
	if joined != "tokens create --namespace dev --name ci " {
		t.Errorf("rest = %q, the command's --namespace was swallowed", joined)
	}

	rest, global, err = extractGlobals([]string{"--namespace=stage", "get", "x"})
	if err != nil {
		t.Fatal(err)
	}
	if global.namespace != "stage" || len(rest) != 2 {
		t.Errorf("equals form: ns=%q rest=%v", global.namespace, rest)
	}
}

func TestValidEnvName(t *testing.T) {
	for _, ok := range []string{"DB_PASS", "_x", "A1"} {
		if !validEnvName(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "1A", "A-B", "A B", "A.B"} {
		if validEnvName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
