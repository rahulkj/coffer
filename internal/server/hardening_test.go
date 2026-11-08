package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rahulkj/coffer/internal/crypto"
	"github.com/rahulkj/coffer/internal/store"
)

// newTestServerCfg is newTestServer with the ability to change Config before
// the server is built. It exists for tests that need a metrics token, a
// tighter rate limit, or the personal namespace disabled.
func newTestServerCfg(t *testing.T, mutate func(*Config)) (*Server, *httptest.Server) {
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
	log := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))

	cfg := Config{
		Addr:              ":0",
		TokenTTL:          time.Hour,
		BootstrapAdmin:    "admin",
		BootstrapPassword: "correct-horse-battery-staple",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if _, err := Bootstrap(ctx, st, cfg, log); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	srv := New(cfg, st, ring, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func createUser(t *testing.T, admin *client, username, password string, grants []map[string]any) {
	t.Helper()
	if grants == nil {
		grants = []map[string]any{}
	}
	resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": username, "password": password, "role": "user", "grants": grants,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create %s = %d, body %v", username, resp.StatusCode, body)
	}
}

// Every non-admin gets read/write in /users/<name> without an explicit grant,
// and that namespace is invisible to every other non-admin.
func TestPersonalNamespaceIsPrivate(t *testing.T) {
	_, ts := newTestServer(t)
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")

	createUser(t, admin, "alice", "alice-long-passphrase", nil)
	createUser(t, admin, "bob", "bob-long-passphrase", nil)

	alice := newClient(t, ts, "alice", "alice-long-passphrase")
	bob := newClient(t, ts, "bob", "bob-long-passphrase")

	// Alice can create and read her own home with no grant from an admin.
	if resp, body := alice.do("PUT", "/api/v1/secrets/users/alice/notes",
		map[string]string{"value": "alice-only"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("alice PUT home = %d, body %v", resp.StatusCode, body)
	}
	if got := readValue(t, alice, "users/alice/notes"); got != "alice-only" {
		t.Errorf("alice read own home = %q", got)
	}

	// Her listing contains only her namespace.
	resp, body := alice.do("GET", "/api/v1/secrets?prefix=/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice list = %d, body %v", resp.StatusCode, body)
	}
	if paths := listedPaths(body); len(paths) != 1 || paths[0] != "/users/alice/notes" {
		t.Fatalf("alice listing = %v, want only /users/alice/notes", paths)
	}

	// Bob cannot guess, read, write or list Alice's home.
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/secrets/users/alice/notes", nil},
		{"PUT", "/api/v1/secrets/users/alice/notes", map[string]string{"value": "stolen"}},
		{"DELETE", "/api/v1/secrets/users/alice/notes", nil},
	} {
		resp, body := bob.do(tc.method, tc.path, tc.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("bob %s %s = %d, want 403 (body %v)", tc.method, tc.path, resp.StatusCode, body)
		}
	}

	resp, body = bob.do("GET", "/api/v1/secrets?prefix=/users/alice", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bob list alice = %d, body %v", resp.StatusCode, body)
	}
	if paths := listedPaths(body); len(paths) != 0 {
		t.Errorf("bob listing of alice's home leaked %v", paths)
	}

	// Bob has a home of his own, and Alice cannot reach it.
	if resp, body := bob.do("PUT", "/api/v1/secrets/users/bob/notes",
		map[string]string{"value": "bob-only"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("bob PUT home = %d, body %v", resp.StatusCode, body)
	}
	if resp, _ := alice.do("GET", "/api/v1/secrets/users/bob/notes", nil); resp.StatusCode != http.StatusForbidden {
		t.Errorf("alice read bob's home = %d, want 403", resp.StatusCode)
	}

	// Admin remains the exception, by design.
	if got := readValue(t, admin, "users/alice/notes"); got != "alice-only" {
		t.Errorf("admin read alice home = %q", got)
	}

	// whoami reports the home so the CLI can show it.
	_, me := alice.do("GET", "/api/v1/auth/me", nil)
	if me["home"] != "/users/alice" {
		t.Errorf("alice home = %v, want /users/alice", me["home"])
	}
}

// Usernames may contain characters paths reject. Those accounts still get a
// private home, keyed by the stable user id rather than a lossy slug.
func TestPersonalNamespaceForPathUnsafeUsername(t *testing.T) {
	_, ts := newTestServer(t)
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")
	createUser(t, admin, "jane-doe", "jane-long-passphrase", nil)

	jane := newClient(t, ts, "jane-doe", "jane-long-passphrase")
	_, me := jane.do("GET", "/api/v1/auth/me", nil)
	home, _ := me["home"].(string)
	if home == "" || home == "/users/jane-doe" {
		t.Fatalf("home = %q, want a path-safe id-derived namespace", home)
	}
	if !strings.HasPrefix(home, "/users/") {
		t.Fatalf("home = %q, want a /users/ prefix", home)
	}
	resp, body := jane.do("PUT", "/api/v1/secrets"+home+"/token",
		map[string]string{"value": "jane-only"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("jane PUT home = %d, body %v", resp.StatusCode, body)
	}
}

func TestPersonalNamespaceCanBeDisabled(t *testing.T) {
	_, ts := newTestServerCfg(t, func(c *Config) { c.DisablePersonalNamespace = true })
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")
	createUser(t, admin, "alice", "alice-long-passphrase", nil)
	alice := newClient(t, ts, "alice", "alice-long-passphrase")

	if resp, _ := alice.do("PUT", "/api/v1/secrets/users/alice/x",
		map[string]string{"value": "v"}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("PUT with personal namespace disabled = %d, want 403", resp.StatusCode)
	}
	_, me := alice.do("GET", "/api/v1/auth/me", nil)
	if _, ok := me["home"]; ok {
		t.Errorf("home = %v, want it absent when the feature is disabled", me["home"])
	}
}

// Metrics are admin-only by default, accepted with a scrape token, and never
// labelled with a secret's path or value.
func TestMetricsAreAuthorizedAndDoNotLeakPaths(t *testing.T) {
	_, ts := newTestServer(t)
	admin := newClient(t, ts, "admin", "correct-horse-battery-staple")
	createUser(t, admin, "bob", "bob-long-passphrase", nil)
	bob := newClient(t, ts, "bob", "bob-long-passphrase")

	if resp, body := admin.do("PUT", "/api/v1/secrets/teams/payments/db",
		map[string]string{"value": "super-secret-value"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("seed = %d, body %v", resp.StatusCode, body)
	}

	resp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous /metrics = %d, want 401", resp.StatusCode)
	}

	req, _ := http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+bob.token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-admin /metrics = %d, want 403 (body %s)", resp.StatusCode, raw)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+admin.token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin /metrics = %d, body %s", resp.StatusCode, raw)
	}
	body := string(raw)
	for _, want := range []string{
		"coffer_http_requests_total",
		"coffer_http_request_duration_seconds",
		"coffer_secret_operations_total",
		"coffer_auth_logins_total",
		"coffer_build_info",
		"/api/v1/secrets/{path...}",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
	for _, leak := range []string{"/teams/payments/db", "super-secret-value"} {
		if strings.Contains(body, leak) {
			t.Errorf("metrics leaked %q:\n%s", leak, body)
		}
	}
}

func TestMetricsScrapeToken(t *testing.T) {
	const scrape = "metrics-scrape-token"
	_, ts := newTestServerCfg(t, func(c *Config) { c.MetricsToken = scrape })

	req, _ := http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+scrape)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scrape token /metrics = %d, body %s", resp.StatusCode, raw)
	}

	req, _ = http.NewRequest("GET", ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong token /metrics = %d, want 401", resp.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	_, ts := newTestServerCfg(t, func(c *Config) { c.LoginAttemptsPerMinute = 2 })

	c := &client{t: t, base: ts.URL}
	for i := 0; i < 2; i++ {
		resp, _ := c.do("POST", "/api/v1/auth/login", map[string]string{
			"username": "admin", "password": "wrong-password",
		})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, resp.StatusCode)
		}
	}
	resp, body := c.do("POST", "/api/v1/auth/login", map[string]string{
		"username": "admin", "password": "correct-horse-battery-staple",
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("attempt over the limit = %d, want 429 (body %v)", resp.StatusCode, body)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Error("429 has no Retry-After header")
	}
}

func TestSecurityHeadersAndRequestID(t *testing.T) {
	_, ts := newTestServer(t)

	req, _ := http.NewRequest("GET", ts.URL+"/healthz", nil)
	req.Header.Set("X-Request-ID", "caller-supplied-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if got := resp.Header.Get("X-Request-ID"); got != "caller-supplied-123" {
		t.Errorf("X-Request-ID = %q, want the caller's safe value echoed", got)
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "no-referrer",
		"Cache-Control":             "no-store",
		"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
	} {
		if got := resp.Header.Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	// A header that is too long to be a safe log field is replaced, not echoed.
	req, _ = http.NewRequest("GET", ts.URL+"/healthz", nil)
	req.Header.Set("X-Request-ID", strings.Repeat("x", 200))
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("X-Request-ID"); got == strings.Repeat("x", 200) || got == "" {
		t.Errorf("X-Request-ID = %q, want a generated replacement", got)
	}
}

func TestWriteJSONMarshalsBeforeWritingStatus(t *testing.T) {
	rr := httptest.NewRecorder()
	writeJSON(rr, http.StatusOK, map[string]any{"impossible": make(chan int)})
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rr.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not JSON: %v (%q)", err, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "internal error") {
		t.Errorf("body = %q, want the generic error envelope", rr.Body.String())
	}
}

func TestClientIPOnlyTrustsConfiguredProxies(t *testing.T) {
	anyProxy, err := ParseTrustedProxies("*")
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := ParseTrustedProxies("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}

	req := func(remote, xff string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		return r
	}

	tests := []struct {
		name    string
		proxies TrustedProxies
		remote  string
		xff     string
		want    string
	}{
		{"no trust ignores header", TrustedProxies{}, "8.8.8.8:1234", "1.2.3.4", "8.8.8.8"},
		{"trusted peer uses header", cluster, "10.0.0.5:1234", "1.2.3.4", "1.2.3.4"},
		{"rightmost untrusted hop wins", cluster, "10.0.0.5:1234", "9.9.9.9, 1.2.3.4, 10.0.0.9", "1.2.3.4"},
		{"untrusted peer cannot spoof", cluster, "8.8.8.8:1234", "1.2.3.4", "8.8.8.8"},
		{"any proxy trusts header", anyProxy, "8.8.8.8:1234", "1.2.3.4", "1.2.3.4"},
		{"any proxy uses the hop it appended", anyProxy, "8.8.8.8:1234", "9.9.9.9, 1.2.3.4", "1.2.3.4"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{trustedProxies: tt.proxies}
			if got := s.clientIP(req(tt.remote, tt.xff)); got != tt.want {
				t.Errorf("clientIP = %q, want %q", got, tt.want)
			}
		})
	}

	if _, err := ParseTrustedProxies("not-a-cidr"); err == nil {
		t.Error("ParseTrustedProxies(not-a-cidr) = nil, want an error")
	}
}
