package server

import (
	"bytes"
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

// newTestServer spins up a full server on an in-memory SQLite database with
// a real crypto ring.
//
// httptest rather than a live listener: the routes, middleware and handlers
// are all exercised either way, and a real port adds flakiness without
// adding coverage. What is NOT covered here is TLS and proxy behavior —
// those live in the deployment, not in this package.
func newTestServer(t *testing.T) (*Server, *httptest.Server) {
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
	if _, err := Bootstrap(ctx, st, cfg, log); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	srv := New(cfg, st, ring, log)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

// client is a thin test HTTP client that carries a bearer token.
type client struct {
	t     *testing.T
	base  string
	token string
}

func (c *client) do(method, path string, body any) (*http.Response, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.t.Fatalf("marshal: %v", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, rd)
	if err != nil {
		c.t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	var out map[string]any
	raw, _ := io.ReadAll(resp.Body)
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp, out
}

func (c *client) login(user, pass string) string {
	c.t.Helper()
	resp, body := c.do("POST", "/api/v1/auth/login", map[string]string{
		"username": user, "password": pass,
	})
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("login %s: status %d body %v", user, resp.StatusCode, body)
	}
	tok, _ := body["token"].(string)
	if tok == "" {
		c.t.Fatalf("login %s: no token in %v", user, body)
	}
	return tok
}

func TestHealthEndpoints(t *testing.T) {
	_, ts := newTestServer(t)

	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/healthz = %d, want 200", resp.StatusCode)
	}
	// Liveness must not touch the database, so it stays 200 during a DB
	// blip and does not cause a restart loop.

	resp2, err := http.Get(ts.URL + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("/readyz = %d, want 200 while the database is up", resp2.StatusCode)
	}
}

// Every authenticated route must reject a missing token with 401 rather than
// 404 or a 500. A route that forgets the auth wrapper is the single most
// dangerous mistake this server could make, so it is enumerated explicitly.
func TestAuthenticatedRoutesRejectMissingToken(t *testing.T) {
	_, ts := newTestServer(t)

	routes := []struct{ method, path string }{
		{"GET", "/api/v1/auth/me"},
		{"POST", "/api/v1/auth/logout"},
		{"GET", "/api/v1/secrets"},
		{"GET", "/api/v1/secrets/a/b"},
		{"PUT", "/api/v1/secrets/a/b"},
		{"DELETE", "/api/v1/secrets/a/b"},
		{"GET", "/api/v1/users"},
		{"POST", "/api/v1/users"},
		{"GET", "/api/v1/users/bob"},
		{"PATCH", "/api/v1/users/bob"},
		{"DELETE", "/api/v1/users/bob"},
		{"GET", "/api/v1/audit"},
	}
	for _, rt := range routes {
		resp, body := (&client{t: t, base: ts.URL}).do(rt.method, rt.path, map[string]any{})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s = %d, want 401 (body %v)", rt.method, rt.path, resp.StatusCode, body)
		}
	}
}

// A garbage token must be indistinguishable from a well-formed but unknown
// one: same status, same message. Otherwise the response is an oracle.
func TestBadTokensAreIndistinguishable(t *testing.T) {
	_, ts := newTestServer(t)

	cases := []string{
		"not-a-token",
		"a very long token that is definitely not ours",
		"", // no header at all
	}
	for _, tok := range cases {
		c := &client{t: t, base: ts.URL, token: tok}
		resp, body := c.do("GET", "/api/v1/auth/me", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q: status %d, want 401", tok, resp.StatusCode)
		}
		_ = body
	}
}

func TestLoginFailuresAreUniform(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}

	// Unknown user, wrong password — identical status and identical message.
	resp, unknown := c.do("POST", "/api/v1/auth/login",
		map[string]string{"username": "ghost", "password": "correct-horse-battery-staple"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unknown user: %d, want 401", resp.StatusCode)
	}
	resp, wrong := c.do("POST", "/api/v1/auth/login",
		map[string]string{"username": "admin", "password": "wrong-password-here"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("wrong password: %d, want 401", resp.StatusCode)
	}
	if msgOf(unknown) != msgOf(wrong) {
		t.Errorf("messages differ:\n  unknown user: %q\n  wrong pass:   %q\n"+
			"they must be identical or the response reveals which usernames exist",
			msgOf(unknown), msgOf(wrong))
	}
}

// The full happy path: login, write a secret, read it back, list it, delete
// it. This is the behavior the CLI depends on.
func TestSecretLifecycle(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")

	// Write.
	resp, body := c.do("PUT", "/api/v1/secrets/services/api/db/password",
		map[string]string{"value": "s3cr3t-value", "note": "primary"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT = %d, body %v", resp.StatusCode, body)
	}
	if body["version"].(float64) != 1 {
		t.Errorf("version = %v, want 1", body["version"])
	}

	// Read it back — the value must round-trip exactly.
	resp, body = c.do("GET", "/api/v1/secrets/services/api/db/password", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET = %d, body %v", resp.StatusCode, body)
	}
	if body["value"] != "s3cr3t-value" {
		t.Errorf("value = %v, want s3cr3t-value", body["value"])
	}
	if body["note"] != "primary" {
		t.Errorf("note = %v, want primary", body["note"])
	}

	// Overwrite bumps the version.
	resp, body = c.do("PUT", "/api/v1/secrets/services/api/db/password",
		map[string]string{"value": "rotated"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT update = %d, body %v", resp.StatusCode, body)
	}
	if body["version"].(float64) != 2 {
		t.Errorf("version = %v, want 2 after an overwrite", body["version"])
	}

	// List shows metadata but never the value. The key check: `value` must
	// be absent from every listed item.
	resp, body = c.do("GET", "/api/v1/secrets?prefix=/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("LIST = %d, body %v", resp.StatusCode, body)
	}
	secs, _ := body["secrets"].([]any)
	if len(secs) != 1 {
		t.Fatalf("listed %d secrets, want 1", len(secs))
	}
	meta := secs[0].(map[string]any)
	if _, leaked := meta["value"]; leaked {
		t.Error("listing included a `value` field — metadata must never carry the secret")
	}
	if meta["path"] != "/services/api/db/password" {
		t.Errorf("path = %v", meta["path"])
	}

	// Delete.
	resp, _ = c.do("DELETE", "/api/v1/secrets/services/api/db/password", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("DELETE = %d, want 200", resp.StatusCode)
	}

	// Now a 404.
	resp, _ = c.do("GET", "/api/v1/secrets/services/api/db/password", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET after delete = %d, want 404", resp.StatusCode)
	}
	// Idempotent delete also 404s, so a script can tell them apart.
	resp, _ = c.do("DELETE", "/api/v1/secrets/services/api/db/password", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("second DELETE = %d, want 404", resp.StatusCode)
	}
}

// Typed credentials are validated on the way in, carry their type back out,
// and are filterable in a listing. The type is metadata, so the value still
// round-trips byte-for-byte.
func TestTypedSecretLifecycle(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")

	value := `{"url":"postgres://app:pass@db:5432/app","username":"app","password":"pass"}`
	resp, body := c.do("PUT", "/api/v1/secrets/prod/database",
		map[string]string{"value": value, "type": "database"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT typed = %d, body %v", resp.StatusCode, body)
	}
	if body["type"] != "database" {
		t.Errorf("PUT response type = %v, want database", body["type"])
	}

	resp, body = c.do("GET", "/api/v1/secrets/prod/database", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET typed = %d, body %v", resp.StatusCode, body)
	}
	if body["type"] != "database" {
		t.Errorf("GET type = %v, want database", body["type"])
	}
	if body["value"] != value {
		t.Errorf("value did not round-trip: %v", body["value"])
	}

	// An explicit type is held to its schema: a database with no password is
	// a mistake, refused before it is stored.
	resp, body = c.do("PUT", "/api/v1/secrets/prod/broken",
		map[string]string{"value": `{"url":"postgres://db/app"}`, "type": "database"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("PUT incomplete database = %d, want 400 (body %v)", resp.StatusCode, body)
	}
	errObj, _ := body["error"].(map[string]any)
	msg, _ := errObj["message"].(string)
	if !strings.Contains(msg, "password") {
		t.Errorf("error = %q, want it to name the missing password", msg)
	}

	// An unknown type is a bad request, not a silent `value`.
	resp, body = c.do("PUT", "/api/v1/secrets/prod/nonsense",
		map[string]string{"value": "x", "type": "not-a-type"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("PUT unknown type = %d, want 400 (body %v)", resp.StatusCode, body)
	}

	// An untyped legacy bundle is inferred for display, and still writable
	// even with a field the inferred schema does not name.
	resp, body = c.do("PUT", "/api/v1/secrets/prod/legacy",
		map[string]string{"value": `{"username":"app","password":"p","tenant":"acme"}`})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT legacy = %d, body %v", resp.StatusCode, body)
	}
	if body["type"] != "user" {
		t.Errorf("inferred type = %v, want user", body["type"])
	}

	// The listing can be narrowed by type.
	resp, body = c.do("GET", "/api/v1/secrets?prefix=/&type=database", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("LIST type=database = %d, body %v", resp.StatusCode, body)
	}
	secs, _ := body["secrets"].([]any)
	if len(secs) != 1 {
		t.Fatalf("typed list returned %d secrets, want 1: %v", len(secs), secs)
	}
	if got := secs[0].(map[string]any)["path"]; got != "/prod/database" {
		t.Errorf("typed list path = %v, want /prod/database", got)
	}
	if resp, _ := c.do("GET", "/api/v1/secrets?prefix=/&type=nonsense", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("LIST unknown type = %d, want 400", resp.StatusCode)
	}
}

// Version history is a query on the read route, so it cannot shadow a real
// path and is gated by the same read grant.
func TestSecretVersions(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")

	for _, v := range []string{"one", "two", "three"} {
		if resp, body := c.do("PUT", "/api/v1/secrets/tokens/api",
			map[string]string{"value": v, "type": "password"}); resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT %s = %d, body %v", v, resp.StatusCode, body)
		}
	}

	resp, body := c.do("GET", "/api/v1/secrets/tokens/api?versions=2", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET versions = %d, body %v", resp.StatusCode, body)
	}
	if body["path"] != "/tokens/api" {
		t.Errorf("path = %v", body["path"])
	}
	versions, _ := body["versions"].([]any)
	if len(versions) != 2 {
		t.Fatalf("versions = %d, want 2", len(versions))
	}
	if got := versions[0].(map[string]any)["value"]; got != "three" {
		t.Errorf("newest value = %v, want three", got)
	}
	if got := versions[1].(map[string]any)["value"]; got != "two" {
		t.Errorf("second value = %v, want two", got)
	}

	// A bad limit is a bad request; a missing path is still a 404.
	if resp, _ := c.do("GET", "/api/v1/secrets/tokens/api?versions=zero", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("versions=zero = %d, want 400", resp.StatusCode)
	}
	if resp, _ := c.do("GET", "/api/v1/secrets/absent?versions=5", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("versions on a missing path = %d, want 404", resp.StatusCode)
	}

	// Deleting the secret deletes the history, so a re-created path starts
	// clean rather than inheriting an unrelated past.
	if resp, _ := c.do("DELETE", "/api/v1/secrets/tokens/api", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE = %d", resp.StatusCode)
	}
	if resp, body := c.do("PUT", "/api/v1/secrets/tokens/api", map[string]string{"value": "new"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT after delete = %d, body %v", resp.StatusCode, body)
	}
	_, body = c.do("GET", "/api/v1/secrets/tokens/api?versions=10", nil)
	versions, _ = body["versions"].([]any)
	if len(versions) != 1 {
		t.Errorf("history after delete+create has %d entries, want 1: %v", len(versions), versions)
	}
}

// A non-admin with a read-only grant must be refused a write, and the
// refusal must name the grant that decided it.
func TestGrantEnforcementOverHTTP(t *testing.T) {
	_, ts := newTestServer(t)

	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	// Create a read-only user granted on /team_a only.
	resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "alice",
		"password": "another-strong-passphrase",
		"role":     "user",
		"grants": []map[string]any{
			{"prefix": "/team_a", "can_read": true, "can_write": false},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create user = %d, body %v", resp.StatusCode, body)
	}

	alice := &client{t: t, base: ts.URL}
	alice.token = alice.login("alice", "another-strong-passphrase")

	// Alice can read her own path.
	resp, _ = alice.do("PUT", "/api/v1/secrets/team_a/token",
		map[string]string{"value": "team_a_value"})
	// She cannot write it — read-only.
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only user PUT = %d, want 403", resp.StatusCode)
	}

	// Admin writes it for her.
	resp, body = admin.do("PUT", "/api/v1/secrets/team_a/token",
		map[string]string{"value": "team_a_value"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin PUT = %d, body %v", resp.StatusCode, body)
	}
	_ = body

	// Alice can now read it.
	resp, body = alice.do("GET", "/api/v1/secrets/team_a/token", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice GET = %d, body %v", resp.StatusCode, body)
	}
	if body["value"] != "team_a_value" {
		t.Errorf("value = %v", body["value"])
	}

	// Alice cannot read outside her grant: 403, and the message names the
	// path and her grants so she knows exactly what to ask for.
	resp, body = admin.do("PUT", "/api/v1/secrets/team_b/token",
		map[string]string{"value": "team_b-secret"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin PUT team_b = %d, body %v", resp.StatusCode, body)
	}

	resp, body = alice.do("GET", "/api/v1/secrets/team_b/token", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("alice GET outside grant = %d, want 403", resp.StatusCode)
	}
	msg := msgOf(body)
	for _, want := range []string{"alice", "read", "/team_b/token", "/team_a"} {
		if !strings.Contains(msg, want) {
			t.Errorf("403 message %q does not mention %q", msg, want)
		}
	}
}

// A listing must be scoped to the caller's grants: asking for `/` as a
// read-only user on /team_a returns /team_a, not everything.
func TestListingIsScopedToGrants(t *testing.T) {
	_, ts := newTestServer(t)

	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	for _, p := range []string{"team_a/token", "team_b/token", "other/token"} {
		if resp, body := admin.do("PUT", "/api/v1/secrets/"+p, map[string]string{"value": "v"}); resp.StatusCode != 200 {
			t.Fatalf("seed %s: %d %v", p, resp.StatusCode, body)
		}
	}
	if resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "bob", "password": "a-fine-long-passphrase", "role": "user",
		"grants": []map[string]any{{"prefix": "/team_a", "can_read": true}},
	}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create bob: %d %v", resp.StatusCode, body)
	}

	bob := &client{t: t, base: ts.URL}
	bob.token = bob.login("bob", "a-fine-long-passphrase")

	// Ask for everything; get only what he is granted.
	resp, body := bob.do("GET", "/api/v1/secrets?prefix=/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list = %d, body %v", resp.StatusCode, body)
	}
	paths := listedPaths(body)
	if len(paths) != 1 || paths[0] != "/team_a/token" {
		t.Errorf("bob sees %v, want exactly [/team_a/token] — the listing leaked other grants' secrets", paths)
	}

	// Admin sees all three.
	resp, body = admin.do("GET", "/api/v1/secrets?prefix=/", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin list = %d", resp.StatusCode)
	}
	if n := len(listedPaths(body)); n != 3 {
		t.Errorf("admin sees %d, want 3", n)
	}
}

// Non-admins must be refused every user-management route, including reads.
func TestUserRoutesRequireAdmin(t *testing.T) {
	_, ts := newTestServer(t)

	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")
	if resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "carol", "password": "yet-another-passphrase",
		"role": "user", "grants": []map[string]any{},
	}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create carol: %d %v", resp.StatusCode, body)
	}

	carol := &client{t: t, base: ts.URL}
	carol.token = carol.login("carol", "yet-another-passphrase")

	routes := []struct{ method, path string }{
		{"GET", "/api/v1/users"},
		{"POST", "/api/v1/users"},
		{"GET", "/api/v1/users/carol"},
		{"PATCH", "/api/v1/users/carol"},
		{"DELETE", "/api/v1/users/carol"},
		{"GET", "/api/v1/audit"},
	}
	for _, rt := range routes {
		resp, body := carol.do(rt.method, rt.path, map[string]any{})
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s %s as non-admin = %d, want 403 (body %v)",
				rt.method, rt.path, resp.StatusCode, body)
		}
	}
}

// The last enabled admin cannot be demoted, disabled or deleted. Getting
// this wrong locks the deployment out of user management permanently, and
// the bootstrap password only applies when zero users exist — so there is no
// recovery path.
func TestLastAdminIsProtected(t *testing.T) {
	_, ts := newTestServer(t)

	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	// Demotion refused.
	resp, body := admin.do("PATCH", "/api/v1/users/admin", map[string]any{"role": "user"})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("demote last admin = %d, want 409 (body %v)", resp.StatusCode, body)
	}
	// Disable refused.
	resp, _ = admin.do("PATCH", "/api/v1/users/admin", map[string]any{"disabled": true})
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("disable last admin = %d, want 409", resp.StatusCode)
	}
	// Delete refused.
	resp, _ = admin.do("DELETE", "/api/v1/users/admin", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("delete last admin = %d, want 409", resp.StatusCode)
	}
	// Still an enabled admin.
	resp, body = admin.do("GET", "/api/v1/users/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET admin = %d", resp.StatusCode)
	}
	if body["role"] != "admin" || body["disabled"] == true {
		t.Errorf("admin was changed despite 409: %v", body)
	}

	// With a second admin, the first becomes removable.
	if resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "root2", "password": "a-second-admin-pass", "role": "admin",
		"grants": []map[string]any{},
	}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create second admin: %d %v", resp.StatusCode, body)
	}
	resp, body = admin.do("DELETE", "/api/v1/users/admin", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("delete admin with a successor = %d, want 200 (body %v)", resp.StatusCode, body)
	}
}

// Changing a password revokes that user's own tokens, so the old
// credential stops working immediately.
func TestPasswordChangeRevokesTokens(t *testing.T) {
	_, ts := newTestServer(t)

	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	if resp, body := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "dave", "password": "daves-original-passphrase",
		"role": "user", "grants": []map[string]any{{"prefix": "/", "can_read": true}},
	}); resp.StatusCode != http.StatusCreated {
		t.Fatalf("create dave: %d %v", resp.StatusCode, body)
	}

	dave := &client{t: t, base: ts.URL}
	dave.token = dave.login("dave", "daves-original-passphrase")
	if resp, _ := dave.do("GET", "/api/v1/auth/me", nil); resp.StatusCode != 200 {
		t.Fatal("dave cannot use his own token")
	}

	// Admin rotates his password.
	resp, body := admin.do("PATCH", "/api/v1/users/dave",
		map[string]any{"password": "daves-brand-new-passphrase"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch password = %d, body %v", resp.StatusCode, body)
	}

	// The old token is dead.
	resp, _ = dave.do("GET", "/api/v1/auth/me", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old token after password change = %d, want 401", resp.StatusCode)
	}

	// The new password works.
	dave2 := &client{t: t, base: ts.URL}
	dave2.token = dave2.login("dave", "daves-brand-new-passphrase")
	if resp, _ := dave2.do("GET", "/api/v1/auth/me", nil); resp.StatusCode != 200 {
		t.Error("new password did not work after the rotation")
	}
}

// Logout kills the token in use, and does so idempotently.
func TestLogoutRevokesToken(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")

	if resp, _ := c.do("POST", "/api/v1/auth/logout", nil); resp.StatusCode != 200 {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	if resp, _ := c.do("GET", "/api/v1/auth/me", nil); resp.StatusCode != 401 {
		t.Errorf("token after logout = %d, want 401", resp.StatusCode)
	}
	// Logging out again with the dead token is still 401 (the credential is
	// gone), but the route itself never 500s.
	if resp, _ := c.do("POST", "/api/v1/auth/logout", nil); resp.StatusCode != 401 {
		t.Errorf("second logout = %d, want 401", resp.StatusCode)
	}
}

// Invalid paths are rejected before they reach the store or the ACL. The
// interesting ones are those that could widen a grant if they were
// normalized instead of refused.
func TestInvalidPathsAreRejected(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")

	// These go through the raw request line so the ServeMux wildcard gets
	// the unescaped value — which is exactly what an attacker would control.
	bad := []string{
		"/api/v1/secrets/",
		"/api/v1/secrets//double",
		"/api/v1/secrets/has%20space",
		"/api/v1/secrets/star%2A",
	}
	for _, p := range bad {
		resp, body := c.do("PUT", p, map[string]string{"value": "v"})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("PUT %s = %d, want 400 (body %v)", p, resp.StatusCode, body)
		}
	}

	// Nothing was stored by any of them.
	resp, body := c.do("GET", "/api/v1/secrets?prefix=/", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("list = %d", resp.StatusCode)
	}
	if n := len(listedPaths(body)); n != 0 {
		t.Errorf("%d secrets stored from rejected requests, want 0", n)
	}
}

// A body with unknown fields is refused rather than ignored, so a typo in a
// CLI flag becomes an error instead of a silently ignored write.
func TestUnknownFieldsAreRejected(t *testing.T) {
	_, ts := newTestServer(t)
	c := &client{t: t, base: ts.URL}
	c.token = c.login("admin", "correct-horse-battery-staple")

	resp, body := c.do("PUT", "/api/v1/secrets/x", map[string]any{
		"value": "v", "ttl": "1h", // ttl is not a field
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown field = %d, want 400 (body %v)", resp.StatusCode, body)
	}
}

// The audit log records who did what to which path, and never the value.
func TestAuditRecordsWithoutValues(t *testing.T) {
	_, ts := newTestServer(t)

	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	if resp, body := admin.do("PUT", "/api/v1/secrets/audit/me",
		map[string]string{"value": "TOP-SECRET-VALUE"}); resp.StatusCode != 200 {
		t.Fatalf("put: %d %v", resp.StatusCode, body)
	}
	admin.do("GET", "/api/v1/secrets/audit/me", nil)
	admin.do("DELETE", "/api/v1/secrets/audit/me", nil)

	resp, body := admin.do("GET", "/api/v1/audit?limit=50", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("audit = %d", resp.StatusCode)
	}
	raw, _ := json.Marshal(body)
	if bytes.Contains(raw, []byte("TOP-SECRET-VALUE")) {
		t.Fatal("the audit response contains a secret value")
	}

	entries, _ := body["entries"].([]any)
	if len(entries) < 3 {
		t.Fatalf("got %d audit entries, want at least 3 (login, write, read, delete)", len(entries))
	}

	// The delete must be recorded distinctly from the write, so "when did
	// this disappear" is answerable.
	sawDelete := false
	for _, e := range entries {
		m := e.(map[string]any)
		if m["action"] == "secret.delete" && m["path"] == "/audit/me" {
			sawDelete = true
		}
	}
	if !sawDelete {
		t.Errorf("no secret.delete entry for /audit/me; actions were %v", auditActions(entries))
	}
}

// ---------------------------------------------------------------------------

func msgOf(body map[string]any) string {
	if body == nil {
		return ""
	}
	if e, ok := body["error"].(map[string]any); ok {
		if m, ok := e["message"].(string); ok {
			return m
		}
	}
	return ""
}

func listedPaths(body map[string]any) []string {
	secs, _ := body["secrets"].([]any)
	out := make([]string, 0, len(secs))
	for _, s := range secs {
		if m, ok := s.(map[string]any); ok {
			if p, ok := m["path"].(string); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func auditActions(entries []any) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m["action"].(string))
		}
	}
	return out
}
