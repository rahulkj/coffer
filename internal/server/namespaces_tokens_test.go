package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rahulkj/coffer/internal/store"
)

// seedNamespaceSecret creates the "prod" namespace (as admin), writes a
// secret in it, and creates alice with the given grant on /prod — through
// the public API, so grant→membership sync is exercised as a client sees
// it.
func seedNamespaceSecret(t *testing.T, tsURL string) (*client, *client) {
	t.Helper()
	admin := &client{t: t, base: tsURL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	resp, body := admin.do("POST", "/api/v1/namespaces", map[string]any{"name": "prod", "description": "production"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create namespace: %d %v", resp.StatusCode, body)
	}
	resp, _ = admin.do("PUT", "/api/v1/secrets/prod/db/password", map[string]any{"value": "s3cr3t"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("put secret: %d", resp.StatusCode)
	}
	resp, _ = admin.do("POST", "/api/v1/users", map[string]any{
		"username": "alice", "password": "alice-passphrase-1", "role": "user",
		"grants": []map[string]any{{"prefix": "/prod", "can_read": true, "can_write": true}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create alice: %d", resp.StatusCode)
	}
	alice := &client{t: t, base: tsURL}
	alice.token = alice.login("alice", "alice-passphrase-1")
	return admin, alice
}

func TestNamespaceGateAndMembership(t *testing.T) {
	srv, ts := newTestServer(t)
	admin, alice := seedNamespaceSecret(t, ts.URL)

	// alice was granted /prod:write, which synced her membership: she can
	// read, and the namespace lists her.
	resp, body := alice.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusOK || body["value"] != "s3cr3t" {
		t.Fatalf("alice read: %d %v", resp.StatusCode, body)
	}
	resp, body = alice.do("GET", "/api/v1/namespaces/prod", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alice namespace: %d %v", resp.StatusCode, body)
	}

	// Removing the membership row directly (bypassing grant sync) leaves
	// the grant intact — the gate must still refuse, naming membership.
	aliceUser, err := srv.store.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.store.DeleteMember(context.Background(), "prod", aliceUser.ID); err != nil {
		t.Fatal(err)
	}
	resp, body = alice.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-member read = %d, want 403", resp.StatusCode)
	}
	if msg := msgOf(body); msg == "" || !strings.Contains(msg, "not a member") {
		t.Errorf("message %q does not name membership", msg)
	}

	// Re-add as reader: reads pass, writes fail at the membership ceiling
	// even though her grant allows write.
	if err := srv.store.UpsertMember(context.Background(), "prod", aliceUser.ID, store.NamespaceRoleReader); err != nil {
		t.Fatal(err)
	}
	resp, _ = alice.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reader member read = %d, want 200", resp.StatusCode)
	}
	resp, body = alice.do("PUT", "/api/v1/secrets/prod/db/password", map[string]any{"value": "x"})
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(msgOf(body), "reader") {
		t.Fatalf("reader member write = %d %v", resp.StatusCode, body)
	}

	// A disabled namespace refuses everyone non-admin.
	resp, _ = admin.do("PATCH", "/api/v1/namespaces/prod", map[string]any{"disabled": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable namespace: %d", resp.StatusCode)
	}
	resp, body = alice.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(msgOf(body), "disabled") {
		t.Fatalf("disabled namespace read = %d %v", resp.StatusCode, body)
	}
}

// A grant written before its namespace existed (here: directly in the
// store, bypassing the API's grant→membership sync) must survive the
// namespace crystallising on someone else's first write. Registration
// would otherwise revoke access the grants describe — a breaking change
// disguised as a security feature.
func TestNamespaceCrystalliseSyncsExistingGrants(t *testing.T) {
	srv, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	resp, _ := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "alice", "password": "alice-passphrase-1", "role": "user",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create alice: %d", resp.StatusCode)
	}
	aliceUser, err := srv.store.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	// Grant straight in the store: no namespace row, no membership.
	if err := srv.store.ReplaceGrants(context.Background(), aliceUser.ID, []store.Grant{
		{UserID: aliceUser.ID, Prefix: "/legacy", CanRead: true, CanWrite: true},
	}); err != nil {
		t.Fatal(err)
	}
	alice := &client{t: t, base: ts.URL}
	alice.token = alice.login("alice", "alice-passphrase-1")

	// The admin's first write crystallises "legacy" with only the admin
	// as a member; alice's pre-existing grant must be synced in.
	resp, _ = admin.do("PUT", "/api/v1/secrets/legacy/item", map[string]any{"value": "v"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin write: %d", resp.StatusCode)
	}
	resp, body := alice.do("GET", "/api/v1/secrets/legacy/item", nil)
	if resp.StatusCode != http.StatusOK || body["value"] != "v" {
		t.Fatalf("alice (pre-existing grant) read after crystallise = %d %v, want 200", resp.StatusCode, body)
	}
}

func TestNamespaceCreateValidationAndDeleteGuard(t *testing.T) {
	_, ts := newTestServer(t)
	admin := &client{t: t, base: ts.URL}
	admin.token = admin.login("admin", "correct-horse-battery-staple")

	for _, bad := range []string{"", "users", "a/b", "has-dash"} {
		resp, _ := admin.do("POST", "/api/v1/namespaces", map[string]any{"name": bad})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("create %q = %d, want 400", bad, resp.StatusCode)
		}
	}
	resp, _ := admin.do("POST", "/api/v1/namespaces", map[string]any{"name": "teamx"})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create teamx = %d", resp.StatusCode)
	}
	resp, _ = admin.do("POST", "/api/v1/namespaces", map[string]any{"name": "teamx"})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate = %d, want 409", resp.StatusCode)
	}
	// Non-empty refuses without purge; with purge the secret goes too.
	admin.do("PUT", "/api/v1/secrets/teamx/one", map[string]any{"value": "v"})
	resp, _ = admin.do("DELETE", "/api/v1/namespaces/teamx", nil)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("delete non-empty = %d, want 409", resp.StatusCode)
	}
	resp, _ = admin.do("DELETE", "/api/v1/namespaces/teamx?purge=true", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("purge delete = %d", resp.StatusCode)
	}
	resp, _ = admin.do("GET", "/api/v1/secrets/teamx/one", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("purged secret = %d, want 404", resp.StatusCode)
	}
}

func TestAPITokenLifecycleAndScope(t *testing.T) {
	_, ts := newTestServer(t)
	admin, alice := seedNamespaceSecret(t, ts.URL)
	_ = admin

	// Default TTL: omitted ttl_seconds means never expires.
	resp, body := alice.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "ci", "namespace": "prod", "can_read": true, "can_write": true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create token: %d %v", resp.StatusCode, body)
	}
	rawToken, _ := body["token"].(string)
	if rawToken == "" {
		t.Fatalf("no raw token in %v", body)
	}
	if body["never_expires"] != true {
		t.Errorf("default token never_expires = %v, want true", body["never_expires"])
	}

	api := &client{t: t, base: ts.URL, token: rawToken}
	resp, body = api.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusOK || body["value"] != "s3cr3t" {
		t.Fatalf("api token read = %d %v", resp.StatusCode, body)
	}
	// Outside its namespace: refused at the token gate.
	resp, body = api.do("GET", "/api/v1/secrets/other/thing", nil)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(msgOf(body), "scoped to namespace") {
		t.Fatalf("api token cross-namespace = %d %v", resp.StatusCode, body)
	}
	// An API token cannot mint further tokens.
	resp, _ = api.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "evil", "namespace": "prod", "can_read": true,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("api token minting = %d, want 403", resp.StatusCode)
	}
	// …nor administer users (alice is not an admin anyway; the kind gate
	// is covered by the admin-token case below).

	// Revoke by name through the session; the token then dies everywhere.
	resp, _ = alice.do("DELETE", "/api/v1/auth/tokens/ci", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke = %d", resp.StatusCode)
	}
	resp, _ = api.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked token = %d, want 401", resp.StatusCode)
	}
	// Revoking again is idempotent.
	resp, _ = alice.do("DELETE", "/api/v1/auth/tokens/ci", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-revoke = %d, want 200", resp.StatusCode)
	}
}

func TestAPITokenReadOnlyAndFiniteTTL(t *testing.T) {
	_, ts := newTestServer(t)
	_, alice := seedNamespaceSecret(t, ts.URL)

	resp, body := alice.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "ro", "namespace": "prod", "can_read": true, "ttl_seconds": 3600,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ro: %d %v", resp.StatusCode, body)
	}
	if body["never_expires"] != false {
		t.Errorf("finite token never_expires = %v", body["never_expires"])
	}
	exp, _ := body["expires_at"].(string)
	deadline, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		t.Fatalf("expires_at %q: %v", exp, err)
	}
	if d := time.Until(deadline); d < 59*time.Minute || d > 61*time.Minute {
		t.Errorf("expiry is %v away, want ~1h", d)
	}
	rawToken, _ := body["token"].(string)
	api := &client{t: t, base: ts.URL, token: rawToken}
	resp, _ = api.do("PUT", "/api/v1/secrets/prod/db/password", map[string]any{"value": "x"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only token write = %d, want 403", resp.StatusCode)
	}
	// Duplicate live name conflicts.
	resp, _ = alice.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "ro", "namespace": "prod", "can_read": true,
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate name = %d, want 409", resp.StatusCode)
	}
}

func TestAPITokenCannotExceedCreator(t *testing.T) {
	_, ts := newTestServer(t)
	admin, _ := seedNamespaceSecret(t, ts.URL)
	// bob: read-only on /prod/db only — a token for the whole prod
	// namespace (or any write token) is wider than bob.
	resp, _ := admin.do("POST", "/api/v1/users", map[string]any{
		"username": "bob", "password": "bob-passphrase-1", "role": "user",
		"grants": []map[string]any{{"prefix": "/prod/db", "can_read": true, "can_write": false}},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create bob: %d", resp.StatusCode)
	}
	bob := &client{t: t, base: ts.URL}
	bob.token = bob.login("bob", "bob-passphrase-1")

	resp, body := bob.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "wide", "namespace": "prod", "can_read": true, "can_write": true,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("over-wide token = %d %v, want 400", resp.StatusCode, body)
	}
	resp, _ = bob.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "noname-ns", "can_read": true,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("namespace-less token = %d, want 400", resp.StatusCode)
	}
}

func TestAdminAPITokenStillScopedAndCannotAdminister(t *testing.T) {
	_, ts := newTestServer(t)
	admin, _ := seedNamespaceSecret(t, ts.URL)

	resp, body := admin.do("POST", "/api/v1/auth/tokens", map[string]any{
		"name": "root-ci", "namespace": "prod", "can_read": true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin token: %d %v", resp.StatusCode, body)
	}
	rawToken, _ := body["token"].(string)
	api := &client{t: t, base: ts.URL, token: rawToken}

	// Admin bypass must not widen the token past its namespace.
	resp, _ = api.do("GET", "/api/v1/secrets/prod/db/password", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin token in-namespace read = %d", resp.StatusCode)
	}
	resp, _ = api.do("PUT", "/api/v1/secrets/other/x", map[string]any{"value": "v"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin token cross-namespace write = %d, want 403", resp.StatusCode)
	}
	// And it cannot administer at all, admin owner notwithstanding.
	resp, _ = api.do("GET", "/api/v1/users", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin api token listing users = %d, want 403", resp.StatusCode)
	}
	resp, _ = api.do("POST", "/api/v1/namespaces", map[string]any{"name": "newns"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin api token creating namespace = %d, want 403", resp.StatusCode)
	}
}

func TestAuditServerSideFilters(t *testing.T) {
	_, ts := newTestServer(t)
	admin, alice := seedNamespaceSecret(t, ts.URL)
	alice.do("GET", "/api/v1/secrets/prod/db/password", nil)
	alice.do("GET", "/api/v1/secrets/prod/nope", nil)    // allowed by grant, 404 — still no read audit allow? denied paths audit deny only on grant fail; use a grant denial:
	alice.do("GET", "/api/v1/secrets/secretzone/x", nil) // valid segment, no grant: a denial

	resp, body := admin.do("GET", "/api/v1/audit?action=secret.read&actor=alice", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit filter: %d %v", resp.StatusCode, body)
	}
	entries, _ := body["entries"].([]any)
	if len(entries) == 0 {
		t.Fatalf("action filter returned nothing: %v", body)
	}
	resp, body = admin.do("GET", "/api/v1/audit?outcome=deny&actor=alice", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit deny filter: %d", resp.StatusCode)
	}
	entries, _ = body["entries"].([]any)
	if len(entries) == 0 {
		t.Errorf("deny filter returned nothing, want alice's secret-zone denial (body %v)", body)
	}
	resp, _ = admin.do("GET", "/api/v1/audit?since=not-a-time", nil)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad since = %d, want 400", resp.StatusCode)
	}
}
