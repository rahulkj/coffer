package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(context.Background(), DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestNamespaceLifecycle(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)

	ns := &Namespace{Name: "prod", Description: "production", CreatedBy: "admin"}
	if err := st.CreateNamespace(ctx, ns); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateNamespace(ctx, &Namespace{Name: "prod"}); err == nil {
		t.Fatal("duplicate namespace accepted")
	}
	got, err := st.GetNamespace(ctx, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if got.Description != "production" || got.CreatedBy != "admin" || got.Disabled {
		t.Errorf("got %+v", got)
	}
	if err := st.UpdateNamespace(ctx, "prod", "prod v2", true); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetNamespace(ctx, "prod")
	if got.Description != "prod v2" || !got.Disabled {
		t.Errorf("after update: %+v", got)
	}

	u := &User{ID: "u1", Username: "alice", Role: RoleUser}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMember(ctx, "prod", u.ID, NamespaceRoleWriter); err != nil {
		t.Fatal(err)
	}
	m, err := st.MemberFor(ctx, "prod", u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m.Role != NamespaceRoleWriter || m.Username != "alice" {
		t.Errorf("member %+v", m)
	}
	// An upsert must never downgrade an admin member.
	if err := st.UpsertMember(ctx, "prod", u.ID, NamespaceRoleAdmin); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMember(ctx, "prod", u.ID, NamespaceRoleReader); err != nil {
		t.Fatal(err)
	}
	m, _ = st.MemberFor(ctx, "prod", u.ID)
	if m.Role != NamespaceRoleAdmin {
		t.Errorf("admin member downgraded to %q", m.Role)
	}
	if err := st.DeleteMember(ctx, "prod", u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MemberFor(ctx, "prod", u.ID); err != ErrNotFound {
		t.Errorf("deleted member err = %v", err)
	}
	if err := st.DeleteNamespace(ctx, "prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetNamespace(ctx, "prod"); err != ErrNotFound {
		t.Errorf("deleted namespace err = %v", err)
	}
}

func TestNamespaceSecretCountAndPurge(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	for _, p := range []string{"/prod/a", "/prod/b/c", "/production/x", "/other/y"} {
		if err := st.PutSecret(ctx, &Secret{SecretMeta: SecretMeta{Path: p, KeyID: "k1"}, WrappedDEK: []byte("w"), Nonce: []byte("n"), Ciphertext: []byte("x")}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	n, err := st.NamespaceSecretCount(ctx, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("count = %d, want 2 (/production must not count)", n)
	}
	purged, err := st.DeleteNamespaceSecrets(ctx, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if purged != 2 {
		t.Errorf("purged = %d, want 2", purged)
	}
	if _, err := st.GetSecret(ctx, "/production/x"); err != nil {
		t.Errorf("/production/x should survive a prod purge: %v", err)
	}
	versions, err := st.GetSecretVersions(ctx, "/prod/a", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 0 {
		t.Errorf("versions of purged path remain: %d", len(versions))
	}
}

func TestAPITokenRoundTrip(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	u := &User{ID: "u1", Username: "alice", Role: RoleUser}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tok := &Token{
		ID: "t1", UserID: u.ID, TokenHash: "hash1",
		Name: "ci", Kind: TokenKindAPI, Namespace: "prod",
		CanRead: true, CanWrite: false, NeverExpires: true,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := st.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if tok.ExpiresAt != NeverExpiresAt {
		t.Errorf("never token stored expiry %v, want the sentinel", tok.ExpiresAt)
	}
	got, err := st.TokenForUser(ctx, u.ID, "ci")
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != TokenKindAPI || got.Namespace != "prod" || !got.NeverExpires || got.CanWrite {
		t.Errorf("got %+v", got)
	}
	byHash, err := st.TokenByHash(ctx, "hash1")
	if err != nil {
		t.Fatal(err)
	}
	if byHash.ID != "t1" {
		t.Errorf("by hash: %+v", byHash)
	}
	if n, err := st.CountNeverExpiringTokens(ctx); err != nil || n != 1 {
		t.Errorf("never count = %d, %v", n, err)
	}
	list, err := st.ListTokensForUser(ctx, u.ID)
	if err != nil || len(list) != 1 {
		t.Errorf("list = %v, %v", list, err)
	}
	// Another user's token is a not-found, not a leak.
	if _, err := st.TokenForUser(ctx, "someone-else", "ci"); err != ErrNotFound {
		t.Errorf("cross-user lookup err = %v", err)
	}
}

// Regression: booting against a database that already has secrets and
// grants must not fail in the namespace backfill. GetNamespace returns
// the store's own ErrNotFound (converted from sql.ErrNoRows), and the
// backfill fed it to isNotFound — which only matched sql.ErrNoRows — so
// every populated database died at boot with
// "backfill namespaces: not found".
func TestBackfillOnReopenPopulatedDB(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "coffer.db")

	st, err := Open(ctx, DriverSQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{ID: "u1", Username: "alice", Role: RoleUser}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceGrants(ctx, u.ID, []Grant{{UserID: u.ID, Prefix: "/legacy", CanRead: true, CanWrite: true}}); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSecret(ctx, &Secret{SecretMeta: SecretMeta{Path: "/legacy/item", KeyID: "k1"}, WrappedDEK: []byte("w"), Nonce: []byte("n"), Ciphertext: []byte("x")}, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen: Migrate runs the backfill against the populated store.
	st2, err := Open(ctx, DriverSQLite, path)
	if err != nil {
		t.Fatalf("reopen populated DB: %v", err)
	}
	defer st2.Close()
	ns, err := st2.GetNamespace(ctx, "legacy")
	if err != nil {
		t.Fatalf("backfilled namespace: %v", err)
	}
	if ns.Name != "legacy" {
		t.Errorf("namespace = %+v", ns)
	}
	m, err := st2.MemberFor(ctx, "legacy", u.ID)
	if err != nil {
		t.Fatalf("backfilled membership: %v", err)
	}
	if m.Role != NamespaceRoleWriter {
		t.Errorf("membership role = %q, want writer (grant can write)", m.Role)
	}

	// And a second reopen is idempotent (row exists path).
	st2.Close()
	st3, err := Open(ctx, DriverSQLite, path)
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	defer st3.Close()
}

func TestPoolSetters(t *testing.T) {
	st := openTestStore(t)
	// SQLite opens with a single connection by design; the setters are
	// the Postgres-facing knobs and must take effect when called, which
	// Stats().MaxOpenConnections reflects directly.
	st.SetMaxOpenConns(25)
	st.SetMaxIdleConns(7)
	st.SetConnMaxLifetime(time.Minute)
	st.SetConnMaxIdleTime(30 * time.Second)
	if got := st.PoolMaxOpenConns(); got != 25 {
		t.Errorf("PoolMaxOpenConns = %d, want 25", got)
	}
	if got := st.PoolMaxOpenConns(); got != st.db.Stats().MaxOpenConnections {
		t.Errorf("PoolMaxOpenConns disagrees with db stats: %d vs %d", got, st.db.Stats().MaxOpenConnections)
	}
}

func TestMembershipsCarryDisabledFlag(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	if err := st.CreateNamespace(ctx, &Namespace{Name: "prod"}); err != nil {
		t.Fatal(err)
	}
	u := &User{ID: "u1", Username: "alice", Role: RoleUser}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMember(ctx, "prod", u.ID, NamespaceRoleReader); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNamespace(ctx, "prod", "", true); err != nil {
		t.Fatal(err)
	}
	ms, err := st.MembershipsForUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || !ms[0].Disabled || ms[0].Role != NamespaceRoleReader {
		t.Errorf("memberships = %+v, want one disabled reader membership", ms)
	}
}

func TestAuditFiltered(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, e := range []AuditEntry{
		{At: at, Actor: "alice", Action: "secret.read", Path: "/prod/a", Outcome: "allow"},
		{At: at.Add(time.Hour), Actor: "alice", Action: "secret.write", Path: "/prod/a", Outcome: "deny"},
		{At: at.Add(2 * time.Hour), Actor: "bob", Action: "secret.read", Path: "/production/b", Outcome: "allow"},
	} {
		if err := st.AppendAudit(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	denied, err := st.ListAuditFiltered(ctx, AuditFilter{Outcome: "deny", Limit: 10})
	if err != nil || len(denied) != 1 || denied[0].Action != "secret.write" {
		t.Errorf("denied = %+v, %v", denied, err)
	}
	prod, err := st.ListAuditFiltered(ctx, AuditFilter{PathPrefix: "/prod", Limit: 10})
	if err != nil || len(prod) != 2 {
		t.Errorf("path /prod matched %d entries, want 2 (not /production)", len(prod))
	}
	since, err := st.ListAuditFiltered(ctx, AuditFilter{Since: at.Add(90 * time.Minute).Format(time.RFC3339), Limit: 10})
	if err != nil || len(since) != 1 {
		t.Errorf("since matched %d, want 1", len(since))
	}
}
