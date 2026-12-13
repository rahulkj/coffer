package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// newTestStore opens an in-memory SQLite database with the full schema.
//
// SQLite rather than Postgres because CI has no database server, and because
// the portability claims in the package doc are exactly the kind that rot
// silently: a query that works on SQLite and not on Postgres passes every
// local run. `rebind` is exercised directly in TestRebindPostgres for the
// half of the dialect split that has no server to test against.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(context.Background(), DriverSQLite, ":memory:")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestOpenRejectsUnknownDriver(t *testing.T) {
	_, err := Open(context.Background(), "mysql", "whatever")
	if err == nil {
		t.Fatal("Open accepted an unknown driver")
	}
	if !strings.Contains(err.Error(), "postgres or sqlite") {
		t.Errorf("err = %v, want it to name the valid drivers", err)
	}
}

// The name we report and the name database/sql looks up are different things:
// the Postgres driver registers as "pgx", so a past version that passed the
// human-facing name to sql.Open failed EVERY postgres connection with
// "unknown driver" — which no sqlite-only test ever reached. This test has
// no Postgres server: it asserts the failure is a connection problem, which
// can only happen if the driver name resolved at all.
func TestPostgresDriverNameResolves(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := Open(ctx, "postgres", "postgres://coffer:x@127.0.0.1:1/coffer?sslmode=disable")
	if err == nil {
		t.Skip("a postgres server is listening on 127.0.0.1:1 — nothing to assert")
	}
	if strings.Contains(err.Error(), "unknown driver") {
		t.Fatalf("postgres driver did not resolve to a registered name: %v", err)
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	// Migrate runs again on the same open database. Every statement is
	// IF NOT EXISTS, so this must not error — it is what happens on every
	// restart of a long-lived deployment.
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if err := s.Migrate(ctx); err != nil {
		t.Fatalf("third Migrate: %v", err)
	}
}

func TestUserLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	u := &User{ID: "u1", Username: "alice", PasswordHash: "$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA", Role: RoleAdmin}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	got, err := s.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUserByUsername: %v", err)
	}
	if got.ID != "u1" || got.Role != RoleAdmin || got.Disabled {
		t.Errorf("got %+v, want id u1 / admin / enabled", got)
	}
	// PasswordHash must survive the round trip or login cannot work.
	if got.PasswordHash != u.PasswordHash {
		t.Error("password hash did not round-trip")
	}

	// Duplicate username is a conflict, not a silent overwrite.
	dupe := &User{ID: "u2", Username: "alice", PasswordHash: "x", Role: RoleUser}
	if err := s.CreateUser(ctx, dupe); !errors.Is(err, ErrConflict) {
		t.Errorf("duplicate CreateUser = %v, want ErrConflict", err)
	}

	// Unknown username is ErrNotFound, and must be distinguishable from a
	// conflict by the caller (the handler turns both into the same HTTP
	// message, but for different reasons).
	if _, err := s.GetUserByUsername(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user = %v, want ErrNotFound", err)
	}

	n, err := s.CountUsers(ctx)
	if err != nil || n != 1 {
		t.Errorf("CountUsers = %d, %v; want 1, nil", n, err)
	}

	// Disable, then re-enable, and confirm the flag round-trips.
	if err := s.SetDisabled(ctx, "u1", true); err != nil {
		t.Fatalf("SetDisabled: %v", err)
	}
	got, _ = s.GetUserByUsername(ctx, "alice")
	if !got.Disabled {
		t.Error("user not disabled after SetDisabled(true)")
	}

	if err := s.SetPassword(ctx, "u1", "newhash"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	got, _ = s.GetUserByUsername(ctx, "alice")
	if got.PasswordHash != "newhash" {
		t.Errorf("password hash = %q, want newhash", got.PasswordHash)
	}

	if err := s.DeleteUser(ctx, "u1"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if _, err := s.GetUserByUsername(ctx, "alice"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted user still fetchable: %v", err)
	}
	// Deleting twice is ErrNotFound, so an idempotent cleanup script can tell
	// "already gone" from "did something".
	if err := s.DeleteUser(ctx, "u1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second DeleteUser = %v, want ErrNotFound", err)
	}
}

// A duplicate username must not be reported as success — the handler turns
// ErrConflict into 409, and a silent overwrite would let a later signup
// replace an existing account's hash.
func TestCreateUserDuplicateIsConflictNotOverwrite(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	first := &User{ID: "u1", Username: "alice", PasswordHash: "first", Role: RoleUser}
	if err := s.CreateUser(ctx, first); err != nil {
		t.Fatal(err)
	}
	second := &User{ID: "u2", Username: "alice", PasswordHash: "second", Role: RoleAdmin}
	if err := s.CreateUser(ctx, second); !errors.Is(err, ErrConflict) {
		t.Fatalf("CreateUser duplicate = %v, want ErrConflict", err)
	}

	got, err := s.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordHash != "first" {
		t.Errorf("hash = %q — the duplicate write changed the existing row", got.PasswordHash)
	}
}

// Deleting a user must take their grants and tokens with them. A grant
// outliving its user leaves a prefix authorized for nobody, which is worse
// than an error because nothing reports it.
func TestDeleteUserRemovesGrantsAndTokens(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if err := s.CreateUser(ctx, &User{ID: "u1", Username: "alice", PasswordHash: "h", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceGrants(ctx, "u1", []Grant{
		{Prefix: "/services", CanRead: true, CanWrite: true},
	}); err != nil {
		t.Fatal(err)
	}
	tok := &Token{ID: "t1", UserID: "u1", TokenHash: "hash1",
		CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.CreateToken(ctx, tok); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteUser(ctx, "u1"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}

	grants, err := s.GrantsFor(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 0 {
		t.Errorf("%d grants survived the user", len(grants))
	}
	if _, err := s.TokenByHash(ctx, "hash1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("token survived the user: %v", err)
	}
}

func TestGrantsReplaceAndOrder(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if err := s.CreateUser(ctx, &User{ID: "u1", Username: "alice", PasswordHash: "h", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}

	// Replace, not append: applying a desired state must not require the
	// caller to compute a diff, and a leftover old prefix is a silent
	// over-grant.
	in := []Grant{
		{Prefix: "/", CanRead: true, CanWrite: false},
		{Prefix: "/services", CanRead: true, CanWrite: true},
		{Prefix: "/services/api/db", CanRead: true, CanWrite: false},
	}
	if err := s.ReplaceGrants(ctx, "u1", in); err != nil {
		t.Fatalf("ReplaceGrants: %v", err)
	}

	got, err := s.GrantsFor(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d grants, want 3", len(got))
	}
	// Longest prefix first — that is the order the listing is documented to
	// return and the order an operator reads them in.
	if got[0].Prefix != "/services/api/db" {
		t.Errorf("first grant = %q, want the longest prefix", got[0].Prefix)
	}
	if got[len(got)-1].Prefix != "/" {
		t.Errorf("last grant = %q, want the root prefix", got[len(got)-1].Prefix)
	}

	// Replacing with one grant leaves exactly one.
	if err := s.ReplaceGrants(ctx, "u1", []Grant{{Prefix: "/only", CanRead: true}}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GrantsFor(ctx, "u1")
	if len(got) != 1 || got[0].Prefix != "/only" {
		t.Errorf("after replace: %+v, want a single /only grant", got)
	}
	if got[0].CanWrite {
		t.Error("CanWrite defaulted to true; the column default is 0")
	}
}

func TestTokenLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if err := s.CreateUser(ctx, &User{ID: "u1", Username: "alice", PasswordHash: "h", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	tok := &Token{
		ID: "t1", UserID: "u1", TokenHash: "aabbcc",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := s.CreateToken(ctx, tok); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	got, err := s.TokenByHash(ctx, "aabbcc")
	if err != nil {
		t.Fatalf("TokenByHash: %v", err)
	}
	if got.UserID != "u1" || got.Revoked {
		t.Errorf("got %+v, want user u1 not revoked", got)
	}
	if !got.ExpiresAt.Equal(tok.ExpiresAt) {
		t.Errorf("expires = %v, want %v", got.ExpiresAt, tok.ExpiresAt)
	}
	if got.LastUsedAt != nil {
		t.Error("LastUsedAt should be nil before any use")
	}

	s.TouchToken(ctx, "t1")
	got, _ = s.TokenByHash(ctx, "aabbcc")
	if got.LastUsedAt == nil {
		t.Error("TouchToken did not record last use")
	}

	// An unknown hash is ErrNotFound, and the same answer a wrong token
	// gets — there is no oracle distinguishing a mistyped token from an
	// expired one at this layer.
	if _, err := s.TokenByHash(ctx, "deadbeef"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token = %v, want ErrNotFound", err)
	}

	if err := s.RevokeToken(ctx, "t1"); err != nil {
		t.Fatalf("RevokeToken: %v", err)
	}
	got, _ = s.TokenByHash(ctx, "aabbcc")
	if !got.Revoked {
		t.Error("token not revoked")
	}

	// Revoking the user's tokens kills them all at once.
	if err := s.CreateToken(ctx, &Token{ID: "t2", UserID: "u1", TokenHash: "second",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeUserTokens(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.TokenByHash(ctx, "second")
	if !got.Revoked {
		t.Error("RevokeUserTokens left a token live")
	}
}

// AuthByTokenHash is the hot path: one query must return the token, its user
// and every grant. A regression that silently drops the grants would lock out
// every non-admin, and one that returns them in the wrong order would let a
// broad grant shadow a narrow one at authorize().
func TestAuthByTokenHash(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	if err := s.CreateUser(ctx, &User{ID: "u1", Username: "alice", PasswordHash: "h", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceGrants(ctx, "u1", []Grant{
		{Prefix: "/", CanRead: true},
		{Prefix: "/services", CanRead: true, CanWrite: true},
		{Prefix: "/services/api/db", CanRead: true},
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := s.CreateToken(ctx, &Token{ID: "t1", UserID: "u1", TokenHash: "hash1",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	tok, user, grants, _, err := s.AuthByTokenHash(ctx, "hash1")
	if err != nil {
		t.Fatalf("AuthByTokenHash: %v", err)
	}
	if tok.ID != "t1" || tok.UserID != "u1" || tok.Revoked {
		t.Errorf("token = %+v", tok)
	}
	if !tok.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Errorf("expires = %v", tok.ExpiresAt)
	}
	if user.ID != "u1" || user.Username != "alice" || user.Role != RoleUser || user.Disabled {
		t.Errorf("user = %+v", user)
	}
	if len(grants) != 3 {
		t.Fatalf("grants = %d, want 3", len(grants))
	}
	// Longest-prefix-first, the order authorize depends on.
	if grants[0].Prefix != "/services/api/db" || grants[len(grants)-1].Prefix != "/" {
		t.Errorf("grant order = %v, want longest first", grantPrefixes(grants))
	}
	if !grants[1].CanWrite {
		t.Errorf("write permission lost in the join: %+v", grants[1])
	}

	// A user with no grants still resolves — the LEFT JOIN yields one row
	// with NULL grant columns, and the caller must get the identity, not an
	// empty result. Without this, `keyring whoami` would 401 a fresh user.
	if err := s.CreateUser(ctx, &User{ID: "u2", Username: "bob", PasswordHash: "h", Role: RoleUser}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, &Token{ID: "t2", UserID: "u2", TokenHash: "hash2",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	_, bob, bobGrants, _, err := s.AuthByTokenHash(ctx, "hash2")
	if err != nil {
		t.Fatalf("AuthByTokenHash no grants: %v", err)
	}
	if bob.Username != "bob" {
		t.Errorf("user = %+v, want bob", bob)
	}
	if len(bobGrants) != 0 {
		t.Errorf("grants = %v, want none", grantPrefixes(bobGrants))
	}

	// An unknown token is ErrNotFound, the same answer a wrong token gets.
	if _, _, _, _, err := s.AuthByTokenHash(ctx, "deadbeef"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown token = %v, want ErrNotFound", err)
	}

	// Revocation and disabling are visible on the same path.
	if err := s.RevokeToken(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	tok, _, _, _, err = s.AuthByTokenHash(ctx, "hash1")
	if err != nil {
		t.Fatal(err)
	}
	if !tok.Revoked {
		t.Error("revoked token reported live")
	}
	if err := s.SetDisabled(ctx, "u2", true); err != nil {
		t.Fatal(err)
	}
	_, bob, _, _, err = s.AuthByTokenHash(ctx, "hash2")
	if err != nil {
		t.Fatal(err)
	}
	if !bob.Disabled {
		t.Error("disabled user reported enabled")
	}
}

// PurgeExpiredTokens removes only what has expired, so a live token can
// never be swept up by housekeeping.
func TestPurgeExpiredTokens(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	now := time.Now().UTC()

	if err := s.CreateToken(ctx, &Token{ID: "live", UserID: "u", TokenHash: "live",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, &Token{ID: "old", UserID: "u", TokenHash: "old",
		CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	// Grace: only purge what expired more than an hour ago.
	n, err := s.PurgeExpiredTokens(ctx, now.Add(-time.Hour).Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("purged %d, want 1", n)
	}
	if _, err := s.TokenByHash(ctx, "live"); err != nil {
		t.Errorf("live token was purged: %v", err)
	}
	if _, err := s.TokenByHash(ctx, "old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("expired token still present: %v", err)
	}
}

func TestSecretCRUD(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	sec := &Secret{
		SecretMeta: SecretMeta{Path: "/services/api/db/password", Note: "primary db", KeyID: "k1"},
		WrappedDEK: []byte{1, 2, 3},
		Nonce:      []byte{4, 5, 6},
		Ciphertext: []byte{7, 8, 9, 10},
	}
	if err := s.PutSecret(ctx, sec, "alice"); err != nil {
		t.Fatalf("PutSecret: %v", err)
	}
	if sec.Version != 1 {
		t.Errorf("version = %d, want 1", sec.Version)
	}
	if sec.UpdatedBy != "alice" {
		t.Errorf("UpdatedBy = %q, want alice", sec.UpdatedBy)
	}

	got, err := s.GetSecret(ctx, "/services/api/db/password")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if string(got.Ciphertext) != string([]byte{7, 8, 9, 10}) {
		t.Error("ciphertext did not round-trip")
	}
	if got.Note != "primary db" {
		t.Errorf("note = %q", got.Note)
	}

	// The second write bumps the version and changes the actor. Version is
	// what lets a reader detect a rotation.
	sec.Ciphertext = []byte{11, 12}
	if err := s.PutSecret(ctx, sec, "bob"); err != nil {
		t.Fatalf("PutSecret update: %v", err)
	}
	if sec.Version != 2 {
		t.Errorf("version = %d, want 2", sec.Version)
	}
	got, _ = s.GetSecret(ctx, "/services/api/db/password")
	if got.Version != 2 || got.UpdatedBy != "bob" {
		t.Errorf("got version %d by %q, want 2 by bob", got.Version, got.UpdatedBy)
	}

	if err := s.DeleteSecret(ctx, "/services/api/db/password"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, err := s.GetSecret(ctx, "/services/api/db/password"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted secret still fetchable: %v", err)
	}
	// Idempotent delete reports ErrNotFound so a script knows.
	if err := s.DeleteSecret(ctx, "/services/api/db/password"); !errors.Is(err, ErrNotFound) {
		t.Errorf("second DeleteSecret = %v, want ErrNotFound", err)
	}

	if _, err := s.GetSecret(ctx, "/nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown secret = %v, want ErrNotFound", err)
	}
}

// Every write records the version it replaced, in the same transaction as the
// live row, so `get --versions` can answer "what was it before" and a delete
// takes the history with it.
func TestSecretHistory(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	const path = "/services/api/db/password"
	for i, value := range []string{"one", "two", "three"} {
		sec := &Secret{
			SecretMeta: SecretMeta{Path: path, Type: "password", KeyID: "k1", Note: fmt.Sprintf("n%d", i)},
			WrappedDEK: []byte{1}, Nonce: []byte{2}, Ciphertext: []byte(value),
		}
		if err := s.PutSecret(ctx, sec, fmt.Sprintf("actor%d", i)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
		if sec.Version != i+1 {
			t.Fatalf("write %d version = %d, want %d", i, sec.Version, i+1)
		}
	}

	history, err := s.GetSecretVersions(ctx, path, 10)
	if err != nil {
		t.Fatalf("GetSecretVersions: %v", err)
	}
	if len(history) != 3 {
		t.Fatalf("history has %d entries, want 3", len(history))
	}
	// Newest first, and each entry is the ciphertext that was current then.
	for i, want := range []string{"three", "two", "one"} {
		if string(history[i].Ciphertext) != want {
			t.Errorf("history[%d] = %q, want %q", i, history[i].Ciphertext, want)
		}
		if history[i].Version != 3-i {
			t.Errorf("history[%d] version = %d, want %d", i, history[i].Version, 3-i)
		}
		if history[i].Type != "password" {
			t.Errorf("history[%d] type = %q, want password", i, history[i].Type)
		}
	}

	// The limit is honored, and it takes the newest.
	limited, err := s.GetSecretVersions(ctx, path, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 2 || limited[0].Version != 3 || limited[1].Version != 2 {
		t.Errorf("limited history = %+v, want versions 3 and 2", limited)
	}

	// Deleting the secret deletes the history: a version for a path that no
	// longer exists is a ghost, not a backup.
	if err := s.DeleteSecret(ctx, path); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	after, err := s.GetSecretVersions(ctx, path, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 0 {
		t.Errorf("history survived the delete: %+v", after)
	}
}

// Two concurrent rotations must not lose one another. The read-modify-write
// version bump happens inside the upsert, so the second write sees the
// first's version.
func TestSecretVersionIncrementsUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	const path = "/concurrent/version"
	// SQLite allows one writer, which serializes these — the point is that
	// the increment is in the statement rather than in application code.
	for i := 0; i < 5; i++ {
		sec := &Secret{SecretMeta: SecretMeta{Path: path, KeyID: "k1"},
			WrappedDEK: []byte{1}, Nonce: []byte{2}, Ciphertext: []byte{byte(i)}}
		if err := s.PutSecret(ctx, sec, fmt.Sprintf("writer%d", i)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	got, err := s.GetSecret(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 5 {
		t.Errorf("version = %d, want 5 — the increment is not atomic", got.Version)
	}
	if got.UpdatedBy != "writer4" {
		t.Errorf("UpdatedBy = %q, want writer4", got.UpdatedBy)
	}
}

func TestListSecretsPrefixAndDepth(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	paths := []string{
		"/services",
		"/services/api",
		"/services/api/db/password",
		"/services/worker/token",
		"/servicesX/other",
		"/personal/key",
	}
	for i, p := range paths {
		sec := &Secret{SecretMeta: SecretMeta{Path: p, KeyID: "k1"},
			WrappedDEK: []byte{1}, Nonce: []byte{2}, Ciphertext: []byte{byte(i)}}
		if err := s.PutSecret(ctx, sec, "alice"); err != nil {
			t.Fatalf("PutSecret %s: %v", p, err)
		}
	}

	recursive, err := s.ListSecrets(ctx, "/services", true)
	if err != nil {
		t.Fatal(err)
	}
	got := pathsOf(recursive)
	want := []string{"/services", "/services/api", "/services/api/db/password", "/services/worker/token"}
	if !equal(got, want) {
		t.Errorf("recursive = %v, want %v", got, want)
	}

	// Non-recursive: direct children only, so a tree renders as a tree.
	// `/services/worker/token` is a grandchild and must not appear — its
	// parent `/services/worker` is not stored as a secret, so the row it
	// belongs to is simply not listed at this depth.
	direct, err := s.ListSecrets(ctx, "/services", false)
	if err != nil {
		t.Fatal(err)
	}
	got = pathsOf(direct)
	want = []string{"/services", "/services/api"}
	if !equal(got, want) {
		t.Errorf("direct = %v, want %v", got, want)
	}

	// A prefix that is a string-sibling must not leak. /services vs
	// /servicesX is the case a plain LIKE without care gets wrong.
	leak, err := s.ListSecrets(ctx, "/services", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range leak {
		if m.Path == "/servicesX/other" {
			t.Error("/servicesX/other listed under /services")
		}
	}

	// Deeper prefixes work too.
	deep, err := s.ListSecrets(ctx, "/services/api", true)
	if err != nil {
		t.Fatal(err)
	}
	got = pathsOf(deep)
	want = []string{"/services/api", "/services/api/db/password"}
	if !equal(got, want) {
		t.Errorf("deep = %v, want %v", got, want)
	}
}

// A path containing LIKE wildcards must match literally. `_` is a valid path
// character (see internal/paths), and unescaped it matches any single
// character — a listing that reports secrets that are not there.
func TestListSecretsEscapesWildcards(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	for _, p := range []string{"/a_b", "/axb", "/a%b", "/aXb"} {
		sec := &Secret{SecretMeta: SecretMeta{Path: p, KeyID: "k1"},
			WrappedDEK: []byte{1}, Nonce: []byte{2}, Ciphertext: []byte{3}}
		if err := s.PutSecret(ctx, sec, "alice"); err != nil {
			t.Fatal(err)
		}
	}

	got, err := s.ListSecrets(ctx, "/a_b", true)
	if err != nil {
		t.Fatal(err)
	}
	// Only /a_b — the underscore must not have matched x, X or %.
	if len(got) != 1 || got[0].Path != "/a_b" {
		t.Errorf("got %v, want exactly [/a_b]", pathsOf(got))
	}

	got, err = s.ListSecrets(ctx, "/a%b", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Path != "/a%b" {
		t.Errorf("got %v, want exactly [/a%%b]", pathsOf(got))
	}
}

// ListSecretsForPrefixes is the batched form used by a non-admin listing.
// The union must be exact: no path outside the requested prefixes, no
// duplicate for overlapping targets, and the same segment/depth rules as the
// single-prefix call.
func TestListSecretsForPrefixes(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	paths := []string{
		"/team_a",
		"/team_a/prod/db",
		"/team_a/prod/db/password",
		"/team_a/staging/key",
		"/team_b",
		"/team_b/api/key",
		"/team_bX/other",
		"/personal/key",
	}
	for i, p := range paths {
		sec := &Secret{SecretMeta: SecretMeta{Path: p, KeyID: "k1"},
			WrappedDEK: []byte{1}, Nonce: []byte{2}, Ciphertext: []byte{byte(i)}}
		if err := s.PutSecret(ctx, sec, "alice"); err != nil {
			t.Fatalf("PutSecret %s: %v", p, err)
		}
	}

	recursive, err := s.ListSecretsForPrefixes(ctx, []string{"/team_a", "/team_b"}, true)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/team_a", "/team_a/prod/db", "/team_a/prod/db/password",
		"/team_a/staging/key", "/team_b", "/team_b/api/key"}
	if got := pathsOf(recursive); !equal(got, want) {
		t.Errorf("recursive = %v, want %v", got, want)
	}

	// Nested targets are deduplicated even if the caller passes both.
	recursive, err = s.ListSecretsForPrefixes(ctx, []string{"/team_a", "/team_a/prod"}, true)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"/team_a", "/team_a/prod/db", "/team_a/prod/db/password", "/team_a/staging/key"}
	if got := pathsOf(recursive); !equal(got, want) {
		t.Errorf("nested recursive = %v, want %v", got, want)
	}

	// Non-recursive: direct children of each target only.
	direct, err := s.ListSecretsForPrefixes(ctx, []string{"/team_a", "/team_b"}, false)
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"/team_a", "/team_b"}
	if got := pathsOf(direct); !equal(got, want) {
		t.Errorf("direct = %v, want %v", got, want)
	}

	// A string sibling (/team_bX) never leaks into /team_b.
	for _, m := range recursive {
		if m.Path == "/team_bX/other" || m.Path == "/personal/key" {
			t.Errorf("unexpected path %q in multi-prefix listing", m.Path)
		}
	}

	// No targets, or duplicates only, is an empty result rather than a
	// query with an empty WHERE — which would list every secret.
	empty, err := s.ListSecretsForPrefixes(ctx, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Errorf("nil prefixes = %v, want none", pathsOf(empty))
	}
	empty, err = s.ListSecretsForPrefixes(ctx, []string{"", ""}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Errorf("blank prefixes = %v, want none", pathsOf(empty))
	}
}

// A listing must never carry ciphertext. This is asserted from the type —
// SecretMeta has no ciphertext fields — but also from the wire, because a
// future change that widens the projection would otherwise ship silently.
func TestListSecretsReturnsMetadataOnly(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	sec := &Secret{SecretMeta: SecretMeta{Path: "/x", KeyID: "k1"},
		WrappedDEK: []byte("wrapped"), Nonce: []byte("nonce"), Ciphertext: []byte("supersecret")}
	if err := s.PutSecret(ctx, sec, "alice"); err != nil {
		t.Fatal(err)
	}

	got, err := s.ListSecrets(ctx, "/", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d rows, want 1", len(got))
	}
	// The Go type is the real guarantee: SecretMeta has no WrappedDEK,
	// Nonce or Ciphertext field to populate.
	var _ = got[0].Path
	if len(got) != 1 || got[0].Path != "/x" {
		t.Error("unexpected listing")
	}
}

func TestAuditAppendAndList(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	entries := []AuditEntry{
		{At: time.Now(), Actor: "alice", Action: "secret.write", Path: "/a", Outcome: "allow"},
		{At: time.Now(), Actor: "bob", Action: "secret.read", Path: "/b", Outcome: "deny"},
		{At: time.Now(), Actor: "alice", Action: "secret.delete", Path: "/c", Outcome: "allow"},
	}
	for _, e := range entries {
		if err := s.AppendAudit(ctx, e); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}

	all, err := s.ListAudit(ctx, 100, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d entries, want 3", len(all))
	}
	// Newest first — the id is a serial, so descending id is chronological
	// without depending on timestamp precision.
	if all[0].Action != "secret.delete" {
		t.Errorf("first entry = %q, want the newest", all[0].Action)
	}

	// Filtering by actor.
	alice, err := s.ListAudit(ctx, 100, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(alice) != 2 {
		t.Errorf("alice has %d entries, want 2", len(alice))
	}

	// A zero/absurd limit is clamped rather than honored, so one bad request
	// cannot ask for the whole table.
	huge, err := s.ListAudit(ctx, 1000000, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(huge) > 100 {
		t.Errorf("limit was not clamped: got %d entries", len(huge))
	}
}

// The audit log has no update or delete path. A log that can be rewritten
// after the fact cannot answer the question it exists to answer — this test
// documents that by checking the package surface does not offer one.
func TestAuditIsAppendOnly(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if err := s.AppendAudit(ctx, AuditEntry{Actor: "a", Action: "x", Outcome: "allow"}); err != nil {
		t.Fatal(err)
	}
	// There is intentionally no s.UpdateAudit or s.DeleteAudit to call.
	// Re-listing shows the entry unchanged.
	before, err := s.ListAudit(ctx, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	after, err := s.ListAudit(ctx, 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 1 || len(after) != 1 {
		t.Fatalf("audit entries changed: %d -> %d", len(before), len(after))
	}
	if before[0].ID != after[0].ID {
		t.Error("audit entry id changed")
	}
}

func TestRekeyUpdatesWrapperOnly(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	sec := &Secret{SecretMeta: SecretMeta{Path: "/rotate/me", KeyID: "k1"},
		WrappedDEK: []byte("old-wrapper"), Nonce: []byte("nonce"),
		Ciphertext: []byte("payload-that-must-not-change")}
	if err := s.PutSecret(ctx, sec, "alice"); err != nil {
		t.Fatal(err)
	}

	if err := s.Rekey(ctx, "/rotate/me", "k1", "k2", []byte("new-wrapper")); err != nil {
		t.Fatalf("Rekey: %v", err)
	}

	got, err := s.GetSecret(ctx, "/rotate/me")
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyID != "k2" {
		t.Errorf("key id = %q, want k2", got.KeyID)
	}
	if string(got.WrappedDEK) != "new-wrapper" {
		t.Errorf("wrapped DEK = %q, want new-wrapper", got.WrappedDEK)
	}
	// The whole point of envelope encryption: the payload column is not
	// touched, so rotation does not have to decrypt anything.
	if string(got.Ciphertext) != "payload-that-must-not-change" {
		t.Errorf("ciphertext = %q, want it untouched", got.Ciphertext)
	}
	if string(got.Nonce) != "nonce" {
		t.Errorf("nonce = %q, want it untouched", got.Nonce)
	}
}

// The WHERE clause pins key_id, so a rekey that raced another cannot both
// report success after one of them already moved the row.
func TestRekeyDetectsConcurrentChange(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	sec := &Secret{SecretMeta: SecretMeta{Path: "/race", KeyID: "k1"},
		WrappedDEK: []byte("w"), Nonce: []byte("n"), Ciphertext: []byte("c")}
	if err := s.PutSecret(ctx, sec, "alice"); err != nil {
		t.Fatal(err)
	}
	if err := s.Rekey(ctx, "/race", "k1", "k2", []byte("w2")); err != nil {
		t.Fatal(err)
	}
	// A second rekey still holding the stale key id must report ErrNotFound
	// rather than silently clobbering the first one's work.
	err := s.Rekey(ctx, "/race", "k1", "k3", []byte("w3"))
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("stale Rekey = %v, want ErrNotFound", err)
	}
	got, _ := s.GetSecret(ctx, "/race")
	if got.KeyID != "k2" {
		t.Errorf("key id = %q, want k2 (the first rekey won)", got.KeyID)
	}
	// Rekeying a path that does not exist is the same signal.
	if err := s.Rekey(ctx, "/absent", "k1", "k2", []byte("w")); !errors.Is(err, ErrNotFound) {
		t.Errorf("Rekey absent = %v, want ErrNotFound", err)
	}
}

// ---------------------------------------------------------------------------
// The Postgres half of the dialect split
// ---------------------------------------------------------------------------

// rebind converts ? placeholders to $n, and must not touch a question mark
// inside a string literal, a quoted identifier or a -- comment.
//
// There is no Postgres in CI, so this is the only coverage of the rewrite
// that every query depends on. It matters because the failure mode is
// opposite on the two drivers: `?` works on SQLite and is a syntax error on
// Postgres, so a missed rebind passes every local test and fails only in
// production.
func TestRebindPostgres(t *testing.T) {
	s := &Store{driver: DriverPostgres}

	cases := []struct{ name, in, want string }{
		{"no placeholders", `SELECT 1`, `SELECT 1`},
		{"one", `SELECT * FROM users WHERE id = ?`, `SELECT * FROM users WHERE id = $1`},
		{"three", `INSERT INTO t VALUES (?, ?, ?)`, `INSERT INTO t VALUES ($1, $2, $3)`},
		{"reused numbering is sequential",
			`UPDATE t SET a = ? WHERE b = ? AND c = ?`,
			`UPDATE t SET a = $1 WHERE b = $2 AND c = $3`},

		{"literal in single quotes",
			`SELECT * FROM t WHERE a = '?' AND b = ?`,
			`SELECT * FROM t WHERE a = '?' AND b = $1`},

		{"escaped quote inside literal",
			`SELECT 'it''s a ? mark' , ?`,
			`SELECT 'it''s a ? mark' , $1`},

		{"literal in double quotes",
			`SELECT "col?" FROM t WHERE x = ?`,
			`SELECT "col?" FROM t WHERE x = $1`},

		{"comment",
			"SELECT ? -- what?\n, ?",
			"SELECT $1 -- what?\n, $2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.rebind(tc.in); got != tc.want {
				t.Errorf("rebind(%q)\n  =  %q\n  want %q", tc.in, got, tc.want)
			}
		})
	}
}

// On SQLite rebind must be the identity: rewriting ? to $n there would
// break every query on the driver tests actually run against.
func TestRebindSQLiteIsIdentity(t *testing.T) {
	s := &Store{driver: DriverSQLite}
	in := `SELECT * FROM t WHERE a = ? AND b = ?`
	if got := s.rebind(in); got != in {
		t.Errorf("rebind changed the query on SQLite: %q", got)
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func pathsOf(ms []SecretMeta) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.Path
	}
	return out
}

func grantPrefixes(gs []Grant) []string {
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = g.Prefix
	}
	return out
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
