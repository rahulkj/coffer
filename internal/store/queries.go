package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/paths"
)

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

// CreateUser inserts a user. A duplicate username maps to ErrConflict so the
// HTTP layer can answer 409 without matching driver error strings.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	now := s.now()
	u.CreatedAt = parseTime(now)
	u.UpdatedAt = parseTime(now)

	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO users (id, username, password_hash, role, disabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`),
		u.ID, u.Username, u.PasswordHash, string(u.Role), boolToInt(u.Disabled), now, now)
	if err != nil {
		if isConflict(err) {
			return fmt.Errorf("%w: user %q", ErrConflict, u.Username)
		}
		return fmt.Errorf("create user: %w", err)
	}
	return nil
}

// GetUserByUsername looks a user up for login. It returns ErrNotFound for an
// unknown username; the handler must not turn that into a different message
// from a wrong password.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	var (
		u         User
		role      string
		disabled  int
		createdAt string
		updatedAt string
	)
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, username, password_hash, role, disabled, created_at, updated_at
		FROM users WHERE username = ?`), username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &disabled, &createdAt, &updatedAt)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user: %w", err)
	}
	u.Role = Role(role)
	u.Disabled = disabled != 0
	u.CreatedAt = parseTime(createdAt)
	u.UpdatedAt = parseTime(updatedAt)
	return &u, nil
}

// GetUserByID looks a user up by id, for resolving a token to an identity.
func (s *Store) GetUserByID(ctx context.Context, id string) (*User, error) {
	var (
		u        User
		role     string
		disabled int
		created  string
		updated  string
	)
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, username, password_hash, role, disabled, created_at, updated_at
		FROM users WHERE id = ?`), id).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &disabled, &created, &updated)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user by id: %w", err)
	}
	u.Role = Role(role)
	u.Disabled = disabled != 0
	u.CreatedAt = parseTime(created)
	u.UpdatedAt = parseTime(updated)
	return &u, nil
}

// ListUsers returns every user, ordered by name. Admin-only endpoint.
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, username, password_hash, role, disabled, created_at, updated_at
		FROM users ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		var (
			u        User
			role     string
			disabled int
			created  string
			updated  string
		)
		if err := rows.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &disabled, &created, &updated); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		u.Role = Role(role)
		u.Disabled = disabled != 0
		u.CreatedAt = parseTime(created)
		u.UpdatedAt = parseTime(updated)
		out = append(out, u)
	}
	return out, rows.Err()
}

// CountUsers returns how many users exist. The bootstrap admin is created
// only when this is zero — a stale bootstrap password must never reset an
// existing account, which is the exact failure the sibling project's
// SUPER_ADMIN_PASSWORD guard exists to prevent.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return n, nil
}

// SetPassword replaces a user's password hash.
func (s *Store) SetPassword(ctx context.Context, userID, hash string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`), hash, s.now(), userID)
	if err != nil {
		return fmt.Errorf("set password: %w", err)
	}
	return requireRow(res)
}

// SetDisabled enables or disables an account without deleting it, so its
// audit history and grants stay intact.
func (s *Store) SetDisabled(ctx context.Context, userID string, disabled bool) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE users SET disabled = ?, updated_at = ? WHERE id = ?`),
		boolToInt(disabled), s.now(), userID)
	if err != nil {
		return fmt.Errorf("set disabled: %w", err)
	}
	return requireRow(res)
}

// SetRole changes a user's role.
//
// It deliberately does NOT guard against removing the last admin — that rule
// is an application concern with context (who else is enabled, is the
// target on their way out) that does not belong in an UPDATE. The handler
// checks it before any write happens, so a refused demotion changes
// nothing at all rather than leaving a half-applied request.
func (s *Store) SetRole(ctx context.Context, userID, role string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE users SET role = ?, updated_at = ? WHERE id = ?`), role, s.now(), userID)
	if err != nil {
		return fmt.Errorf("set role: %w", err)
	}
	return requireRow(res)
}

// DeleteUser removes a user along with their grants and tokens.
//
// Done in one transaction: a user whose grants outlive them would leave a
// prefix authorized for nobody, and a live token would outlive its identity.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	defer tx.Rollback()

	for _, q := range []string{
		`DELETE FROM grants WHERE user_id = ?`,
		`DELETE FROM tokens WHERE user_id = ?`,
		`DELETE FROM namespace_members WHERE user_id = ?`,
		`DELETE FROM users WHERE id = ?`,
	} {
		res, err := tx.ExecContext(ctx, s.rebind(q), userID)
		if err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		// Only the final statement must match a row; the first two are
		// expected to match zero for a user who never had any.
		if q == `DELETE FROM users WHERE id = ?` {
			if err := requireRow(res); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// ---------------------------------------------------------------------------
// Grants
// ---------------------------------------------------------------------------

// ReplaceGrants sets a user's entire grant set in one transaction.
//
// Replace rather than incremental on purpose: an admin applying a desired
// state should not have to compute a diff, and a partial apply that leaves
// an old prefix behind is worse than a clean rewrite.
func (s *Store) ReplaceGrants(ctx context.Context, userID string, grants []Grant) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("replace grants: %w", err)
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM grants WHERE user_id = ?`), userID); err != nil {
		return fmt.Errorf("replace grants: %w", err)
	}
	now := s.now()
	for _, g := range grants {
		g.UserID = userID
		if _, err := tx.ExecContext(ctx, s.rebind(`
			INSERT INTO grants (user_id, prefix, can_read, can_write, created_at)
			VALUES (?, ?, ?, ?, ?)`),
			userID, g.Prefix, boolToInt(g.CanRead), boolToInt(g.CanWrite), now); err != nil {
			return fmt.Errorf("replace grants: %w", err)
		}
	}
	return tx.Commit()
}

// GrantsFor returns one user's grants, longest prefix first.
//
// Order matters: longest-first is what lets a more specific grant override a
// broad one when evaluation ever grows that far, and it makes the listing
// read from most specific to least — which is how an operator thinks about
// them.
func (s *Store) GrantsFor(ctx context.Context, userID string) ([]Grant, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT user_id, prefix, can_read, can_write, created_at
		FROM grants WHERE user_id = ?
		ORDER BY LENGTH(prefix) DESC, prefix ASC`), userID)
	if err != nil {
		return nil, fmt.Errorf("grants: %w", err)
	}
	defer rows.Close()

	var out []Grant
	for rows.Next() {
		var (
			g       Grant
			r, w    int
			created string
		)
		if err := rows.Scan(&g.UserID, &g.Prefix, &r, &w, &created); err != nil {
			return nil, fmt.Errorf("scan grant: %w", err)
		}
		g.CanRead = r != 0
		g.CanWrite = w != 0
		g.CreatedAt = parseTime(created)
		out = append(out, g)
	}
	return out, rows.Err()
}

// AllGrants returns every grant across all users. Admin-only.
func (s *Store) AllGrants(ctx context.Context) ([]Grant, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT user_id, prefix, can_read, can_write, created_at
		FROM grants ORDER BY user_id, LENGTH(prefix) DESC`)
	if err != nil {
		return nil, fmt.Errorf("all grants: %w", err)
	}
	defer rows.Close()

	var out []Grant
	for rows.Next() {
		var (
			g       Grant
			r, w    int
			created string
		)
		if err := rows.Scan(&g.UserID, &g.Prefix, &r, &w, &created); err != nil {
			return nil, fmt.Errorf("scan grant: %w", err)
		}
		g.CanRead = r != 0
		g.CanWrite = w != 0
		g.CreatedAt = parseTime(created)
		out = append(out, g)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

// tokenColumns is the one projection every token read shares, so a column
// added to tokens is added in exactly one place and no reader silently
// drops it.
const tokenColumns = `id, user_id, token_hash, name, kind, namespace, can_read, can_write, never_expires, created_at, expires_at, last_used_at, revoked`

// scanToken reads one row of tokenColumns into a Token. A kind or scope
// column missing from a very old row scans as its zero value, which
// IsAPI and the auth path both read as a session token.
func scanToken(row interface{ Scan(...any) error }) (*Token, error) {
	var (
		t                     Token
		created, expires      string
		lastUsed              sql.NullString
		canRead, canWrite     int
		neverExpires, revoked int
	)
	if err := row.Scan(&t.ID, &t.UserID, &t.TokenHash, &t.Name, &t.Kind, &t.Namespace,
		&canRead, &canWrite, &neverExpires, &created, &expires, &lastUsed, &revoked); err != nil {
		return nil, err
	}
	t.CanRead = canRead != 0
	t.CanWrite = canWrite != 0
	t.NeverExpires = neverExpires != 0
	t.CreatedAt = parseTime(created)
	t.ExpiresAt = parseTime(expires)
	t.LastUsedAt = parseNullTime(lastUsed)
	t.Revoked = revoked != 0
	return &t, nil
}

// CreateToken stores the hash of a freshly minted token.
//
// An empty Kind is normalized to a session here, at the one write site, so
// a caller that predates kinds cannot mint an unkinded row that a later
// reader has to guess at.
func (s *Store) CreateToken(ctx context.Context, t *Token) error {
	if t.Kind == "" {
		t.Kind = TokenKindSession
	}
	if t.NeverExpires {
		t.ExpiresAt = NeverExpiresAt
	}
	var lastUsed any
	if t.LastUsedAt != nil {
		lastUsed = t.LastUsedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO tokens (id, user_id, token_hash, name, kind, namespace, can_read, can_write, never_expires, created_at, expires_at, last_used_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		t.ID, t.UserID, t.TokenHash, t.Name, t.Kind, t.Namespace,
		boolToInt(t.CanRead), boolToInt(t.CanWrite), boolToInt(t.NeverExpires),
		t.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		t.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z07:00"),
		lastUsed, boolToInt(t.Revoked))
	if err != nil {
		return fmt.Errorf("create token: %w", err)
	}
	return nil
}

// TokenByHash looks a token up by its hash. The raw token never reaches the
// store, so a query log or a slow-query trace cannot capture one.
func (s *Store) TokenByHash(ctx context.Context, hash string) (*Token, error) {
	row := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT `+tokenColumns+`
		FROM tokens WHERE token_hash = ?`), hash)
	t, err := scanToken(row)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}
	return t, nil
}

// ListTokensForUser returns one user's tokens, newest first. Hashes are
// scanned (the projection is shared) but callers must not serialize them —
// Token.TokenHash is `json:"-"`, so a listing cannot leak one by accident.
func (s *Store) ListTokensForUser(ctx context.Context, userID string) ([]Token, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT `+tokenColumns+`
		FROM tokens WHERE user_id = ? ORDER BY created_at DESC, id ASC`), userID)
	if err != nil {
		return nil, fmt.Errorf("list tokens: %w", err)
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan token: %w", err)
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// TokenForUser finds one of a user's tokens by id, falling back to name —
// a name is what a person remembers (`keyring tokens revoke ci-deploy`),
// an id is what a script captured. Scoped to the user either way: naming
// somebody else's token is a not-found, not a permission probe.
func (s *Store) TokenForUser(ctx context.Context, userID, idOrName string) (*Token, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT `+tokenColumns+`
		FROM tokens WHERE user_id = ? AND (id = ? OR name = ?)
		ORDER BY created_at DESC LIMIT 1`), userID, idOrName, idOrName)
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	return scanToken(rows)
}

// CountNeverExpiringTokens counts live tokens that will never expire, for
// the metric that makes a pile of forever credentials visible.
func (s *Store) CountNeverExpiringTokens(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM tokens WHERE never_expires = 1 AND revoked = 0`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count never-expiring tokens: %w", err)
	}
	return n, nil
}

// AuthByTokenHash resolves a bearer token to its token, user, grants and
// namespace memberships in one round trip.
//
// This is the hottest query in the server: every authenticated request calls
// it. Done as separate statements (token, user, grants, memberships) it
// would cost four sequential round trips to Postgres before the handler
// does any work of its own — measured under load, that extra memberships
// query was a visible slice of per-request database time. The LEFT JOINs
// return the cross product of grants × memberships, deduplicated in the
// scan below; typical cardinalities (a handful each) keep rows tiny, and
// the ORDER BY preserves the longest-prefix-first invariant authorize()
// depends on.
func (s *Store) AuthByTokenHash(ctx context.Context, hash string) (*Token, *User, []Grant, []NamespaceMember, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT t.id, t.user_id, t.token_hash, t.name, t.kind, t.namespace, t.can_read, t.can_write, t.never_expires, t.created_at, t.expires_at, t.last_used_at, t.revoked,
		       u.id, u.username, u.role, u.disabled, u.created_at, u.updated_at,
		       g.user_id, g.prefix, g.can_read, g.can_write, g.created_at,
		       m.namespace, m.role, COALESCE(n.disabled, 0), m.created_at
		FROM tokens t
		JOIN users u ON u.id = t.user_id
		LEFT JOIN grants g ON g.user_id = u.id
		LEFT JOIN namespace_members m ON m.user_id = u.id
		LEFT JOIN namespaces n ON n.name = m.namespace
		WHERE t.token_hash = ?
		ORDER BY LENGTH(g.prefix) DESC, g.prefix ASC, m.namespace ASC`), hash)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("auth lookup: %w", err)
	}
	defer rows.Close()

	var (
		tok                         Token
		user                        User
		tokenCreated, tokenExpires  string
		tokenCanRead, tokenCanWrite int
		tokenNever, tokenRevoked    int
		lastUsed                    sql.NullString
		userRole                    string
		userDisabled                int
		userCreated, userUpdated    string
		gUserID, gPrefix, gCreated  sql.NullString
		gRead, gWrite               sql.NullInt64
		mNamespace, mRole, mCreated sql.NullString
		mDisabled                   sql.NullInt64
		found                       bool
		grants                      []Grant
		memberships                 []NamespaceMember
		seenGrants                  = map[string]bool{}
		seenMembers                 = map[string]bool{}
	)
	for rows.Next() {
		if err := rows.Scan(
			&tok.ID, &tok.UserID, &tok.TokenHash, &tok.Name, &tok.Kind, &tok.Namespace,
			&tokenCanRead, &tokenCanWrite, &tokenNever,
			&tokenCreated, &tokenExpires, &lastUsed, &tokenRevoked,
			&user.ID, &user.Username, &userRole,
			&userDisabled, &userCreated, &userUpdated,
			&gUserID, &gPrefix, &gRead, &gWrite, &gCreated,
			&mNamespace, &mRole, &mDisabled, &mCreated,
		); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("scan auth identity: %w", err)
		}
		if !found {
			tok.CanRead = tokenCanRead != 0
			tok.CanWrite = tokenCanWrite != 0
			tok.NeverExpires = tokenNever != 0
			tok.CreatedAt = parseTime(tokenCreated)
			tok.ExpiresAt = parseTime(tokenExpires)
			tok.LastUsedAt = parseNullTime(lastUsed)
			tok.Revoked = tokenRevoked != 0
			user.Role = Role(userRole)
			user.Disabled = userDisabled != 0
			user.CreatedAt = parseTime(userCreated)
			user.UpdatedAt = parseTime(userUpdated)
			found = true
		}
		if gPrefix.Valid && !seenGrants[gPrefix.String] {
			seenGrants[gPrefix.String] = true
			grants = append(grants, Grant{
				UserID:    gUserID.String,
				Prefix:    gPrefix.String,
				CanRead:   gRead.Int64 != 0,
				CanWrite:  gWrite.Int64 != 0,
				CreatedAt: parseTime(gCreated.String),
			})
		}
		if mNamespace.Valid && !seenMembers[mNamespace.String] {
			seenMembers[mNamespace.String] = true
			memberships = append(memberships, NamespaceMember{
				Namespace: mNamespace.String,
				UserID:    user.ID,
				Username:  user.Username,
				Role:      mRole.String,
				Disabled:  mDisabled.Int64 != 0,
				CreatedAt: parseTime(mCreated.String),
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("auth lookup: %w", err)
	}
	if !found {
		return nil, nil, nil, nil, ErrNotFound
	}
	return &tok, &user, grants, memberships, nil
}

// TouchToken records last use, for `keyring whoami` and for spotting a token
// that is still live somewhere it should not be.
//
// Best-effort: a failure here must not fail the request that triggered it.
func (s *Store) TouchToken(ctx context.Context, tokenID string) {
	_, _ = s.db.ExecContext(ctx, s.rebind(`
		UPDATE tokens SET last_used_at = ? WHERE id = ?`), s.now(), tokenID)
}

// RevokeToken marks a token dead. The row is kept rather than deleted so a
// later audit can still see that the credential existed.
func (s *Store) RevokeToken(ctx context.Context, tokenID string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE tokens SET revoked = 1 WHERE id = ?`), tokenID)
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return requireRow(res)
}

// RevokeUserTokens kills every token for a user — the "sign out everywhere"
// path, used when a password changes or an account is disabled.
func (s *Store) RevokeUserTokens(ctx context.Context, userID string) error {
	if _, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE tokens SET revoked = 1 WHERE user_id = ?`), userID); err != nil {
		return fmt.Errorf("revoke user tokens: %w", err)
	}
	return nil
}

// PurgeExpiredTokens deletes tokens expired for longer than grace. Rows are
// not removed the moment they expire because a recent one is still useful
// evidence when investigating how an access happened.
func (s *Store) PurgeExpiredTokens(ctx context.Context, grace string) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		DELETE FROM tokens WHERE expires_at < ?`), grace)
	if err != nil {
		return 0, fmt.Errorf("purge tokens: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

// PutSecret creates or updates a secret at a path.
//
// An update increments `version`, which is what lets a reader detect that a
// value changed and what the audit log can reference. The write is an
// upsert; doing it as SELECT-then-INSERT would race two concurrent rotations
// and lose one.
func (s *Store) PutSecret(ctx context.Context, sec *Secret, actor string) error {
	if sec.Type == "" {
		// A store-level caller that does not know about types is writing
		// the one shape every pre-type secret had. Defaulting here keeps
		// that caller working without teaching the store what a type is.
		sec.Type = "value"
	}
	now := s.now()

	// One transaction for the live row and its history. The history insert
	// must not be able to fail after the live row changed: a version that
	// exists but has no history is a gap in the one feature that answers
	// "what was it before", and the operator would have no way to tell it
	// from a version that was never written.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("put secret: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	// Read the current version inside the statement so the increment is
	// atomic against concurrent writers rather than read-modify-write.
	//
	// Both dialects support ON CONFLICT ... DO UPDATE, so this is shared.
	// SQLite and Postgres both expose `secrets.version` in the DO UPDATE
	// clause.
	err = tx.QueryRowContext(ctx, s.rebind(`
		INSERT INTO secrets (path, type, version, key_id, wrapped_dek, nonce, ciphertext, note,
		                     expires_at, lease_id, created_at, updated_at, updated_by)
		VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (path) DO UPDATE SET
		    type        = excluded.type,
		    version     = secrets.version + 1,
		    key_id      = excluded.key_id,
		    wrapped_dek = excluded.wrapped_dek,
		    nonce       = excluded.nonce,
		    ciphertext  = excluded.ciphertext,
		    note        = excluded.note,
		    expires_at  = excluded.expires_at,
		    lease_id    = excluded.lease_id,
		    updated_at  = excluded.updated_at,
		    updated_by  = excluded.updated_by
		RETURNING version`),
		sec.Path, sec.Type, sec.KeyID, sec.WrappedDEK, sec.Nonce, sec.Ciphertext, sec.Note,
		expiryText(sec.ExpiresAt), sec.LeaseID, now, now, actor).
		Scan(&sec.Version)
	if err != nil {
		return fmt.Errorf("put secret: %w", err)
	}

	// The history row is written after the version number is known, and
	// inside the same transaction, so a reader never sees a version whose
	// own value is already gone.
	if _, err := tx.ExecContext(ctx, s.rebind(`
		INSERT INTO secret_versions (path, version, type, key_id, wrapped_dek, nonce,
		                             ciphertext, note, created_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		sec.Path, sec.Version, sec.Type, sec.KeyID, sec.WrappedDEK, sec.Nonce,
		sec.Ciphertext, sec.Note, now, actor); err != nil {
		return fmt.Errorf("put secret history: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("put secret: commit: %w", err)
	}
	sec.CreatedAt = parseTime(now)
	sec.UpdatedAt = parseTime(now)
	sec.UpdatedBy = actor
	return nil
}

// expiryText renders an optional expiry for the TEXT column ("" = none).
func expiryText(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// parseExpiry reads an optional expiry column back.
func parseExpiry(s string) *time.Time {
	if s == "" {
		return nil
	}
	t := parseTime(s)
	return &t
}

// GetSecret fetches a secret's ciphertext. Returns ErrNotFound if absent.
func (s *Store) GetSecret(ctx context.Context, path string) (*Secret, error) {
	var (
		sec     Secret
		created string
		updated string
		expires string
	)
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT path, type, version, key_id, wrapped_dek, nonce, ciphertext, note,
		       expires_at, lease_id, created_at, updated_at, updated_by
		FROM secrets WHERE path = ?`), path).
		Scan(&sec.Path, &sec.Type, &sec.Version, &sec.KeyID, &sec.WrappedDEK, &sec.Nonce,
			&sec.Ciphertext, &sec.Note, &expires, &sec.LeaseID, &created, &updated, &sec.UpdatedBy)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret: %w", err)
	}
	sec.ExpiresAt = parseExpiry(expires)
	sec.CreatedAt = parseTime(created)
	sec.UpdatedAt = parseTime(updated)
	return &sec, nil
}

// DeleteSecret removes a secret. Returns ErrNotFound if it was not there,
// so a delete of an already-gone path is distinguishable from a successful
// one — an idempotent script wants to know.
func (s *Store) DeleteSecret(ctx context.Context, path string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("delete secret: begin: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck // rollback after commit is a no-op

	// History first. If the live row is already gone, the history is
	// orphaned data for a path that no longer exists — clean it up rather
	// than leaving a reader-visible ghost behind. The ErrNotFound return is
	// still what a caller gets, because the secret itself was not there.
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM secret_versions WHERE path = ?`), path); err != nil {
		return fmt.Errorf("delete secret history: %w", err)
	}
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM secrets WHERE path = ?`), path)
	if err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}
	if err := requireRow(res); err != nil {
		if err == ErrNotFound {
			// Commit the history cleanup even though the answer is "not
			// found"; an orphan row is not a secret anyone can read.
			if cerr := tx.Commit(); cerr != nil {
				return fmt.Errorf("delete secret: commit: %w", cerr)
			}
		}
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("delete secret: commit: %w", err)
	}
	return nil
}

// GetSecretVersions returns a path's history, newest first.
//
// The current version is usually also in this table, but callers should
// still read the live row: a store that predates history has none here, and
// the live row is the authority on what is current.
func (s *Store) GetSecretVersions(ctx context.Context, path string, limit int) ([]Secret, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT path, type, version, key_id, wrapped_dek, nonce, ciphertext, note,
		       created_at, created_by
		FROM secret_versions WHERE path = ?
		ORDER BY version DESC LIMIT ?`), path, limit)
	if err != nil {
		return nil, fmt.Errorf("list secret versions: %w", err)
	}
	defer rows.Close()

	var out []Secret
	for rows.Next() {
		var (
			sec     Secret
			created string
		)
		if err := rows.Scan(&sec.Path, &sec.Type, &sec.Version, &sec.KeyID, &sec.WrappedDEK,
			&sec.Nonce, &sec.Ciphertext, &sec.Note, &created, &sec.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan secret version: %w", err)
		}
		sec.CreatedAt = parseTime(created)
		sec.UpdatedAt = sec.CreatedAt
		out = append(out, sec)
	}
	return out, rows.Err()
}

// ListSecrets returns metadata for secrets under a prefix, newest first.
//
// Only metadata is selected — never wrapped_dek, nonce or ciphertext. A
// listing therefore cannot leak encrypted material into a log line, an error
// message or a response that a handler forgot to filter. `recursive=false`
// restricts to direct children, so `keyring ls` shows a tree rather than a
// flat dump of everything.
func (s *Store) ListSecrets(ctx context.Context, prefix string, recursive bool) ([]SecretMeta, error) {
	return s.ListSecretsForPrefixes(ctx, []string{prefix}, recursive)
}

// ListSecretsForPrefixes is ListSecrets for several grant roots at once.
//
// A non-admin listing used to issue one query per read grant. Each query is
// cheap, but they are sequential round trips: a user with ten grants paid ten
// of them for one `keyring ls`. The same segment-aware predicates are OR'd
// together here, and the handler still re-checks every row against the
// requested prefix and the caller's grants before returning it.
func (s *Store) ListSecretsForPrefixes(ctx context.Context, prefixes []string, recursive bool) ([]SecretMeta, error) {
	const projection = `
		SELECT path, type, version, key_id, note, expires_at, lease_id, created_at, updated_at, updated_by
		FROM secrets`

	var (
		clauses []string
		args    []any
	)
	seen := make(map[string]bool, len(prefixes))
	for _, prefix := range prefixes {
		if prefix == "" || seen[prefix] {
			continue
		}
		seen[prefix] = true

		// The prefix is matched with LIKE, so the wildcards a path may legally
		// contain are escaped. `%` and `_` are both valid path characters, and
		// an unescaped `_` matches any byte — a listing that reports secrets
		// which are not there.
		like := escapeLike(prefix)

		// Segment-aware matching, in SQL, matching paths.Match.
		//
		// A plain `path LIKE '/services%'` is a STRING prefix and lets
		// `/servicesX/other` in. The correct form is `path = prefix` OR
		// `path LIKE prefix + '/%'`, which is what each branch builds. The
		// non-recursive branch additionally excludes grandchildren with
		// `prefix/%/%`; `prefix%/%` would let `%` swallow the first slash and
		// match every direct child too.
		switch {
		case prefix == "/" && recursive:
			// Root prefix: every path begins with `/`.
			clauses = append(clauses, `path LIKE ? ESCAPE '\'`)
			args = append(args, like+"%")
		case prefix == "/":
			clauses = append(clauses, `path LIKE ? ESCAPE '\' AND path NOT LIKE ? ESCAPE '\'`)
			args = append(args, like+"%", like+"%/%")
		case recursive:
			clauses = append(clauses, `(path = ? OR path LIKE ? ESCAPE '\')`)
			args = append(args, prefix, like+"/%")
		default:
			clauses = append(clauses, `(path = ? OR (path LIKE ? ESCAPE '\' AND path NOT LIKE ? ESCAPE '\'))`)
			args = append(args, prefix, like+"/%", like+"/%/%")
		}
	}
	if len(clauses) == 0 {
		return nil, nil
	}

	rows, err := s.db.QueryContext(ctx,
		s.rebind(projection+" WHERE ("+strings.Join(clauses, " OR ")+`) ORDER BY path`), args...)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	defer rows.Close()
	return scanSecretMeta(rows)
}

// AllSecrets returns every secret's ciphertext. Used only by the rekey
// path, which must touch every row.
func (s *Store) AllSecrets(ctx context.Context) ([]Secret, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT path, type, version, key_id, wrapped_dek, nonce, ciphertext, note,
		       expires_at, lease_id, created_at, updated_at, updated_by
		FROM secrets ORDER BY path`)
	if err != nil {
		return nil, fmt.Errorf("all secrets: %w", err)
	}
	defer rows.Close()

	var out []Secret
	for rows.Next() {
		var (
			sec     Secret
			created string
			updated string
			expires string
		)
		if err := rows.Scan(&sec.Path, &sec.Type, &sec.Version, &sec.KeyID, &sec.WrappedDEK, &sec.Nonce,
			&sec.Ciphertext, &sec.Note, &expires, &sec.LeaseID, &created, &updated, &sec.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan secret: %w", err)
		}
		sec.ExpiresAt = parseExpiry(expires)
		sec.CreatedAt = parseTime(created)
		sec.UpdatedAt = parseTime(updated)
		out = append(out, sec)
	}
	return out, rows.Err()
}

// Rekey updates a row's key id and wrapped DEK after a rewrap. It does NOT
// touch ciphertext — that is the point of the envelope.
//
// The WHERE clause pins key_id to the value the caller read, so two
// concurrent rekeys cannot both write and silently discard one another's
// wrapper.
func (s *Store) Rekey(ctx context.Context, path, wantKeyID, newKeyID string, wrappedDEK []byte) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE secrets SET key_id = ?, wrapped_dek = ? WHERE path = ? AND key_id = ?`),
		newKeyID, wrappedDEK, path, wantKeyID)
	if err != nil {
		return fmt.Errorf("rekey: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// Either the row is gone or another rekey already moved it. Both are
		// safe to skip, but the caller is told so it can re-read rather than
		// assume success.
		return ErrNotFound
	}
	return nil
}

// AllSecretVersions returns every version row's ciphertext, for the rekey
// path — the same consumer as AllSecrets, one table over. A rekey that
// moved only the live rows would leave history decryptable solely under
// the retired key, which is the key the operator is about to drop.
func (s *Store) AllSecretVersions(ctx context.Context) ([]Secret, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT path, version, type, key_id, wrapped_dek, nonce, ciphertext, note,
		       created_at, created_by
		FROM secret_versions ORDER BY path, version`)
	if err != nil {
		return nil, fmt.Errorf("all secret versions: %w", err)
	}
	defer rows.Close()

	var out []Secret
	for rows.Next() {
		var (
			sec     Secret
			created string
		)
		if err := rows.Scan(&sec.Path, &sec.Version, &sec.Type, &sec.KeyID, &sec.WrappedDEK,
			&sec.Nonce, &sec.Ciphertext, &sec.Note, &created, &sec.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan secret version: %w", err)
		}
		sec.CreatedAt = parseTime(created)
		sec.UpdatedAt = sec.CreatedAt
		out = append(out, sec)
	}
	return out, rows.Err()
}

// RekeyVersion is Rekey for one history row: same key_id pin, same
// wrapper-only update, keyed by (path, version).
func (s *Store) RekeyVersion(ctx context.Context, path string, version int, wantKeyID, newKeyID string, wrappedDEK []byte) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE secret_versions SET key_id = ?, wrapped_dek = ? WHERE path = ? AND version = ? AND key_id = ?`),
		newKeyID, wrappedDEK, path, version, wantKeyID)
	if err != nil {
		return fmt.Errorf("rekey version: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountSecrets reports how many secrets exist. Shown by `keyring status`
// without disclosing any of them.
func (s *Store) CountSecrets(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM secrets`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count secrets: %w", err)
	}
	return n, nil
}

// SecretsByPrefixCount is a cheap existence check for the CLI's
// `keyring ls` tree view.
func (s *Store) SecretsByPrefixCount(ctx context.Context, prefix string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT COUNT(*) FROM secrets WHERE path LIKE ? ESCAPE '\'`),
		escapeLike(prefix)+"%").Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count secrets by prefix: %w", err)
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Namespaces
// ---------------------------------------------------------------------------

// firstSegment is paths.NamespaceOf under a store-local name: this package
// derives ownership from stored paths, it does not validate them.
func firstSegment(p string) string { return paths.NamespaceOf(p) }

// CreateNamespace inserts a namespace row. A duplicate is ErrConflict.
func (s *Store) CreateNamespace(ctx context.Context, ns *Namespace) error {
	now := s.now()
	ns.CreatedAt = parseTime(now)
	ns.UpdatedAt = parseTime(now)
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO namespaces (name, description, disabled, created_at, updated_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?)`),
		ns.Name, ns.Description, boolToInt(ns.Disabled), now, now, ns.CreatedBy)
	if err != nil {
		if isConflict(err) {
			return fmt.Errorf("%w: namespace %q", ErrConflict, ns.Name)
		}
		return fmt.Errorf("create namespace: %w", err)
	}
	return nil
}

func scanNamespace(row interface{ Scan(...any) error }) (*Namespace, error) {
	var (
		ns               Namespace
		disabled         int
		created, updated string
	)
	if err := row.Scan(&ns.Name, &ns.Description, &disabled, &created, &updated, &ns.CreatedBy); err != nil {
		return nil, err
	}
	ns.Disabled = disabled != 0
	ns.CreatedAt = parseTime(created)
	ns.UpdatedAt = parseTime(updated)
	return &ns, nil
}

// GetNamespace returns one namespace by name.
func (s *Store) GetNamespace(ctx context.Context, name string) (*Namespace, error) {
	row := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT name, description, disabled, created_at, updated_at, created_by
		FROM namespaces WHERE name = ?`), name)
	ns, err := scanNamespace(row)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get namespace: %w", err)
	}
	return ns, nil
}

// ListNamespaces returns every namespace, name order.
func (s *Store) ListNamespaces(ctx context.Context) ([]Namespace, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, description, disabled, created_at, updated_at, created_by
		FROM namespaces ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	defer rows.Close()
	var out []Namespace
	for rows.Next() {
		ns, err := scanNamespace(rows)
		if err != nil {
			return nil, fmt.Errorf("scan namespace: %w", err)
		}
		out = append(out, *ns)
	}
	return out, rows.Err()
}

// UpdateNamespace changes a namespace's description and/or disabled flag.
func (s *Store) UpdateNamespace(ctx context.Context, name, description string, disabled bool) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE namespaces SET description = ?, disabled = ?, updated_at = ? WHERE name = ?`),
		description, boolToInt(disabled), s.now(), name)
	if err != nil {
		return fmt.Errorf("update namespace: %w", err)
	}
	return requireRow(res)
}

// DeleteNamespace removes the namespace row and its memberships. Secrets
// are the caller's concern: DeleteNamespaceSecrets must run first when a
// purge was chosen, and the handler refuses a non-empty namespace without
// one, so this never silently orphans ciphertext.
func (s *Store) DeleteNamespace(ctx context.Context, name string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("delete namespace: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM namespace_members WHERE namespace = ?`), name); err != nil {
		return fmt.Errorf("delete namespace members: %w", err)
	}
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM namespaces WHERE name = ?`), name)
	if err != nil {
		return fmt.Errorf("delete namespace: %w", err)
	}
	if err := requireRow(res); err != nil {
		return err
	}
	return tx.Commit()
}

// NamespaceSecretCount counts secrets owned by a namespace (path is the
// namespace or sits under it — segment-aware, the same rule ListSecrets
// uses, so /prod never counts /production).
func (s *Store) NamespaceSecretCount(ctx context.Context, name string) (int, error) {
	prefix := "/" + name
	var n int
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT COUNT(*) FROM secrets WHERE path = ? OR path LIKE ? ESCAPE '\'`),
		prefix, escapeLike(prefix)+"/%").Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count namespace secrets: %w", err)
	}
	return n, nil
}

// DeleteNamespaceSecrets removes every secret and version under a
// namespace, in one transaction. Only the purge path calls this, after an
// explicit operator choice.
func (s *Store) DeleteNamespaceSecrets(ctx context.Context, name string) (int, error) {
	prefix := "/" + name
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("purge namespace: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.rebind(`
		DELETE FROM secret_versions WHERE path = ? OR path LIKE ? ESCAPE '\'`),
		prefix, escapeLike(prefix)+"/%"); err != nil {
		return 0, fmt.Errorf("purge namespace versions: %w", err)
	}
	res, err := tx.ExecContext(ctx, s.rebind(`
		DELETE FROM secrets WHERE path = ? OR path LIKE ? ESCAPE '\'`),
		prefix, escapeLike(prefix)+"/%")
	if err != nil {
		return 0, fmt.Errorf("purge namespace secrets: %w", err)
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("purge namespace: %w", err)
	}
	return int(n), nil
}

// UpsertMember sets one user's membership role in a namespace, creating
// the row if needed. An existing admin membership is never downgraded by
// an upsert: a grant-sync that re-derives "writer" from a write grant must
// not quietly strip the person who administers the namespace.
func (s *Store) UpsertMember(ctx context.Context, namespace, userID, role string) error {
	if existing, err := s.MemberFor(ctx, namespace, userID); err == nil && existing.Role == NamespaceRoleAdmin && role != NamespaceRoleAdmin {
		return nil
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO namespace_members (namespace, user_id, role, created_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (namespace, user_id) DO UPDATE SET role = excluded.role`),
		namespace, userID, role, s.now())
	if err != nil {
		return fmt.Errorf("set namespace member: %w", err)
	}
	return nil
}

// MemberFor returns one membership, or ErrNotFound.
func (s *Store) MemberFor(ctx context.Context, namespace, userID string) (*NamespaceMember, error) {
	row := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT m.namespace, m.user_id, u.username, m.role, m.created_at
		FROM namespace_members m JOIN users u ON u.id = m.user_id
		WHERE m.namespace = ? AND m.user_id = ?`), namespace, userID)
	var (
		m       NamespaceMember
		created string
	)
	if err := row.Scan(&m.Namespace, &m.UserID, &m.Username, &m.Role, &created); err != nil {
		if isNotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("get namespace member: %w", err)
	}
	m.CreatedAt = parseTime(created)
	return &m, nil
}

// ListMembers returns a namespace's members, username order.
func (s *Store) ListMembers(ctx context.Context, namespace string) ([]NamespaceMember, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT m.namespace, m.user_id, u.username, m.role, m.created_at
		FROM namespace_members m JOIN users u ON u.id = m.user_id
		WHERE m.namespace = ? ORDER BY u.username`), namespace)
	if err != nil {
		return nil, fmt.Errorf("list namespace members: %w", err)
	}
	defer rows.Close()
	var out []NamespaceMember
	for rows.Next() {
		var (
			m       NamespaceMember
			created string
		)
		if err := rows.Scan(&m.Namespace, &m.UserID, &m.Username, &m.Role, &created); err != nil {
			return nil, fmt.Errorf("scan namespace member: %w", err)
		}
		m.CreatedAt = parseTime(created)
		out = append(out, m)
	}
	return out, rows.Err()
}

// MembershipsForUser returns the namespaces one user belongs to, for the
// whoami response and the namespace gate. The namespace's disabled flag
// rides along (LEFT JOIN — a membership whose namespace row was purged
// out from under it reads as enabled and is then refused by the gate's
// own existence check), so the gate needs no second query for a member.
func (s *Store) MembershipsForUser(ctx context.Context, userID string) ([]NamespaceMember, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT m.namespace, m.user_id, u.username, m.role, COALESCE(n.disabled, 0), m.created_at
		FROM namespace_members m
		JOIN users u ON u.id = m.user_id
		LEFT JOIN namespaces n ON n.name = m.namespace
		WHERE m.user_id = ? ORDER BY m.namespace`), userID)
	if err != nil {
		return nil, fmt.Errorf("list memberships: %w", err)
	}
	defer rows.Close()
	var out []NamespaceMember
	for rows.Next() {
		var (
			m        NamespaceMember
			created  string
			disabled int
		)
		if err := rows.Scan(&m.Namespace, &m.UserID, &m.Username, &m.Role, &disabled, &created); err != nil {
			return nil, fmt.Errorf("scan membership: %w", err)
		}
		m.Disabled = disabled != 0
		m.CreatedAt = parseTime(created)
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteMember removes one membership.
func (s *Store) DeleteMember(ctx context.Context, namespace, userID string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		DELETE FROM namespace_members WHERE namespace = ? AND user_id = ?`), namespace, userID)
	if err != nil {
		return fmt.Errorf("delete namespace member: %w", err)
	}
	return requireRow(res)
}

// backfillNamespaces derives namespace rows (and, for a row it has just
// created, memberships) from the secrets and grants already stored.
//
// It runs on every boot but is careful about what "again" means: a row
// that already exists is left entirely alone, memberships included, so an
// administrator who removed a member is not undone by a restart. Only a
// namespace this call creates gets memberships derived from grants —
// which is the upgrade case, where the grants are the only record of who
// had access to what.
func (s *Store) backfillNamespaces(ctx context.Context) error {
	names := map[string]bool{}
	addName := func(p string) {
		if ns := firstSegment(p); ns != "" && ns != "users" {
			names[ns] = true
		}
	}

	rows, err := s.db.QueryContext(ctx, `SELECT path FROM secrets`)
	if err != nil {
		return fmt.Errorf("backfill namespaces: %w", err)
	}
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return fmt.Errorf("backfill namespaces: %w", err)
		}
		addName(p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("backfill namespaces: %w", err)
	}
	rows.Close()

	type grantRow struct {
		userID   string
		prefix   string
		canWrite bool
	}
	var grants []grantRow
	grows, err := s.db.QueryContext(ctx, `SELECT user_id, prefix, can_write FROM grants`)
	if err != nil {
		return fmt.Errorf("backfill namespaces: %w", err)
	}
	for grows.Next() {
		var g grantRow
		var w int
		if err := grows.Scan(&g.userID, &g.prefix, &w); err != nil {
			grows.Close()
			return fmt.Errorf("backfill namespaces: %w", err)
		}
		g.canWrite = w != 0
		grants = append(grants, g)
		addName(g.prefix)
	}
	if err := grows.Err(); err != nil {
		grows.Close()
		return fmt.Errorf("backfill namespaces: %w", err)
	}
	grows.Close()

	ordered := make([]string, 0, len(names))
	for n := range names {
		ordered = append(ordered, n)
	}
	sort.Strings(ordered)
	for _, name := range ordered {
		created := false
		if _, err := s.GetNamespace(ctx, name); err != nil {
			if !isNotFound(err) {
				return fmt.Errorf("backfill namespaces: %w", err)
			}
			if err := s.CreateNamespace(ctx, &Namespace{Name: name}); err != nil {
				if !isConflict(err) {
					return fmt.Errorf("backfill namespaces: %w", err)
				}
			} else {
				created = true
			}
		}
		if !created {
			continue
		}
		// Membership from grants: writer if any grant under this namespace
		// can write, else reader. The grant itself still decides prefixes;
		// this only records that the user was already inside the fence.
		roles := map[string]string{}
		for _, g := range grants {
			if firstSegment(g.prefix) != name {
				continue
			}
			if g.canWrite {
				roles[g.userID] = NamespaceRoleWriter
			} else if _, ok := roles[g.userID]; !ok {
				roles[g.userID] = NamespaceRoleReader
			}
		}
		for userID, role := range roles {
			if err := s.UpsertMember(ctx, name, userID, role); err != nil {
				return fmt.Errorf("backfill namespaces: %w", err)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Transit keys
// ---------------------------------------------------------------------------

const transitColumns = `path, type, current_version, key_id, wrapped_dek, nonce, ciphertext, created_at, updated_at, created_by`

func scanTransitKey(row interface{ Scan(...any) error }) (*TransitKey, error) {
	var (
		k       TransitKey
		created string
		updated string
	)
	if err := row.Scan(&k.Path, &k.Type, &k.CurrentVersion, &k.KeyID, &k.WrappedDEK, &k.Nonce, &k.Ciphertext, &created, &updated, &k.CreatedBy); err != nil {
		return nil, err
	}
	k.CreatedAt = parseTime(created)
	k.UpdatedAt = parseTime(updated)
	return &k, nil
}

// PutTransitKey creates or replaces a transit key's sealed blob (create
// and rotation are the same write: a new latest version key inside).
func (s *Store) PutTransitKey(ctx context.Context, k *TransitKey) error {
	now := s.now()
	if k.CreatedAt.IsZero() {
		k.CreatedAt = parseTime(now)
	}
	k.UpdatedAt = parseTime(now)
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO transit_keys (path, type, current_version, key_id, wrapped_dek, nonce, ciphertext, created_at, updated_at, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (path) DO UPDATE SET
		    type = excluded.type, current_version = excluded.current_version,
		    key_id = excluded.key_id, wrapped_dek = excluded.wrapped_dek,
		    nonce = excluded.nonce, ciphertext = excluded.ciphertext,
		    updated_at = excluded.updated_at`),
		k.Path, k.Type, k.CurrentVersion, k.KeyID, k.WrappedDEK, k.Nonce, k.Ciphertext,
		expiryText(&k.CreatedAt), now, k.CreatedBy)
	if err != nil {
		return fmt.Errorf("put transit key: %w", err)
	}
	return nil
}

// GetTransitKey returns one key record (sealed blob included — the caller
// in internal/server is the only place allowed to Open it).
func (s *Store) GetTransitKey(ctx context.Context, path string) (*TransitKey, error) {
	row := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT `+transitColumns+` FROM transit_keys WHERE path = ?`), path)
	k, err := scanTransitKey(row)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get transit key: %w", err)
	}
	return k, nil
}

// ListTransitKeys returns every key record, path order. Metadata-only
// columns would need a second projection; handlers project before
// answering, and the blob columns are never serialized (json:"-") — but
// listing still reads them. Fine at transit-key scale (dozens, not millions).
func (s *Store) ListTransitKeys(ctx context.Context) ([]TransitKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+transitColumns+` FROM transit_keys ORDER BY path`)
	if err != nil {
		return nil, fmt.Errorf("list transit keys: %w", err)
	}
	defer rows.Close()
	var out []TransitKey
	for rows.Next() {
		k, err := scanTransitKey(rows)
		if err != nil {
			return nil, fmt.Errorf("scan transit key: %w", err)
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

// DeleteTransitKey removes a key record. Callers must confirm — this is
// the point of no return for everything ever encrypted under it.
func (s *Store) DeleteTransitKey(ctx context.Context, path string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM transit_keys WHERE path = ?`), path)
	if err != nil {
		return fmt.Errorf("delete transit key: %w", err)
	}
	return requireRow(res)
}

// ---------------------------------------------------------------------------
// Leases
// ---------------------------------------------------------------------------

const leaseColumns = `id, path, kind, ttl_seconds, created_at, expires_at, renewable, revoked, created_by, meta`

func scanLease(row interface{ Scan(...any) error }) (*Lease, error) {
	var (
		l                      Lease
		created, expires, meta string
		renewable, revoked     int
	)
	if err := row.Scan(&l.ID, &l.Path, &l.Kind, &l.TTLSec, &created, &expires, &renewable, &revoked, &l.CreatedBy, &meta); err != nil {
		return nil, err
	}
	l.CreatedAt = parseTime(created)
	l.ExpiresAt = parseTime(expires)
	l.Renewable = renewable != 0
	l.Revoked = revoked != 0
	l.Meta = meta
	l.DBUser, l.DBName = leaseMetaDB(meta)
	return &l, nil
}

func leaseMetaDB(meta string) (user, db string) {
	if meta == "" {
		return "", ""
	}
	var m struct {
		DBUser string `json:"db_user"`
		DBName string `json:"db_name"`
	}
	if err := json.Unmarshal([]byte(meta), &m); err == nil {
		return m.DBUser, m.DBName
	}
	return "", ""
}

// CreateLease inserts a lease row.
func (s *Store) CreateLease(ctx context.Context, l *Lease) error {
	now := s.now()
	if l.CreatedAt.IsZero() {
		l.CreatedAt = parseTime(now)
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO leases (id, path, kind, ttl_seconds, created_at, expires_at, renewable, revoked, created_by, meta)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		l.ID, l.Path, l.Kind, l.TTLSec, expiryText(&l.CreatedAt), expiryText(&l.ExpiresAt),
		boolToInt(l.Renewable), boolToInt(l.Revoked), l.CreatedBy, l.Meta)
	if err != nil {
		return fmt.Errorf("create lease: %w", err)
	}
	return nil
}

// GetLease returns one lease by id.
func (s *Store) GetLease(ctx context.Context, id string) (*Lease, error) {
	row := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT `+leaseColumns+` FROM leases WHERE id = ?`), id)
	l, err := scanLease(row)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get lease: %w", err)
	}
	return l, nil
}

// ListLeases returns leases newest first, optionally only one path's.
func (s *Store) ListLeases(ctx context.Context, path string) ([]Lease, error) {
	q := `SELECT ` + leaseColumns + ` FROM leases`
	var args []any
	if path != "" {
		q += " WHERE path = ?"
		args = append(args, path)
	}
	q += " ORDER BY created_at DESC, id ASC"
	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, fmt.Errorf("list leases: %w", err)
	}
	defer rows.Close()
	var out []Lease
	for rows.Next() {
		l, err := scanLease(rows)
		if err != nil {
			return nil, fmt.Errorf("scan lease: %w", err)
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// RenewLease moves a lease's expiry (and its secret's, when linked).
func (s *Store) RenewLease(ctx context.Context, id string, newExpiry time.Time) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE leases SET expires_at = ? WHERE id = ? AND revoked = 0`), expiryText(&newExpiry), id)
	if err != nil {
		return fmt.Errorf("renew lease: %w", err)
	}
	return requireRow(res)
}

// RevokeLease marks a lease revoked. The row stays: a revoked lease is
// evidence a credential existed and was killed, like a revoked token.
func (s *Store) RevokeLease(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE leases SET revoked = 1 WHERE id = ?`), id)
	if err != nil {
		return fmt.Errorf("revoke lease: %w", err)
	}
	return requireRow(res)
}

// ExpiredLeases returns live leases whose expiry has passed by `now` —
// the sweeper's work list.
func (s *Store) ExpiredLeases(ctx context.Context, now time.Time) ([]Lease, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT `+leaseColumns+`
		FROM leases WHERE revoked = 0 AND expires_at <= ? ORDER BY expires_at ASC`), expiryText(&now))
	if err != nil {
		return nil, fmt.Errorf("list expired leases: %w", err)
	}
	defer rows.Close()
	var out []Lease
	for rows.Next() {
		l, err := scanLease(rows)
		if err != nil {
			return nil, fmt.Errorf("scan lease: %w", err)
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

// SetSecretExpiry updates a secret's lease link/expiry in place (renew and
// revoke act on the live row without rewriting its value or version).
func (s *Store) SetSecretExpiry(ctx context.Context, path string, expiresAt *time.Time, leaseID string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE secrets SET expires_at = ?, lease_id = ? WHERE path = ?`),
		expiryText(expiresAt), leaseID, path)
	if err != nil {
		return fmt.Errorf("set secret expiry: %w", err)
	}
	return requireRow(res)
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

// AppendAudit writes one audit record.
//
// The audit log is append-only: there is no update or delete path in this
// package. A log that can be rewritten after the fact cannot answer the
// question it exists to answer.
func (s *Store) AppendAudit(ctx context.Context, e AuditEntry) error {
	at := e.At
	if at.IsZero() {
		at = parseTime(s.now())
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO audit_log (at, actor, action, path, remote_addr, outcome)
		VALUES (?, ?, ?, ?, ?, ?)`),
		at.UTC().Format("2006-01-02T15:04:05Z07:00"),
		e.Actor, e.Action, e.Path, e.RemoteAddr, e.Outcome)
	if err != nil {
		return fmt.Errorf("append audit: %w", err)
	}
	return nil
}

// AuditFilter narrows an audit listing. Every field is optional; the
// zero filter is the whole log, newest first, bounded by Limit.
//
// Filtering lives here rather than in the CLI: a client-side filter over
// the newest LIMIT rows reports "no denials" whenever the denials fell
// outside the window, which is exactly the false negative an audit log
// exists to prevent.
type AuditFilter struct {
	Actor      string
	Action     string
	Outcome    string
	PathPrefix string
	Since      string // RFC3339, inclusive
	Until      string // RFC3339, inclusive
	BeforeID   int64  // exclusive cursor: entries with id < BeforeID
	Limit      int
}

// ListAudit returns the newest entries first. `limit` bounds the response;
// an unbounded audit query against a long-lived store is a memory hazard.
func (s *Store) ListAudit(ctx context.Context, limit int, actor string) ([]AuditEntry, error) {
	return s.ListAuditFiltered(ctx, AuditFilter{Actor: actor, Limit: limit})
}

// ListAuditFiltered returns the entries matching f, newest first. The
// query is assembled from fixed clause strings with ? placeholders — every
// caller-supplied value travels as an argument, and rebind rewrites the
// placeholders for Postgres like every other query in this package.
func (s *Store) ListAuditFiltered(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}

	var (
		clauses []string
		args    []any
	)
	add := func(clause string, vals ...any) {
		clauses = append(clauses, clause)
		args = append(args, vals...)
	}
	if f.Actor != "" {
		add("actor = ?", f.Actor)
	}
	if f.Action != "" {
		add("action = ?", f.Action)
	}
	if f.Outcome != "" {
		add("outcome = ?", f.Outcome)
	}
	if f.PathPrefix != "" {
		// Segment-aware, like every other prefix match in this package:
		// /prod must not match /production.
		add(`(path = ? OR path LIKE ? ESCAPE '\')`, f.PathPrefix, escapeLike(f.PathPrefix)+"/%")
	}
	if f.Since != "" {
		add("at >= ?", f.Since)
	}
	if f.Until != "" {
		add("at <= ?", f.Until)
	}
	if f.BeforeID > 0 {
		add("id < ?", f.BeforeID)
	}

	q := `
		SELECT id, at, actor, action, path, remote_addr, outcome
		FROM audit_log`
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, s.rebind(q), args...)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()

	var out []AuditEntry
	for rows.Next() {
		var (
			e  AuditEntry
			at string
		)
		if err := rows.Scan(&e.ID, &at, &e.Actor, &e.Action, &e.Path, &e.RemoteAddr, &e.Outcome); err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		e.At = parseTime(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// requireRow turns "0 rows affected" into ErrNotFound. ExecContext does not
// report a missing row as an error, so every UPDATE and DELETE has to check
// — otherwise a delete of nothing returns success and a caller concludes the
// resource existed.
func requireRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// escapeLike escapes the LIKE wildcards so a path containing `%` or `_`
// matches literally. Both are valid path characters (see internal/paths),
// and without this a path of `a%b` would match `axxb` — a listing that lies
// about which secrets exist.
func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// scanSecretMeta reads the shared metadata projection.
func scanSecretMeta(rows *sql.Rows) ([]SecretMeta, error) {
	var out []SecretMeta
	for rows.Next() {
		var (
			m       SecretMeta
			created string
			updated string
			expires string
		)
		if err := rows.Scan(&m.Path, &m.Type, &m.Version, &m.KeyID, &m.Note, &expires, &m.LeaseID, &created, &updated, &m.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan secret meta: %w", err)
		}
		m.ExpiresAt = parseExpiry(expires)
		m.CreatedAt = parseTime(created)
		m.UpdatedAt = parseTime(updated)
		out = append(out, m)
	}
	return out, rows.Err()
}
