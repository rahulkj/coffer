package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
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

// CreateToken stores the hash of a freshly minted token.
func (s *Store) CreateToken(ctx context.Context, t *Token) error {
	var lastUsed any
	if t.LastUsedAt != nil {
		lastUsed = t.LastUsedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO tokens (id, user_id, token_hash, created_at, expires_at, last_used_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?)`),
		t.ID, t.UserID, t.TokenHash,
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
	var (
		t        Token
		created  string
		expires  string
		lastUsed sql.NullString
		revoked  int
	)
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT id, user_id, token_hash, created_at, expires_at, last_used_at, revoked
		FROM tokens WHERE token_hash = ?`), hash).
		Scan(&t.ID, &t.UserID, &t.TokenHash, &created, &expires, &lastUsed, &revoked)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get token: %w", err)
	}
	t.CreatedAt = parseTime(created)
	t.ExpiresAt = parseTime(expires)
	t.LastUsedAt = parseNullTime(lastUsed)
	t.Revoked = revoked != 0
	return &t, nil
}

// AuthByTokenHash resolves a bearer token to its token, user and grants in one
// round trip.
//
// This is the hottest query in the server: every authenticated request calls
// it. Done as three separate statements (token, user, grants) it costs three
// sequential round trips to Postgres before the handler does any work of its
// own. The LEFT JOIN returns one row per grant — or a single row with NULL
// grants for a user who has none — so the identity is assembled without a
// second query, and the ORDER BY preserves the longest-prefix-first invariant
// authorize() depends on.
func (s *Store) AuthByTokenHash(ctx context.Context, hash string) (*Token, *User, []Grant, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT t.id, t.user_id, t.token_hash, t.created_at, t.expires_at, t.last_used_at, t.revoked,
		       u.id, u.username, u.role, u.disabled, u.created_at, u.updated_at,
		       g.user_id, g.prefix, g.can_read, g.can_write, g.created_at
		FROM tokens t
		JOIN users u ON u.id = t.user_id
		LEFT JOIN grants g ON g.user_id = u.id
		WHERE t.token_hash = ?
		ORDER BY LENGTH(g.prefix) DESC, g.prefix ASC`), hash)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("auth lookup: %w", err)
	}
	defer rows.Close()

	var (
		tok          Token
		user         User
		tokenCreated string
		tokenExpires string
		lastUsed     sql.NullString
		revoked      int
		userRole     string
		userDisabled int
		userCreated  string
		userUpdated  string
		gUserID      sql.NullString
		gPrefix      sql.NullString
		gRead        sql.NullInt64
		gWrite       sql.NullInt64
		gCreated     sql.NullString
		found        bool
		grants       []Grant
	)
	for rows.Next() {
		if err := rows.Scan(
			&tok.ID, &tok.UserID, &tok.TokenHash,
			&tokenCreated, &tokenExpires, &lastUsed, &revoked,
			&user.ID, &user.Username, &userRole,
			&userDisabled, &userCreated, &userUpdated,
			&gUserID, &gPrefix, &gRead, &gWrite, &gCreated,
		); err != nil {
			return nil, nil, nil, fmt.Errorf("scan auth identity: %w", err)
		}
		if !found {
			tok.CreatedAt = parseTime(tokenCreated)
			tok.ExpiresAt = parseTime(tokenExpires)
			tok.LastUsedAt = parseNullTime(lastUsed)
			tok.Revoked = revoked != 0
			user.Role = Role(userRole)
			user.Disabled = userDisabled != 0
			user.CreatedAt = parseTime(userCreated)
			user.UpdatedAt = parseTime(userUpdated)
			found = true
		}
		if gPrefix.Valid {
			grants = append(grants, Grant{
				UserID:    gUserID.String,
				Prefix:    gPrefix.String,
				CanRead:   gRead.Int64 != 0,
				CanWrite:  gWrite.Int64 != 0,
				CreatedAt: parseTime(gCreated.String),
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("auth lookup: %w", err)
	}
	if !found {
		return nil, nil, nil, ErrNotFound
	}
	return &tok, &user, grants, nil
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
		                     created_at, updated_at, updated_by)
		VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (path) DO UPDATE SET
		    type        = excluded.type,
		    version     = secrets.version + 1,
		    key_id      = excluded.key_id,
		    wrapped_dek = excluded.wrapped_dek,
		    nonce       = excluded.nonce,
		    ciphertext  = excluded.ciphertext,
		    note        = excluded.note,
		    updated_at  = excluded.updated_at,
		    updated_by  = excluded.updated_by
		RETURNING version`),
		sec.Path, sec.Type, sec.KeyID, sec.WrappedDEK, sec.Nonce, sec.Ciphertext, sec.Note,
		now, now, actor).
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

// GetSecret fetches a secret's ciphertext. Returns ErrNotFound if absent.
func (s *Store) GetSecret(ctx context.Context, path string) (*Secret, error) {
	var (
		sec     Secret
		created string
		updated string
	)
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT path, type, version, key_id, wrapped_dek, nonce, ciphertext, note,
		       created_at, updated_at, updated_by
		FROM secrets WHERE path = ?`), path).
		Scan(&sec.Path, &sec.Type, &sec.Version, &sec.KeyID, &sec.WrappedDEK, &sec.Nonce,
			&sec.Ciphertext, &sec.Note, &created, &updated, &sec.UpdatedBy)
	if isNotFound(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get secret: %w", err)
	}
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
		SELECT path, type, version, key_id, note, created_at, updated_at, updated_by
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
		       created_at, updated_at, updated_by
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
		)
		if err := rows.Scan(&sec.Path, &sec.Type, &sec.Version, &sec.KeyID, &sec.WrappedDEK, &sec.Nonce,
			&sec.Ciphertext, &sec.Note, &created, &updated, &sec.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan secret: %w", err)
		}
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

// ListAudit returns the newest entries first. `limit` bounds the response;
// an unbounded audit query against a long-lived store is a memory hazard.
func (s *Store) ListAudit(ctx context.Context, limit int, actor string) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}

	var (
		rows *sql.Rows
		err  error
	)
	if actor != "" {
		rows, err = s.db.QueryContext(ctx, s.rebind(`
			SELECT id, at, actor, action, path, remote_addr, outcome
			FROM audit_log WHERE actor = ?
			ORDER BY id DESC LIMIT ?`), actor, limit)
	} else {
		// rebind here too: this branch has a placeholder as much as the one
		// above it does, and an unbound LIMIT ? fails on Postgres while
		// working fine on SQLite — which is exactly how a dialect bug hides
		// behind a green local run.
		rows, err = s.db.QueryContext(ctx, s.rebind(`
			SELECT id, at, actor, action, path, remote_addr, outcome
			FROM audit_log
			ORDER BY id DESC LIMIT ?`), limit)
	}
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
		)
		if err := rows.Scan(&m.Path, &m.Type, &m.Version, &m.KeyID, &m.Note, &created, &updated, &m.UpdatedBy); err != nil {
			return nil, fmt.Errorf("scan secret meta: %w", err)
		}
		m.CreatedAt = parseTime(created)
		m.UpdatedAt = parseTime(updated)
		out = append(out, m)
	}
	return out, rows.Err()
}
