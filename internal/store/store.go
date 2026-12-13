// Package store is the persistence layer for secrets, users, grants, tokens
// and the audit log.
//
// One implementation serves both Postgres and SQLite. That is possible
// because every difference between the two is confined to three places, and
// the package keeps them there on purpose:
//
//  1. **DDL** — `schemaFor` returns a whole schema per driver. SQLite has no
//     `BYTEA` and Postgres has no `AUTOINCREMENT`, so sharing a schema string
//     would mean a dialect conditionals scattered through the DDL.
//  2. **Placeholders** — queries are written once with `?` and rewritten to
//     `$1..$n` for Postgres by `rebind`. Every call site goes through it.
//  3. **Conflict handling** — `ON CONFLICT ... DO UPDATE` is understood by
//     both, so the upsert is shared rather than forked.
//
// What is deliberately NOT portable: `INSERT OR IGNORE`, `RETURNING` with a
// different syntax, and `||` string concatenation in SQL. None are used.
// Timestamps are stored as RFC3339 UTC text rather than either driver's
// native type — both sort correctly as text, and it removes the
// `time.Time`/`TEXT` conversion that differs between the two drivers.
//
// The store never sees plaintext. Secrets arrive already sealed and leave as
// ciphertext; `internal/crypto` is the only package that knows the
// difference. If that ever changes, the boundary has moved, not the schema.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	// Two drivers, one blank import each. modernc.org/sqlite is a pure-Go
	// reimplementation, chosen over mattn/go-sqlite3 specifically so the
	// Docker build needs no cgo and cross-compiles for arm64 — see the
	// Dockerfile's note on why that matters for the multi-arch build.
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

var (
	// ErrNotFound is the single "no such row" signal. Callers match it with
	// errors.Is rather than comparing driver messages, which differ.
	ErrNotFound = errors.New("not found")
	// ErrConflict means a row already exists where one was being created.
	ErrConflict = errors.New("already exists")
)

// Driver names.
const (
	DriverPostgres = "postgres"
	DriverSQLite   = "sqlite"
)

// Store wraps a *sql.DB pinned to one dialect.
type Store struct {
	db      *sql.DB
	driver  string
	nowFunc func() time.Time

	// rebound caches the Postgres rewrite of a query. Every call site passes
	// the same handful of constant SQL strings, so this turns a per-query
	// byte-by-byte scan into one map lookup on the hot path.
	rebound sync.Map // map[string]string
}

// now returns the current UTC time in the format every timestamp column
// uses. RFC3339 with seconds is lexicographically ordered, so string
// comparison in SQL is chronological — which is what lets the audit log be
// ORDER BY'd without a date cast in either dialect.
func (s *Store) now() string {
	return s.nowFunc().UTC().Format(time.RFC3339)
}

// Open connects and migrates.
//
// driver is "postgres" (or "pg") or "sqlite". For SQLite, dsn is a file
// path; ":memory:" is accepted and used by the tests. For Postgres it is a
// standard connection URL.
func Open(ctx context.Context, driver, dsn string) (*Store, error) {
	switch driver {
	case "pg", "postgres", "PostgreSQL":
		driver = DriverPostgres
	case "sqlite", "sqlite3":
		driver = DriverSQLite
	default:
		return nil, fmt.Errorf("unknown database driver %q (want postgres or sqlite)", driver)
	}

	// The name database/sql looks up must be the one the driver package
	// registered, which is not the same as the one we want to report.
	// pgx's stdlib registers as "pgx"; passing "postgres" here fails every
	// boot with an unknown-driver error — a path the sqlite-only smoke test
	// never exercises.
	driverName := driver
	if driverName == DriverPostgres {
		driverName = "pgx"
	}

	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}

	switch driver {
	case DriverPostgres:
		// Conservative pool: a secrets API is not throughput-bound, and an
		// unbounded pool against a small managed Postgres is how a burst of
		// requests exhausts the server's connection limit.
		db.SetMaxOpenConns(10)
		db.SetMaxIdleConns(5)
		db.SetConnMaxLifetime(30 * time.Minute)
		db.SetConnMaxIdleTime(5 * time.Minute)
	case DriverSQLite:
		// SQLite allows one writer. More connections do not add parallelism;
		// they add SQLITE_BUSY errors. One connection with a busy timeout
		// serializes writes cleanly.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxLifetime(0)
		if dsn != ":memory:" && !strings.Contains(dsn, "mode=memory") {
			// WAL lets readers proceed during a write. It is a no-op for
			// in-memory databases, hence the guard.
			if _, err := db.Exec(`PRAGMA journal_mode=WAL`); err != nil {
				db.Close()
				return nil, fmt.Errorf("enable WAL: %w", err)
			}
		}
		if _, err := db.Exec(`PRAGMA busy_timeout=5000`); err != nil {
			db.Close()
			return nil, fmt.Errorf("set busy timeout: %w", err)
		}
		if _, err := db.Exec(`PRAGMA foreign_keys=ON`); err != nil {
			db.Close()
			return nil, fmt.Errorf("enable foreign keys: %w", err)
		}
	}

	s := &Store{db: db, driver: driver, nowFunc: time.Now}
	if err := s.Migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the connection pool.
func (s *Store) Close() error { return s.db.Close() }

// Driver reports which dialect is in use, for the health endpoint and logs.
func (s *Store) Driver() string { return s.driver }

// SetMaxOpenConns overrides the pool ceiling. It exists so the deployment can
// raise Postgres concurrency without every replica assuming the same hard-coded
// number — more replicas should not silently multiply the connection count past
// the database's max_connections.
func (s *Store) SetMaxOpenConns(n int) {
	if n > 0 {
		s.db.SetMaxOpenConns(n)
	}
}

// SetMaxIdleConns overrides the idle pool size.
func (s *Store) SetMaxIdleConns(n int) {
	if n >= 0 {
		s.db.SetMaxIdleConns(n)
	}
}

// SetConnMaxLifetime overrides how long a pooled connection may live
// before it is recycled. Recycling matters behind a TCP load balancer or
// a Postgres restart, where a pooled connection can silently become a
// dead one; 0 means no expiry (the SQLite setting, where the "pool" is
// the process's own file handle).
func (s *Store) SetConnMaxLifetime(d time.Duration) {
	if d >= 0 {
		s.db.SetConnMaxLifetime(d)
	}
}

// SetConnMaxIdleTime overrides how long an idle pooled connection is kept
// before it is closed. Together with MaxIdleConns this bounds the
// connections a scaled-down pool holds against Postgres between bursts.
func (s *Store) SetConnMaxIdleTime(d time.Duration) {
	if d >= 0 {
		s.db.SetConnMaxIdleTime(d)
	}
}

// PoolMaxOpenConns reports the configured pool ceiling, for the startup
// log line that lets an operator eyeball replicas × ceiling against
// Postgres max_connections before the database does it for them.
func (s *Store) PoolMaxOpenConns() int {
	return s.db.Stats().MaxOpenConnections
}

// Ping checks the database is reachable. Used by /readyz, which must answer
// 503 rather than 200 while the database is down.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// rebind converts `?` placeholders to Postgres `$n`.
//
// Every query in this package is written with `?` and passes through here.
// The scan for `?` skips quoted strings and dollar-quoted bodies so a literal
// question mark inside SQL text — a JSONB operator, a LIKE pattern — is not
// mistaken for a placeholder.
func (s *Store) rebind(query string) string {
	if s.driver != DriverPostgres {
		return query
	}
	if cached, ok := s.rebound.Load(query); ok {
		return cached.(string)
	}
	var b strings.Builder
	b.Grow(len(query) + 8)
	n := 0
	inSingle, inDouble, inLine := false, false, false
	for i := 0; i < len(query); i++ {
		c := query[i]
		switch {
		case inLine:
			b.WriteByte(c)
			if c == '\n' {
				inLine = false
			}
		case inSingle:
			b.WriteByte(c)
			if c == '\'' {
				// '' is an escaped quote, not a terminator.
				if i+1 < len(query) && query[i+1] == '\'' {
					b.WriteByte(query[i+1])
					i++
				} else {
					inSingle = false
				}
			}
		case inDouble:
			b.WriteByte(c)
			if c == '"' {
				inDouble = false
			}
		case c == '-' && i+1 < len(query) && query[i+1] == '-':
			b.WriteByte(c)
			inLine = true
		case c == '\'':
			b.WriteByte(c)
			inSingle = true
		case c == '"':
			b.WriteByte(c)
			inDouble = true
		case c == '?':
			n++
			fmt.Fprintf(&b, "$%d", n)
		default:
			b.WriteByte(c)
		}
	}
	bound := b.String()
	s.rebound.Store(query, bound)
	return bound
}

// ---------------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------------

// Role of a user. Admin is the only role that manages users and grants; the
// distinction is coarse on purpose — finer-grained access is expressed by
// grants on paths, not by a role ladder.
type Role string

const (
	RoleAdmin Role = "admin"
	RoleUser  Role = "user"
)

// User is a login identity. PasswordHash is never returned by any API
// handler; it exists here so the auth path can verify against it.
type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         Role      `json:"role"`
	Disabled     bool      `json:"disabled"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// Grant is a path-prefix permission for one user.
//
// Read and write are separate because a CI runner that deploys a config
// needs to read secrets it must never be able to change, and a human who
// rotates a credential needs write without necessarily needing to read every
// value under the prefix.
type Grant struct {
	UserID    string    `json:"user_id"`
	Prefix    string    `json:"prefix"`
	CanRead   bool      `json:"can_read"`
	CanWrite  bool      `json:"can_write"`
	CreatedAt time.Time `json:"created_at"`
}

// Token kinds. A session token comes from a password login and carries the
// server-wide TTL; an API token is minted for a service, is named, is scoped
// to one namespace and a read/write mode, and may have no expiry at all.
const (
	TokenKindSession = "session"
	TokenKindAPI     = "api"
)

// NeverExpiresAt is the expires_at stored for a token that never expires.
// expires_at stays NOT NULL (dropping that portably across both dialects
// would mean rebuilding the table), so "never" is this far-future sentinel
// plus NeverExpires — the flag is the authority, the sentinel only keeps
// the column and the text comparisons in PurgeExpiredTokens honest.
var NeverExpiresAt = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// Token is a bearer credential's server-side record. TokenHash is the only
// representation of the token that exists here.
//
// Kind is "" on rows written before kinds existed; every reader treats ""
// as a session token, which is what those rows are.
type Token struct {
	ID           string     `json:"id"`
	UserID       string     `json:"user_id"`
	TokenHash    string     `json:"-"`
	Name         string     `json:"name,omitempty"`
	Kind         string     `json:"kind,omitempty"`
	Namespace    string     `json:"namespace,omitempty"`
	CanRead      bool       `json:"can_read"`
	CanWrite     bool       `json:"can_write"`
	NeverExpires bool       `json:"never_expires,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	Revoked      bool       `json:"revoked"`
}

// IsAPI reports whether the token is a named API token rather than a login
// session. The empty kind of a pre-kind row is a session, so this is the
// one place that decides it.
func (t *Token) IsAPI() bool { return t != nil && t.Kind == TokenKindAPI }

// Namespace is a named tenant: the first segment of every path it owns.
// Flat by design — see paths.ValidateNamespace.
type Namespace struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Disabled    bool      `json:"disabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	CreatedBy   string    `json:"created_by"`
}

// Namespace roles, widest first. A role is a ceiling on top of the prefix
// grants, never a substitute for them: a reader member still needs a read
// grant, and a writer member's write is still bounded by grant prefixes.
const (
	NamespaceRoleAdmin  = "admin"
	NamespaceRoleWriter = "writer"
	NamespaceRoleReader = "reader"
)

// NamespaceMember is one user's membership of one namespace. Disabled
// (the namespace's flag, joined in by MembershipsForUser) lets the auth
// path answer the namespace gate from the memberships it already loaded
// for the request, instead of a second lookup per secret checked.
type NamespaceMember struct {
	Namespace string    `json:"namespace"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username,omitempty"`
	Role      string    `json:"role"`
	Disabled  bool      `json:"disabled,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// SecretMeta is a secret's non-secret metadata — everything a `keyring ls`
// or the audit log may show without decrypting anything.
//
// ExpiresAt/LeaseID are the lease pair (ADR 0014): a secret under a lease
// stops being readable at ExpiresAt (410), and LeaseID names the registry
// row that renew/revoke act on. Zero/empty on every pre-lease row.
type SecretMeta struct {
	Path      string     `json:"path"`
	Type      string     `json:"type"`
	Version   int        `json:"version"`
	KeyID     string     `json:"key_id"`
	Note      string     `json:"note,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LeaseID   string     `json:"lease_id,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	UpdatedBy string     `json:"updated_by"`
}

// Lease kinds.
const (
	LeaseKindStatic          = "static"
	LeaseKindDynamicPostgres = "dynamic-postgres"
)

// Lease is one issued credential's lifecycle record: who it was issued to,
// what it protects, and when it dies. Dynamic leases carry the ephemeral
// database role in Meta (JSON) so revocation can find and drop it long
// after the issuing request ended.
type Lease struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Kind      string    `json:"kind"`
	TTLSec    int64     `json:"ttl_seconds"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Renewable bool      `json:"renewable"`
	Revoked   bool      `json:"revoked"`
	CreatedBy string    `json:"created_by"`
	Meta      string    `json:"meta,omitempty"`
	// DBUser/DBName are decoded from Meta for dynamic leases ("" for static).
	DBUser string `json:"db_user,omitempty"`
	DBName string `json:"db_name,omitempty"`
}

// Transit key types.
const (
	TransitTypeAES     = "aes"     // AES-256-GCM encrypt/decrypt
	TransitTypeEd25519 = "ed25519" // Ed25519 sign/verify
)

// TransitKey is a versioned transit-engine key record. The version key
// material itself lives inside the sealed blob (Ciphertext after Open via
// the ring) — the store only ever holds the envelope fields, exactly like
// a Secret, and no secrets-API route can read this table.
type TransitKey struct {
	Path           string    `json:"path"`
	Type           string    `json:"type"`
	CurrentVersion int       `json:"current_version"`
	KeyID          string    `json:"key_id"`
	WrappedDEK     []byte    `json:"-"`
	Nonce          []byte    `json:"-"`
	Ciphertext     []byte    `json:"-"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	CreatedBy      string    `json:"created_by"`
}

// Secret is a stored record including ciphertext. It is internal to the
// server; no handler writes it to a response without decrypting it first.
type Secret struct {
	SecretMeta
	WrappedDEK []byte
	Nonce      []byte
	Ciphertext []byte
}

// AuditEntry records that something happened. It never contains a secret
// value — only the path, the actor and the outcome. The audit log is what
// makes "nobody can steal the secrets" checkable rather than assumed.
type AuditEntry struct {
	ID         int64     `json:"id"`
	At         time.Time `json:"at"`
	Actor      string    `json:"actor"`
	Action     string    `json:"action"`
	Path       string    `json:"path,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
	Outcome    string    `json:"outcome"`
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

// schemaFor returns the full DDL for a driver.
//
// Written per dialect rather than shared, because the shared parts would be
// 80% identical and the 20% that differs (BYTEA/BLOB, autoincrement,
// boolean handling) would need conditionals inside the statements anyway.
// Booleans are stored as 0/1 integers in both, which is the one type that
// portably avoids Postgres' `true` literal and SQLite's lack of a boolean.
func schemaFor(driver string) string {
	blob := "BLOB"
	autoInc := "INTEGER PRIMARY KEY AUTOINCREMENT"
	if driver == DriverPostgres {
		blob = "BYTEA"
		autoInc = "BIGSERIAL PRIMARY KEY"
	}

	schema := fmt.Sprintf(`
CREATE TABLE IF NOT EXISTS users (
    id            TEXT PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'user',
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS grants (
    user_id    TEXT NOT NULL,
    prefix     TEXT NOT NULL,
    can_read   INTEGER NOT NULL DEFAULT 0,
    can_write  INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, prefix)
);

CREATE TABLE IF NOT EXISTS tokens (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL,
    token_hash    TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL DEFAULT 'session',
    namespace     TEXT NOT NULL DEFAULT '',
    can_read      INTEGER NOT NULL DEFAULT 1,
    can_write     INTEGER NOT NULL DEFAULT 1,
    never_expires INTEGER NOT NULL DEFAULT 0,
    created_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    last_used_at  TEXT,
    revoked       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS namespaces (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    disabled    INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    created_by  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS namespace_members (
    namespace  TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'reader',
    created_at TEXT NOT NULL,
    PRIMARY KEY (namespace, user_id)
);

CREATE TABLE IF NOT EXISTS secrets (
    path        TEXT PRIMARY KEY,
    type        TEXT NOT NULL DEFAULT 'value',
    version     INTEGER NOT NULL DEFAULT 1,
    key_id      TEXT NOT NULL,
    wrapped_dek %[1]s NOT NULL,
    nonce       %[1]s NOT NULL,
    ciphertext  %[1]s NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    expires_at  TEXT NOT NULL DEFAULT '',
    lease_id    TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS transit_keys (
    path            TEXT PRIMARY KEY,
    type            TEXT NOT NULL,
    current_version INTEGER NOT NULL DEFAULT 1,
    key_id          TEXT NOT NULL,
    wrapped_dek     %[1]s NOT NULL,
    nonce           %[1]s NOT NULL,
    ciphertext      %[1]s NOT NULL,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    created_by      TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS leases (
    id         TEXT PRIMARY KEY,
    path       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    renewable  INTEGER NOT NULL DEFAULT 1,
    revoked    INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL DEFAULT '',
    meta       TEXT NOT NULL DEFAULT ''
);

-- Every version ever written, including the current one. The current row
-- above is the hot path — one lookup by path — and this table is only read
-- by an explicit version-history request, so keeping a full history costs
-- storage but never slows a normal read.
--
-- The ciphertext is the one that was current at that version. It is not a
-- pointer to the live row: a rotation replaces the live row, and a history
-- that followed it would be a history of nothing.
CREATE TABLE IF NOT EXISTS secret_versions (
    path       TEXT NOT NULL,
    version    INTEGER NOT NULL,
    type       TEXT NOT NULL DEFAULT 'value',
    key_id     TEXT NOT NULL,
    wrapped_dek %[1]s NOT NULL,
    nonce      %[1]s NOT NULL,
    ciphertext %[1]s NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (path, version)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          %[2]s,
    at          TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    path        TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    outcome     TEXT NOT NULL
);

-- The audit log is append-only and read newest-first. The pair index keeps
-- actor-filtered listings a range scan ending at the LIMIT instead of a
-- scan plus sort. idx_audit_at remains for time-based retention queries.
CREATE INDEX IF NOT EXISTS idx_audit_actor_id ON audit_log (actor, id);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log (at);
CREATE INDEX IF NOT EXISTS idx_tokens_user ON tokens (user_id);
CREATE INDEX IF NOT EXISTS idx_tokens_expires ON tokens (expires_at);
CREATE INDEX IF NOT EXISTS idx_ns_members_user ON namespace_members (user_id);
CREATE INDEX IF NOT EXISTS idx_leases_path ON leases (path);
CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases (expires_at, revoked);
`, blob, autoInc)

	// Postgres' default collation cannot use the primary-key btree for a
	// `path LIKE '/prefix/%'` predicate. text_pattern_ops makes segment-aware
	// listings a range scan instead of a full scan. It is Postgres-only:
	// SQLite already uses the primary key for a prefix pattern and has no
	// operator classes.
	if driver == DriverPostgres {
		schema += `
CREATE INDEX IF NOT EXISTS idx_secrets_path_pattern ON secrets (path text_pattern_ops);
`
	}
	return schema
}

// Migrate applies the schema. It is idempotent — every statement is
// IF NOT EXISTS — so it runs on every boot.
//
// There is no migration table and no migration job. The schema for this
// application is created by the process that owns it, on every start, which
// is what keeps a rolling deploy from needing a PreSync hook. (A hook that
// read the ConfigMap or Secret created by its own sync deadlocked a sibling
// project for hours; see ci/README.md in that repo. Not having a hook is the
// cheaper version of that lesson.)
func (s *Store) Migrate(ctx context.Context) error {
	stmts := strings.Split(schemaFor(s.driver), ";")
	for _, stmt := range stmts {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("migrate: %w\nstatement: %s", err, stmt)
		}
	}

	// Indexes that only cost writes. `idx_secret_versions_path` duplicated
	// the (path, version) primary key, `idx_secrets_updated` backed no query,
	// and `idx_audit_actor` is a prefix of idx_audit_actor_id. CREATE INDEX
	// IF NOT EXISTS cannot remove an index an older binary created, so the
	// drops run explicitly; DROP IF EXISTS is a no-op on a fresh store.
	for _, idx := range []string{
		"idx_secret_versions_path",
		"idx_secrets_updated",
		"idx_audit_actor",
	} {
		if _, err := s.db.ExecContext(ctx, "DROP INDEX IF EXISTS "+idx); err != nil {
			return fmt.Errorf("migrate: drop index %s: %w", idx, err)
		}
	}

	// CREATE TABLE IF NOT EXISTS does not add a column to a table that
	// already exists. The type column arrived after the first deployments,
	// so an existing store needs one ALTER that a fresh one never runs.
	// It is additive and defaulted, which is why it is safe to apply
	// automatically on every boot: an old row becomes a `value`, which is
	// exactly what it was.
	if err := s.ensureColumn(ctx, "secrets", "type", "type TEXT NOT NULL DEFAULT 'value'"); err != nil {
		return err
	}
	for _, col := range []struct{ name, def string }{
		{"expires_at", "expires_at TEXT NOT NULL DEFAULT ''"},
		{"lease_id", "lease_id TEXT NOT NULL DEFAULT ''"},
	} {
		if err := s.ensureColumn(ctx, "secrets", col.name, col.def); err != nil {
			return err
		}
	}
	// The token columns arrived with named API tokens. Existing rows are
	// sessions (kind='session', the column default) with read+write — the
	// scope fields are ignored for sessions, so the defaults only have to
	// be harmless, and then correct for the next token a caller writes.
	for _, col := range []struct{ name, def string }{
		{"name", "name TEXT NOT NULL DEFAULT ''"},
		{"kind", "kind TEXT NOT NULL DEFAULT 'session'"},
		{"namespace", "namespace TEXT NOT NULL DEFAULT ''"},
		{"can_read", "can_read INTEGER NOT NULL DEFAULT 1"},
		{"can_write", "can_write INTEGER NOT NULL DEFAULT 1"},
		{"never_expires", "never_expires INTEGER NOT NULL DEFAULT 0"},
	} {
		if err := s.ensureColumn(ctx, "tokens", col.name, col.def); err != nil {
			return err
		}
	}
	// Namespaces backfilled from what already exists, so an upgraded store
	// enforces memberships that match the access people already have
	// rather than locking everyone out of paths they could read yesterday.
	if err := s.backfillNamespaces(ctx); err != nil {
		return err
	}
	return nil
}

// ensureColumn adds a column when it is missing.
//
// The table and column names are constants in this package, never user
// input; the driver-specific check is the only portable way to ask "does
// this column exist" without a migration table.
func (s *Store) ensureColumn(ctx context.Context, table, column, definition string) error {
	exists, err := s.columnExists(ctx, table, column)
	if err != nil {
		return fmt.Errorf("check column %s.%s: %w", table, column, err)
	}
	if exists {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+definition); err != nil {
		return fmt.Errorf("add column %s.%s: %w", table, column, err)
	}
	return nil
}

func (s *Store) columnExists(ctx context.Context, table, column string) (bool, error) {
	switch s.driver {
	case DriverSQLite:
		rows, err := s.db.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			return false, err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				cid       int
				name      string
				ctype     string
				notNull   int
				dfltValue any
				pk        int
			)
			if err := rows.Scan(&cid, &name, &ctype, &notNull, &dfltValue, &pk); err != nil {
				return false, err
			}
			if name == column {
				return true, nil
			}
		}
		return false, rows.Err()
	default:
		var one int
		err := s.db.QueryRowContext(ctx, s.rebind(`
			SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema()
			  AND table_name = ? AND column_name = ?`), table, column).Scan(&one)
		if err == sql.ErrNoRows {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return true, nil
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// isNotFound maps a driver error to ErrNotFound. SQLite and Postgres report
// missing rows differently, and every caller wants the same answer.
//
// It also matches ErrNotFound itself: several getters convert
// sql.ErrNoRows to ErrNotFound before returning (GetNamespace is one),
// and a caller that feeds that result back through this helper must get
// true — missing it once made the namespace backfill fatal on every
// populated database ("backfill namespaces: not found" at boot).
func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return true
	}
	// Postgres unique violations on a natural key look like conflicts, not
	// not-found; those are handled by isConflict.
	return false
}

func isConflict(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	msg := err.Error()
	// Postgres: ERROR: duplicate key value violates unique constraint
	// SQLite:   UNIQUE constraint failed: users.username
	return strings.Contains(msg, "duplicate key value") ||
		strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "constraint failed")
}

// parseTime reads an RFC3339 timestamp column. A malformed stored value
// returns the zero time rather than an error, so one bad row cannot make an
// entire listing fail.
func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// parseNullTime reads a nullable timestamp.
func parseNullTime(s sql.NullString) *time.Time {
	if !s.Valid || s.String == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s.String)
	if err != nil {
		return nil
	}
	return &t
}

// boolToInt keeps the 0/1 representation in one place. Both dialects store
// booleans as integers; Postgres has no `true` literal that SQLite accepts
// and SQLite has no boolean type, so 0/1 is the one encoding both agree on.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
