package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/credtype"
	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// Leases and dynamic credentials
//
// A lease is a credential's lifecycle: issued with a TTL, renewable while
// live, revoked on demand or by the sweeper at expiry. Two kinds share the
// registry:
//
//   static — an ordinary secret stored with a TTL (PUT …/secrets with
//     ttl_seconds). Reads after expiry answer 410. The value is never
//     deleted by the sweeper; re-setting or renewing is the operator's
//     explicit act.
//   dynamic-postgres — an ephemeral database role minted per issuance
//     (CREATE ROLE … VALID UNTIL), stored as a user-bundle secret at the
//     requested path. Revoke/expiry drops the role and deletes the secret:
//     the credential dies with the lease, which is the entire point.
//
// Both kinds land in the same audit vocabulary (lease.issue/renew/revoke)
// so "when did this credential die, and who killed it" has one answer.
// ---------------------------------------------------------------------------

// leaseMaxTTL is the ceiling on any lease this server will issue.
func (s *Server) leaseMaxTTL() time.Duration {
	if s.cfg.LeaseMaxTTL > 0 {
		return s.cfg.LeaseMaxTTL
	}
	return 8760 * time.Hour // 1 year
}

func (s *Server) validateTTL(w http.ResponseWriter, ttlSeconds *int64) (time.Duration, bool) {
	if ttlSeconds == nil {
		return 0, false
	}
	if *ttlSeconds <= 0 {
		writeError(w, http.StatusBadRequest, "ttl_seconds must be positive")
		return 0, false
	}
	d := time.Duration(*ttlSeconds) * time.Second
	if d > s.leaseMaxTTL() {
		writeError(w, http.StatusBadRequest,
			"ttl_seconds exceeds this server's maximum lease lifetime ("+s.leaseMaxTTL().String()+")")
		return 0, false
	}
	return d, true
}

// expiredSecret reports whether a secret's lease has run out.
func secretExpired(sec *store.Secret) bool {
	return sec.ExpiresAt != nil && time.Now().After(*sec.ExpiresAt)
}

func expiredMessage(sec *store.Secret) string {
	exp := ""
	if sec.ExpiresAt != nil {
		exp = sec.ExpiresAt.UTC().Format(time.RFC3339)
	}
	msg := "secret " + sec.Path + " expired at " + exp
	if sec.LeaseID != "" {
		msg += " (lease " + sec.LeaseID + ") — renew it with `keyring leases renew " + sec.LeaseID + "` or store a new value"
	}
	return msg
}

type leaseResponse struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Kind      string    `json:"kind"`
	TTLSec    int64     `json:"ttl_seconds"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Renewable bool      `json:"renewable"`
	Revoked   bool      `json:"revoked"`
	CreatedBy string    `json:"created_by"`
	DBUser    string    `json:"db_user,omitempty"`
	DBName    string    `json:"db_name,omitempty"`
	Expired   bool      `json:"expired,omitempty"`
}

func leaseResponseOf(l *store.Lease) leaseResponse {
	return leaseResponse{
		ID: l.ID, Path: l.Path, Kind: l.Kind, TTLSec: l.TTLSec,
		CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt, Renewable: l.Renewable,
		Revoked: l.Revoked, CreatedBy: l.CreatedBy, DBUser: l.DBUser, DBName: l.DBName,
		Expired: !l.Revoked && time.Now().After(l.ExpiresAt),
	}
}

// visibleLease: the issuer, or any administrator, may see a lease. Lease
// metadata names paths and DB usernames — metadata, not values — so the
// bar is the issuer-or-admin line the token list already uses.
func (s *Server) visibleLease(u *store.User, l *store.Lease) bool {
	return u != nil && (u.Role == store.RoleAdmin || l.CreatedBy == u.Username)
}

func (s *Server) handleListLeases(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	leases, err := s.store.ListLeases(r.Context(), r.URL.Query().Get("path"))
	if err != nil {
		s.log.Error("list leases failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]leaseResponse, 0, len(leases))
	for i := range leases {
		if s.visibleLease(u, &leases[i]) {
			out = append(out, leaseResponseOf(&leases[i]))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"leases": out, "count": len(out)})
}

func (s *Server) handleGetLease(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	l, err := s.store.GetLease(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no lease named "+r.PathValue("id"))
			return
		}
		s.log.Error("get lease failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !s.visibleLease(u, l) {
		writeError(w, http.StatusForbidden, "lease "+l.ID+" was issued to "+l.CreatedBy)
		return
	}
	// The live expiry on the secret is the authority after a renew that
	// raced (lease row and secret row can disagree only if a write was
	// interrupted); report the lease row, which renew/revoke maintain.
	writeJSON(w, http.StatusOK, leaseResponseOf(l))
}

type renewLeaseRequest struct {
	TTLSeconds *int64 `json:"ttl_seconds"`
}

func (s *Server) handleRenewLease(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	l, err := s.store.GetLease(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no lease named "+r.PathValue("id"))
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !s.visibleLease(u, l) {
		writeError(w, http.StatusForbidden, "lease "+l.ID+" was issued to "+l.CreatedBy)
		return
	}
	if l.Revoked {
		writeError(w, http.StatusConflict, "lease "+l.ID+" has been revoked")
		return
	}
	if !l.Renewable {
		writeError(w, http.StatusConflict, "lease "+l.ID+" is not renewable")
		return
	}
	var req renewLeaseRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ttl := time.Duration(l.TTLSec) * time.Second
	if req.TTLSeconds != nil {
		d, ok := s.validateTTL(w, req.TTLSeconds)
		if !ok {
			return
		}
		ttl = d
	}
	newExpiry := time.Now().UTC().Add(ttl)
	if err := s.store.RenewLease(r.Context(), l.ID, newExpiry); err != nil {
		s.log.Error("renew lease failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.store.SetSecretExpiry(r.Context(), l.Path, &newExpiry, l.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("renew secret expiry failed", "err", err)
	}
	if l.Kind == store.LeaseKindDynamicPostgres && l.DBUser != "" {
		if err := s.alterDynamicRoleValidity(r.Context(), l.DBUser, newExpiry); err != nil {
			// The lease record moved but the database role may not have:
			// say so rather than reporting a clean renew. The role still
			// dies at its old VALID UNTIL, and the lease can be re-renewed.
			s.log.Error("extend dynamic role validity failed", "err", err, "role", l.DBUser)
			writeError(w, http.StatusBadGateway, "lease renewed in coffer, but extending the database role failed: "+err.Error())
			return
		}
	}
	s.auditSecret(r.Context(), "lease.renew", *u, l.Path, s.clientIP(r), "allow")
	updated, _ := s.store.GetLease(r.Context(), l.ID)
	writeJSON(w, http.StatusOK, leaseResponseOf(updated))
}

func (s *Server) handleRevokeLease(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	l, err := s.store.GetLease(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no lease named "+r.PathValue("id"))
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !s.visibleLease(u, l) {
		writeError(w, http.StatusForbidden, "lease "+l.ID+" was issued to "+l.CreatedBy)
		return
	}
	if err := s.revokeLease(r.Context(), l, *u, s.clientIP(r)); err != nil {
		s.log.Error("revoke lease failed", "err", err)
		writeError(w, http.StatusBadGateway, "revoke failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": l.ID, "path": l.Path, "revoked": true})
}

// revokeLease is the one teardown path, shared by the revoke endpoint and
// the sweeper: dynamic roles are dropped in the database first (a lease
// marked revoked while its role still lives would be a lie), then the
// secret, then the registry row.
func (s *Server) revokeLease(ctx context.Context, l *store.Lease, actor store.User, remote string) error {
	if l.Kind == store.LeaseKindDynamicPostgres && l.DBUser != "" {
		if err := s.dropDynamicRole(ctx, l.DBUser, l.DBName); err != nil {
			return fmt.Errorf("drop database role %s: %w", l.DBUser, err)
		}
		if err := s.store.DeleteSecret(ctx, l.Path); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("delete dynamic secret: %w", err)
		}
	} else {
		// Static: expire the secret in place. The value stays (history,
		// ls) but reads answer 410 from here on.
		past := time.Now().UTC().Add(-time.Second)
		_ = s.store.SetSecretExpiry(ctx, l.Path, &past, l.ID)
	}
	if err := s.store.RevokeLease(ctx, l.ID); err != nil {
		return err
	}
	s.auditSecret(ctx, "lease.revoke", actor, l.Path, remote, "allow")
	return nil
}

// SweepExpiredLeases revokes every lease past expiry. Called on a ticker
// from cmd/cofferd; safe to run concurrently (revoke is idempotent-ish:
// dropping an already-dropped role is a no-op by construction).
func (s *Server) SweepExpiredLeases(ctx context.Context) (int, error) {
	expired, err := s.store.ExpiredLeases(ctx, time.Now().UTC())
	if err != nil {
		return 0, err
	}
	system := store.User{ID: "system", Username: "system"}
	n := 0
	for i := range expired {
		if err := s.revokeLease(ctx, &expired[i], system, ""); err != nil {
			s.log.Error("sweep revoke lease failed", "err", err, "lease", expired[i].ID, "path", expired[i].Path)
			continue
		}
		n++
	}
	return n, nil
}

// --- dynamic Postgres credentials -------------------------------------------

var pgIdentRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

func validPGIdent(s string) bool { return pgIdentRe.MatchString(s) }

func (s *Server) dynamicPGAdmin(ctx context.Context) (*sql.DB, string, error) {
	if s.cfg.DynamicPGURL == "" {
		return nil, "", errors.New("dynamic database credentials are not configured on this server (COFFER_DYNAMIC_PG_ADMIN_URL)")
	}
	u, err := url.Parse(s.cfg.DynamicPGURL)
	if err != nil {
		return nil, "", fmt.Errorf("parse dynamic PG admin URL: %w", err)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		dbName = "postgres"
	}
	if !validPGIdent(dbName) {
		return nil, "", fmt.Errorf("dynamic PG database name %q is not a plain identifier", dbName)
	}
	db, err := sql.Open("pgx", s.cfg.DynamicPGURL)
	if err != nil {
		return nil, "", err
	}
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, "", fmt.Errorf("connect dynamic PG admin: %w", err)
	}
	return db, dbName, nil
}

func (s *Server) createDynamicRole(ctx context.Context, username, password, dbName string, expiresAt time.Time) error {
	db, connDB, err := s.dynamicPGAdmin(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	if dbName != connDB {
		// Roles are cluster-wide but privileges are per-database; the
		// admin connection's database is where grants must land. Refuse a
		// mismatch rather than granting on the wrong database.
		return fmt.Errorf("dynamic credentials target database %q but the admin connection is to %q — point COFFER_DYNAMIC_PG_ADMIN_URL at the target database", dbName, connDB)
	}
	until := expiresAt.UTC().Format("2006-01-02 15:04:05+00")
	stmts := []string{
		fmt.Sprintf(`CREATE ROLE %s LOGIN PASSWORD '%s' VALID UNTIL '%s'`, username, strings.ReplaceAll(password, "'", "''"), until),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE %s TO %s`, dbName, username),
		fmt.Sprintf(`GRANT USAGE ON SCHEMA public TO %s`, username),
		fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %s`, username),
		fmt.Sprintf(`ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %s`, username),
	}
	for _, q := range stmts {
		if _, err := db.ExecContext(ctx, q); err != nil {
			// Best-effort cleanup so a half-created role cannot linger
			// as a login nobody knows the password to... it has no valid
			// password known anywhere, but drop it anyway.
			_, _ = db.ExecContext(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, username))
			return fmt.Errorf("create dynamic role: %w", err)
		}
	}
	return nil
}

func (s *Server) alterDynamicRoleValidity(ctx context.Context, username string, expiresAt time.Time) error {
	if !validPGIdent(username) {
		return fmt.Errorf("invalid dynamic role name %q", username)
	}
	db, _, err := s.dynamicPGAdmin(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	until := expiresAt.UTC().Format("2006-01-02 15:04:05+00")
	_, err = db.ExecContext(ctx, fmt.Sprintf(`ALTER ROLE %s VALID UNTIL '%s'`, username, until))
	return err
}

func (s *Server) dropDynamicRole(ctx context.Context, username, _ string) error {
	if !validPGIdent(username) {
		return fmt.Errorf("invalid dynamic role name %q", username)
	}
	db, _, err := s.dynamicPGAdmin(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	// Terminate live sessions first or DROP ROLE fails on connected users;
	// DROP OWNED clears grants/default-privileges the role accumulated.
	stmts := []string{
		fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '%s'`, username),
		fmt.Sprintf(`DROP OWNED BY %s`, username),
		fmt.Sprintf(`DROP ROLE IF EXISTS %s`, username),
	}
	for _, q := range stmts[:2] {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	_, err = db.ExecContext(ctx, stmts[2])
	return err
}

type issueCredsRequest struct {
	Path       string `json:"path"`
	Database   string `json:"database,omitempty"`
	TTLSeconds *int64 `json:"ttl_seconds"`
}

func (s *Server) handleIssueDynamicCreds(w http.ResponseWriter, r *http.Request) {
	var req issueCredsRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	path, ok := validatePath(w, req.Path)
	if !ok {
		return
	}
	u, acc := s.check(r.Context(), ActionWrite, path)
	if !acc.Allowed {
		s.auditSecret(r.Context(), "lease.issue", u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}
	if s.cfg.DynamicPGURL == "" {
		writeError(w, http.StatusBadRequest,
			"dynamic database credentials are not configured on this server (set COFFER_DYNAMIC_PG_ADMIN_URL to an admin connection string for the target database)")
		return
	}
	if _, err := s.store.GetSecret(r.Context(), path); err == nil {
		writeError(w, http.StatusConflict, "a secret already exists at "+path+" — revoke its lease (keyring leases revoke) before issuing a replacement")
		return
	}
	ttl := time.Hour
	if req.TTLSeconds != nil {
		d, ok := s.validateTTL(w, req.TTLSeconds)
		if !ok {
			return
		}
		ttl = d
	}
	dbName := req.Database
	if dbName == "" {
		// Default to the admin connection's database (validated when the
		// connection opens in createDynamicRole).
		if parsed, err := url.Parse(s.cfg.DynamicPGURL); err == nil {
			dbName = strings.TrimPrefix(parsed.Path, "/")
		}
	}
	if !validPGIdent(dbName) {
		writeError(w, http.StatusBadRequest, "database "+dbName+" is not a plain identifier")
		return
	}
	expiresAt := time.Now().UTC().Add(ttl)
	username := "coffer_" + newID()
	password, _, err := auth.MintToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.createDynamicRole(r.Context(), username, password, dbName, expiresAt); err != nil {
		s.log.Error("create dynamic role failed", "err", err)
		writeError(w, http.StatusBadGateway, "could not create the database role: "+err.Error())
		return
	}
	// Store the credential as a user bundle at the requested path, leased.
	blob, _ := json.Marshal(map[string]string{"username": username, "password": password, "database": dbName})
	leaseID := newID()
	wrapped, nonce, ciphertext, err := s.ring.Seal(path, blob)
	if err != nil {
		s.log.Error("seal dynamic creds failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	sec := &store.Secret{
		SecretMeta: store.SecretMeta{
			Path: path, Type: string(credtype.User), KeyID: s.ring.ActiveID(),
			ExpiresAt: &expiresAt, LeaseID: leaseID,
		},
		WrappedDEK: wrapped, Nonce: nonce, Ciphertext: ciphertext,
	}
	meta, _ := json.Marshal(map[string]string{"db_user": username, "db_name": dbName})
	lease := &store.Lease{
		ID: leaseID, Path: path, Kind: store.LeaseKindDynamicPostgres,
		TTLSec: int64(ttl / time.Second), ExpiresAt: expiresAt, Renewable: true,
		CreatedBy: u.Username, Meta: string(meta),
	}
	if err := s.store.PutSecret(r.Context(), sec, u.Username); err != nil {
		s.log.Error("store dynamic creds failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.store.CreateLease(r.Context(), lease); err != nil {
		s.log.Error("create dynamic lease failed", "err", err)
		_ = s.store.DeleteSecret(r.Context(), path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "lease.issue", u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusCreated, map[string]any{
		"path": path, "lease_id": leaseID, "kind": lease.Kind,
		"username": username, "password": password, "database": dbName,
		"expires_at": expiresAt, "ttl_seconds": lease.TTLSec,
	})
}
