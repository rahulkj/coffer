package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/credtype"
	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type loginResponse struct {
	Token     string      `json:"token"`
	ExpiresAt time.Time   `json:"expires_at"`
	User      sessionUser `json:"user"`
}

type sessionUser struct {
	ID       string        `json:"id"`
	Username string        `json:"username"`
	Role     store.Role    `json:"role"`
	Grants   []store.Grant `json:"grants"`
	// Home is the caller's private namespace. It is derived, not stored, and
	// is empty when the personal namespace is disabled.
	Home string `json:"home,omitempty"`
	// Token describes the credential this identity was reached with: a
	// password session, or a named API token and the namespace/mode it is
	// confined to. Empty kind on a pre-kind token reads as a session.
	TokenKind      string     `json:"token_kind,omitempty"`
	TokenName      string     `json:"token_name,omitempty"`
	TokenNamespace string     `json:"token_namespace,omitempty"`
	TokenCanRead   bool       `json:"token_can_read,omitempty"`
	TokenCanWrite  bool       `json:"token_can_write,omitempty"`
	TokenExpiresAt *time.Time `json:"token_expires_at,omitempty"`
	// Namespaces is the caller's memberships, for `whoami` and for a
	// client deciding which current-namespace to offer.
	Namespaces []store.NamespaceMember `json:"namespaces,omitempty"`
}

// sessionUserFor builds the identity document for a login (tok freshly
// minted) or a /me answer (tok the presented credential).
func (s *Server) sessionUserFor(ctx context.Context, u *store.User, grants []store.Grant, tok *store.Token) sessionUser {
	out := sessionUser{
		ID: u.ID, Username: u.Username, Role: u.Role,
		Grants: grants, Home: s.homeFor(u),
	}
	if tok != nil {
		out.TokenKind = tok.Kind
		if out.TokenKind == "" {
			out.TokenKind = store.TokenKindSession
		}
		out.TokenName = tok.Name
		out.TokenNamespace = tok.Namespace
		out.TokenCanRead = tok.CanRead
		out.TokenCanWrite = tok.CanWrite
		if tok.IsAPI() && !tok.NeverExpires {
			exp := tok.ExpiresAt
			out.TokenExpiresAt = &exp
		}
	}
	if memberships, err := s.store.MembershipsForUser(ctx, u.ID); err == nil {
		out.Namespaces = memberships
	}
	return out
}

// handleLogin exchanges a username and password for a bearer token.
//
// Failure is a single 401 with a single message for every cause — unknown
// user, wrong password, disabled account. Splitting them tells an attacker
// which usernames exist, which is the first thing a password spray needs.
// The response also does not reveal how long the check took beyond normal
// network noise: the Argon2 cost is the same whether or not the user exists,
// because a non-existent user is still hashed against a dummy value.
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	remote := s.clientIP(r)

	// Reject before decoding or hashing: a password spray should not be able
	// to make the server spend 64 MiB and three Argon2 passes per attempt.
	if s.loginLimiter != nil {
		if ok, retry := s.loginLimiter.allow(remote); !ok {
			seconds := int(retry/time.Second) + 1
			s.metrics.Login("throttled")
			s.audit(ctx, "auth.login", "", remote, "throttle")
			s.log.Warn("login rate limited", "remote", remote, "retry_after_s", seconds)
			w.Header().Set("Retry-After", strconv.Itoa(seconds))
			writeError(w, http.StatusTooManyRequests,
				"too many login attempts from this address — try again later")
			return
		}
	}

	var req loginRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Username == "" || req.Password == "" {
		s.metrics.Login("deny")
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	user, err := s.store.GetUserByUsername(ctx, req.Username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			// Burn comparable time on a dummy hash so a missing user is not
			// distinguishable from a wrong password by timing. The stored
			// parameters are the ones the real hash would have used.
			auth.VerifyPassword(dummyHash, req.Password)
			s.metrics.Login("deny")
			s.log.Warn("login failed", "user", req.Username, "remote", remote, "reason", "unknown user")
			s.audit(ctx, "auth.login", "", remote, "deny")
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		s.log.Error("login lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	if !auth.VerifyPassword(user.PasswordHash, req.Password) {
		s.metrics.Login("deny")
		s.log.Warn("login failed", "user", req.Username, "remote", remote, "reason", "bad password")
		s.audit(ctx, "auth.login", "", remote, "deny")
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if user.Disabled {
		s.metrics.Login("deny")
		s.log.Warn("login refused", "user", req.Username, "remote", remote, "reason", "disabled")
		s.audit(ctx, "auth.login", "", remote, "deny")
		// Disabled is a distinct message: it is not a secret that the
		// account exists (the user just proved they know the password) and
		// without it the person would keep retrying a correct password.
		writeError(w, http.StatusForbidden, "account is disabled")
		return
	}

	token, tokenHash, err := auth.MintToken()
	if err != nil {
		s.log.Error("mint token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	now := time.Now().UTC()
	tok := &store.Token{
		ID:        newID(),
		UserID:    user.ID,
		TokenHash: tokenHash,
		Kind:      store.TokenKindSession,
		CanRead:   true,
		CanWrite:  true,
		CreatedAt: now,
		ExpiresAt: now.Add(s.cfg.TokenTTL),
	}
	if err := s.store.CreateToken(ctx, tok); err != nil {
		s.log.Error("create token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	grants, err := s.store.GrantsFor(ctx, user.ID)
	if err != nil {
		s.log.Error("grant lookup failed", "err", err, "user", user.Username)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	grants = s.effectiveGrants(user, grants)

	s.metrics.Login("allow")
	s.log.Info("login succeeded", "user", user.Username, "remote", remote)
	s.audit(ctx, "auth.login", user.Username, remote, "allow")
	writeJSON(w, http.StatusOK, loginResponse{
		Token:     token,
		ExpiresAt: tok.ExpiresAt,
		User:      s.sessionUserFor(ctx, user, grants, tok),
	})
}

// dummyHash is a syntactically valid Argon2id hash used to burn time when
// the username does not exist. It is a hash of a random value nobody knows,
// so verification always fails — its only job is to take as long as a real
// one.
var dummyHash = mustDummyHash()

func mustDummyHash() string {
	// Parameters match the production cost. Built once at init so the login
	// path does not allocate a 64 MiB Argon2 buffer on every miss.
	h, err := auth.HashPasswordForTiming()
	if err != nil {
		// Without it, a missing user would be faster than a wrong password
		// and the timing defence would be inverted. Failing loudly at boot
		// is correct; running without it is not.
		panic("cannot build timing-equalization hash: " + err.Error())
	}
	return h
}

// handleLogout revokes the token in use.
//
// It is idempotent and always answers 200: logging out twice, or with an
// already-expired token, is not an error the caller can do anything about,
// and returning 401 would make `keyring logout` look broken.
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	id := tokenIDFrom(r.Context())
	if id != "" {
		if err := s.store.RevokeToken(r.Context(), id); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Error("revoke token failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	u := userFrom(r.Context())
	name := ""
	if u != nil {
		name = u.Username
	}
	s.audit(r.Context(), "auth.logout", name, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleMe reports who the caller is and what they may reach. It is the
// endpoint `keyring whoami` uses, and the answer to "why was I denied" —
// the grants are returned verbatim so nobody has to ask an admin to find
// out what they have.
func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	writeJSON(w, http.StatusOK, s.sessionUserFor(r.Context(), u, grantsFrom(r.Context()), tokenFrom(r.Context())))
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

type putSecretRequest struct {
	// Value is the plaintext. It exists in this struct for exactly as long
	// as the request, is encrypted immediately, and is never logged.
	Value string `json:"value"`

	// Type names the shape of Value. An empty type is accepted for an old
	// client and inferred from the value, which is how a username/password
	// bundle written before types existed still lists as `user`.
	Type string `json:"type,omitempty"`

	Note string `json:"note,omitempty"`

	// TTLSeconds, when set, leases this secret: reads after the deadline
	// answer 410 and the lease (returned in the response) can be renewed
	// or revoked. Absent on a PUT clears any previous lease.
	TTLSeconds *int64 `json:"ttl_seconds,omitempty"`
}

type secretResponse struct {
	Path      string     `json:"path"`
	Type      string     `json:"type"`
	Value     string     `json:"value"`
	Version   int        `json:"version"`
	Note      string     `json:"note,omitempty"`
	KeyID     string     `json:"key_id"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LeaseID   string     `json:"lease_id,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	UpdatedBy string     `json:"updated_by"`
}

type metaResponse struct {
	Path      string     `json:"path"`
	Type      string     `json:"type"`
	Version   int        `json:"version"`
	Note      string     `json:"note,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LeaseID   string     `json:"lease_id,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	UpdatedBy string     `json:"updated_by"`
}

// handleGetSecret decrypts and returns one secret.
//
// This is one of only two handlers that ever materialize plaintext (the
// other is PUT's input). It is decrypted into a local, written to the
// response, and not retained.
func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	path, ok := validatePath(w, r.PathValue("path"))
	if !ok {
		return
	}
	u, acc := s.check(r.Context(), ActionRead, path)
	if !acc.Allowed {
		s.auditRead(r.Context(), u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}

	// Lease expiry is checked before either branch: an expired secret's
	// current value and its history are equally dead. Fetched here so the
	// versions branch gets the same 410 a plain read does.
	sec, err := s.store.GetSecret(r.Context(), path)
	if err == nil && secretExpired(sec) {
		s.auditRead(r.Context(), u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusGone, expiredMessage(sec))
		return
	}

	// Version history is a query on the same route rather than a child
	// route. `GET /api/v1/secrets/{path...}/versions` would be a more
	// specific pattern, and would therefore steal a real secret whose path
	// happens to end in `/versions` — the same trap the generate endpoint
	// documents. A query parameter cannot shadow a path.
	if raw := r.URL.Query().Get("versions"); raw != "" {
		s.handleGetSecretVersions(w, r, path, u, raw)
		return
	}

	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "secret not found or not accessible: "+path)
			return
		}
		s.log.Error("get secret failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	plain, err := s.ring.Open(sec.KeyID, sec.Path, sec.WrappedDEK, sec.Nonce, sec.Ciphertext)
	if err != nil {
		// Deliberately not "decrypt failed for <path>": the interesting
		// detail is which key id is missing, and that is safe to say.
		s.log.Error("decrypt failed", "path", path, "key_id", sec.KeyID, "err", err)
		writeError(w, http.StatusInternalServerError,
			"could not decrypt "+path+": key "+sec.KeyID+" is not configured on this server")
		return
	}

	s.auditRead(r.Context(), u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, secretResponse{
		Path:      sec.Path,
		Type:      sec.Type,
		Value:     string(plain),
		Version:   sec.Version,
		Note:      sec.Note,
		KeyID:     sec.KeyID,
		ExpiresAt: sec.ExpiresAt,
		LeaseID:   sec.LeaseID,
		CreatedAt: sec.CreatedAt,
		UpdatedAt: sec.UpdatedAt,
		UpdatedBy: sec.UpdatedBy,
	})
}

type versionsResponse struct {
	Path     string           `json:"path"`
	Versions []secretResponse `json:"versions"`
}

// handleGetSecretVersions returns the current value and its predecessors.
//
// A history read is still a read of every value it returns, so it is gated
// on ActionRead for the path and logged once as `secret.read`. It is not a
// way around the grant system: a caller who can read the path can already
// call GET N times, and a caller who cannot is refused before the first
// row is decrypted.
func (s *Server) handleGetSecretVersions(w http.ResponseWriter, r *http.Request, path string, u store.User, rawLimit string) {
	limit, err := strconv.Atoi(rawLimit)
	if err != nil || limit < 1 {
		writeError(w, http.StatusBadRequest, "versions must be a positive number")
		return
	}
	if limit > 100 {
		limit = 100
	}

	current, err := s.store.GetSecret(r.Context(), path)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "secret not found or not accessible: "+path)
			return
		}
		s.log.Error("get secret failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	history, err := s.store.GetSecretVersions(r.Context(), path, limit)
	if err != nil {
		s.log.Error("get secret versions failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// The live row is authoritative and may be newer than anything history
	// has, or the only row a store predating history has. Put it first,
	// then add history entries that are genuinely older.
	rows := []*store.Secret{current}
	seen := map[int]bool{current.Version: true}
	for i := range history {
		if seen[history[i].Version] {
			continue
		}
		seen[history[i].Version] = true
		rows = append(rows, &history[i])
		if len(rows) == limit {
			break
		}
	}

	out := make([]secretResponse, 0, len(rows))
	for _, sec := range rows {
		plain, err := s.ring.Open(sec.KeyID, sec.Path, sec.WrappedDEK, sec.Nonce, sec.Ciphertext)
		if err != nil {
			s.log.Error("decrypt failed", "path", path, "version", sec.Version, "key_id", sec.KeyID, "err", err)
			writeError(w, http.StatusInternalServerError,
				"could not decrypt "+path+" version "+strconv.Itoa(sec.Version)+
					": key "+sec.KeyID+" is not configured on this server")
			return
		}
		out = append(out, secretResponse{
			Path:      sec.Path,
			Type:      sec.Type,
			Value:     string(plain),
			Version:   sec.Version,
			Note:      sec.Note,
			KeyID:     sec.KeyID,
			ExpiresAt: sec.ExpiresAt,
			LeaseID:   sec.LeaseID,
			CreatedAt: sec.CreatedAt,
			UpdatedAt: sec.UpdatedAt,
			UpdatedBy: sec.UpdatedBy,
		})
	}

	s.auditRead(r.Context(), u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, versionsResponse{Path: path, Versions: out})
}

// handlePutSecret creates or updates a secret.
func (s *Server) handlePutSecret(w http.ResponseWriter, r *http.Request) {
	path, ok := validatePath(w, r.PathValue("path"))
	if !ok {
		return
	}
	var req putSecretRequest
	// 64 KiB: secrets are small. A larger limit would let one caller pin a
	// lot of memory, and a PEM key is well inside this.
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	u, acc := s.check(r.Context(), ActionWrite, path)
	if !acc.Allowed {
		s.auditWrite(r.Context(), u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}

	// Resolve the type before encrypting. An empty type is inferred from
	// the value so a client that predates types still produces useful
	// metadata, but an explicitly named type is validated: a `database`
	// with no password is a mistake worth refusing at the door rather than
	// discovering when a deploy tries to connect with it.
	//
	// The inferred type is a label, not a promise. A legacy caller can store
	// `{"username": ..., "password": ..., "tenant": ...}` and the guess is
	// `user`, but rejecting that write for the extra field would break the
	// exact client the inference exists to support. Only a type the caller
	// named is held to the schema.
	t := credtype.Value
	explicit := req.Type != ""
	if explicit {
		var err error
		t, err = credtype.Parse(req.Type)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := credtype.MustLookup(t).ValidateValue(req.Value); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		t = credtype.Infer(req.Value)
	}

	// Lease TTL: a PUT carrying ttl_seconds leases the new value; a PUT
	// without one leases nothing (and retires any lease the old value
	// held, so the registry never points at a value that no longer
	// carries it).
	var expiry *time.Time
	leaseID := ""
	if req.TTLSeconds != nil {
		d, okTTL := s.validateTTL(w, req.TTLSeconds)
		if !okTTL {
			return
		}
		exp := time.Now().UTC().Add(d)
		expiry = &exp
		leaseID = newID()
	}
	if existing, err := s.store.GetSecret(r.Context(), path); err == nil && existing.LeaseID != "" && existing.LeaseID != leaseID {
		_ = s.store.RevokeLease(r.Context(), existing.LeaseID)
	}

	// Encrypt before anything else. The plaintext is in `req` only until
	// this line.
	wrapped, nonce, ciphertext, err := s.ring.Seal(path, []byte(req.Value))
	if err != nil {
		s.log.Error("encrypt failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	s.ensureNamespaceForWrite(r.Context(), &u, path)

	sec := &store.Secret{
		SecretMeta: store.SecretMeta{
			Path:      path,
			Type:      string(t),
			KeyID:     s.ring.ActiveID(),
			Note:      req.Note,
			ExpiresAt: expiry,
			LeaseID:   leaseID,
		},
		WrappedDEK: wrapped,
		Nonce:      nonce,
		Ciphertext: ciphertext,
	}
	if err := s.store.PutSecret(r.Context(), sec, u.Username); err != nil {
		s.log.Error("put secret failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if leaseID != "" {
		lease := &store.Lease{
			ID: leaseID, Path: path, Kind: store.LeaseKindStatic,
			TTLSec: *req.TTLSeconds, ExpiresAt: *expiry, Renewable: true,
			CreatedBy: u.Username,
		}
		if err := s.store.CreateLease(r.Context(), lease); err != nil {
			// The value landed without its lease row: clear the expiry
			// link rather than leave a secret that expires with no way
			// to renew it, and say so.
			s.log.Error("create static lease failed", "err", err, "path", path)
			_ = s.store.SetSecretExpiry(r.Context(), path, nil, "")
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		s.auditSecret(r.Context(), "lease.issue", u, path, s.clientIP(r), "allow")
	}

	s.auditWrite(r.Context(), u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, metaResponse{
		Path:      sec.Path,
		Type:      sec.Type,
		Version:   sec.Version,
		Note:      sec.Note,
		ExpiresAt: sec.ExpiresAt,
		LeaseID:   sec.LeaseID,
		CreatedAt: sec.CreatedAt,
		UpdatedAt: sec.UpdatedAt,
		UpdatedBy: sec.UpdatedBy,
	})
}

// handleDeleteSecret removes a secret.
func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	path, ok := validatePath(w, r.PathValue("path"))
	if !ok {
		return
	}
	u, acc := s.check(r.Context(), ActionDelete, path)
	if !acc.Allowed {
		s.auditWrite(r.Context(), u, path, s.clientIP(r), "deny")
		writeError(w, http.StatusForbidden, acc.Reason)
		return
	}

	if err := s.store.DeleteSecret(r.Context(), path); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "secret not found or not accessible: "+path)
			return
		}
		s.log.Error("delete secret failed", "err", err, "path", path)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// A distinct action from write: "rotated a value" and "removed it" are
	// different incidents, and collapsing them into one verb makes the log
	// useless for answering "when did this disappear".
	s.auditSecret(r.Context(), "secret.delete", u, path, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "deleted": true})
}

type listResponse struct {
	Prefix    string         `json:"prefix"`
	Recursive bool           `json:"recursive"`
	Secrets   []metaResponse `json:"secrets"`
	Count     int            `json:"count"`
}

// handleListSecrets lists the metadata of secrets the caller may read.
//
// The intersection of the requested prefix and the caller's read grants is
// computed in SQL, not by fetching everything and filtering in Go: a user
// with one grant on a large store must not cause every row to be read, and
// a filter applied after the fact is a filter someone will eventually
// forget.
func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	prefix, recursive := q.Get("prefix"), q.Get("recursive") != "false"
	if prefix == "" {
		prefix = "/"
	}
	normalized, err := paths.ValidatePrefix(prefix)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid prefix: "+err.Error())
		return
	}

	// A type filter is a listing convenience, not an access control: the
	// grants still decide what is visible, and this only narrows what is
	// returned. Unknown names are a 400 rather than an empty list, because
	// `--type databse` silently returning nothing looks like an empty
	// namespace.
	var typeFilter string
	if raw := q.Get("type"); raw != "" {
		t, err := credtype.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		typeFilter = string(t)
	}

	u := userFrom(r.Context())
	grants := grantsFrom(r.Context())

	targets := listTargets(u, grants, normalized, recursive)
	if len(targets) == 0 {
		// No read grants overlapping the request: an empty list, not an
		// error. Answering 403 here would make a shell loop over prefixes
		// noisy for a user who is simply new.
		writeJSON(w, http.StatusOK, listResponse{Prefix: normalized, Recursive: recursive, Secrets: []metaResponse{}, Count: 0})
		return
	}

	// One query for every target, not one per grant. Each target is a
	// segment-aware, grant-intersected prefix; the loop below still checks
	// every returned row against the requested prefix and the caller's grants.
	secrets, err := s.store.ListSecretsForPrefixes(r.Context(), targets, recursive)
	if err != nil {
		s.log.Error("list secrets failed", "err", err, "prefix", normalized)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	seen := make(map[string]bool, len(secrets))
	out := make([]metaResponse, 0, len(secrets))
	for _, sec := range secrets {
		// Belt and braces: the query was scoped, but a grant on "/"
		// returns everything, so each row is checked against the requested
		// prefix and the caller's grants before it is shown.
		if !overlaps(sec.Path, normalized) {
			continue
		}
		// Checked for administrators too, not just non-admins: authorize
		// bypasses grants for an admin, but s.check also applies the
		// token scope, and an admin's scoped API token must not list
		// outside its namespace just because its owner is an admin.
		if _, acc := s.check(r.Context(), ActionRead, sec.Path); !acc.Allowed {
			continue
		}
		if seen[sec.Path] {
			continue
		}
		if typeFilter != "" && sec.Type != typeFilter {
			continue
		}
		seen[sec.Path] = true
		out = append(out, metaResponse{
			Path:      sec.Path,
			Type:      sec.Type,
			Version:   sec.Version,
			Note:      sec.Note,
			ExpiresAt: sec.ExpiresAt,
			LeaseID:   sec.LeaseID,
			CreatedAt: sec.CreatedAt,
			UpdatedAt: sec.UpdatedAt,
			UpdatedBy: sec.UpdatedBy,
		})
	}

	writeJSON(w, http.StatusOK, listResponse{
		Prefix: normalized, Recursive: recursive, Secrets: out, Count: len(out),
	})
}

// overlaps reports whether two prefixes share any path.
//
// Prefixes are validated paths, so a plain HasMatch check is wrong in both
// directions: "/a" and "/ab" are siblings, not nested.
func overlaps(a, b string) bool {
	if a == "/" || b == "/" {
		return true
	}
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// check is the single place a handler asks for permission on a path.
//
// It returns a value copy of the user rather than the pointer, so a handler
// cannot accidentally retain the context's identity past the request. The
// zero User means "not authenticated" — authorize already refuses that, and
// the returned Access carries the reason.
//
// Three gates. The presented token's own scope first (applies even to
// administrators — an API token is not a session), then the prefix grants,
// then namespace membership. Grants before membership is deliberate: a
// denial that names the deciding grant ("grant on /tokens does not permit
// write…") is the long-standing contract, and membership only gets to
// refuse someone the grants would have admitted — where its message, the
// fix for a different command, is the useful one. All three must pass.
func (s *Server) check(ctx context.Context, action Action, path string) (store.User, Access) {
	u := userFrom(ctx)
	if u == nil {
		return store.User{}, authorize(nil, nil, action, path)
	}
	if acc := s.tokenGate(ctx, action, path); !acc.Allowed {
		return *u, acc
	}
	if acc := authorize(u, grantsFrom(ctx), action, path); !acc.Allowed {
		return *u, acc
	}
	if acc := s.namespaceGate(ctx, u, action, path); !acc.Allowed {
		return *u, acc
	}
	return *u, Access{Allowed: true, Reason: "allowed"}
}

// ---------------------------------------------------------------------------
// Audit helpers
// ---------------------------------------------------------------------------

func (s *Server) audit(ctx context.Context, action, actor, remote, outcome string) {
	entry := store.AuditEntry{
		At: time.Now(), Actor: actor, Action: action, RemoteAddr: remote, Outcome: outcome,
	}
	if err := s.store.AppendAudit(ctx, entry); err != nil {
		// An audit write failing must not fail the request it describes —
		// but it is logged loudly, because a gap in the log is a real loss.
		s.metrics.AuditAppendFailed()
		s.log.Error("audit append failed", "err", err, "action", action)
		return
	}
	s.emitAuditWebhook(entry)
}

// auditSecret records an access to one path.
//
// The path is always written. An audit log that says "alice was denied" but
// not what she was denied *on* cannot answer the question the log exists for,
// and the path is not a secret — it is already visible to anyone who can
// list. The value is never recorded, in any outcome.
func (s *Server) auditSecret(ctx context.Context, action string, u store.User, path, remote, outcome string) {
	name := ""
	if u.ID != "" {
		name = u.Username
	}
	s.metrics.SecretOperation(strings.TrimPrefix(action, "secret."), outcome)
	entry := store.AuditEntry{
		At: time.Now(), Actor: name, Action: action, Path: path,
		RemoteAddr: remote, Outcome: outcome,
	}
	if err := s.store.AppendAudit(ctx, entry); err != nil {
		s.metrics.AuditAppendFailed()
		s.log.Error("audit append failed", "err", err, "action", action, "path", path)
		return
	}
	s.emitAuditWebhook(entry)
}

// emitAuditWebhook queues an entry for SIEM streaming. It never blocks the
// request: a full queue drops (loudly) rather than slowing secret access,
// because the database log is the system of record and the webhook is a
// copy. Entries carry no values, so the payload is safe to send anywhere.
func (s *Server) emitAuditWebhook(entry store.AuditEntry) {
	if s.auditWebhookCh == nil {
		return
	}
	select {
	case s.auditWebhookCh <- entry:
	default:
		s.log.Warn("audit webhook queue full, entry dropped", "action", entry.Action, "path", entry.Path)
	}
}

func (s *Server) auditWebhookWorker(url string, ch <-chan store.AuditEntry) {
	client := &http.Client{Timeout: 5 * time.Second}
	for entry := range ch {
		body, err := json.Marshal(entry)
		if err != nil {
			continue
		}
		var lastErr error
		for attempt := 0; attempt < 2; attempt++ {
			req, rerr := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
			if rerr != nil {
				lastErr = rerr
				break
			}
			req.Header.Set("Content-Type", "application/json")
			resp, derr := client.Do(req)
			if derr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					lastErr = nil
					break
				}
				lastErr = errors.New("audit webhook answered " + resp.Status)
			} else {
				lastErr = derr
			}
			if attempt == 0 {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if lastErr != nil {
			s.log.Error("audit webhook delivery failed", "err", lastErr, "action", entry.Action, "path", entry.Path)
		}
	}
}

func (s *Server) auditRead(ctx context.Context, u store.User, path, remote, outcome string) {
	s.auditSecret(ctx, "secret.read", u, path, remote, outcome)
}

func (s *Server) auditWrite(ctx context.Context, u store.User, path, remote, outcome string) {
	s.auditSecret(ctx, "secret.write", u, path, remote, outcome)
}
