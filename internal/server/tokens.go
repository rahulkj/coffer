package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// Named API tokens
//
// A login session and an API token are different credentials that happen to
// share a table. A session comes from a password, lives for the server's
// COFFER_TOKEN_TTL, and is unrestricted. An API token is minted by a
// session, is named, is confined to one namespace and one mode, may live
// forever, and may never administer anything (see requireAdmin and
// tokenGate). The handlers below keep those properties in one place.
// ---------------------------------------------------------------------------

type createTokenRequest struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	CanRead   bool   `json:"can_read"`
	CanWrite  bool   `json:"can_write"`
	// TTLSeconds is a pointer so "absent" and "zero" are different answers:
	// absent (or null) means never expires — the documented default — and
	// zero is a caller error worth naming rather than a forever token
	// minted by accident.
	TTLSeconds *int64 `json:"ttl_seconds"`
}

type tokenResponse struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	Kind         string     `json:"kind"`
	Namespace    string     `json:"namespace"`
	CanRead      bool       `json:"can_read"`
	CanWrite     bool       `json:"can_write"`
	NeverExpires bool       `json:"never_expires"`
	ExpiresAt    time.Time  `json:"expires_at"`
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	Revoked      bool       `json:"revoked"`
}

func tokenResponseOf(t *store.Token) tokenResponse {
	return tokenResponse{
		ID: t.ID, Name: t.Name, Kind: tokenKindOf(t), Namespace: t.Namespace,
		CanRead: t.CanRead, CanWrite: t.CanWrite, NeverExpires: t.NeverExpires,
		ExpiresAt: t.ExpiresAt, CreatedAt: t.CreatedAt, LastUsedAt: t.LastUsedAt,
		Revoked: t.Revoked,
	}
}

func tokenKindOf(t *store.Token) string {
	if t.Kind == "" {
		return store.TokenKindSession
	}
	return t.Kind
}

// requireSession is the gate for minting and revoking: only a password
// session may do either. A leaked API token that could mint further API
// tokens would be a persistence mechanism, which is the exact escalation
// a scoped credential exists to prevent.
func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) bool {
	if tok := tokenFrom(r.Context()); tok.IsAPI() {
		writeError(w, http.StatusForbidden,
			"a named API token cannot create or revoke tokens — authenticate with a password session (`keyring login`) for this")
		return false
	}
	return true
}

func validateTokenName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", &badFieldError{field: "name", err: errors.New("must not be empty — a token needs a name so it can be found and revoked later")}
	}
	if len(name) > 64 {
		return "", &badFieldError{field: "name", err: errors.New("must be at most 64 characters")}
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-'
		if !ok {
			return "", &badFieldError{field: "name", err: errors.New("may contain only letters, digits and . _ -")}
		}
	}
	return name, nil
}

// handleCreateToken mints a named API token for the caller.
//
// The scope is validated against the caller's own grants by running the
// ordinary authorization check on the namespace root: a token may be at
// most as wide as the session that minted it. The response carries the
// raw token once; only its SHA-256 hash is stored, so this handler is the
// only place the value ever exists after minting.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	u := userFrom(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
		return
	}

	var req createTokenRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name, err := validateTokenName(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Namespace == "" {
		writeError(w, http.StatusBadRequest,
			"namespace is required — an API token is always scoped to one namespace (`keyring tokens create --name "+name+" --namespace prod`)")
		return
	}
	ns, err := paths.ValidateNamespace(req.Namespace)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid namespace: "+err.Error())
		return
	}
	canRead, canWrite := req.CanRead, req.CanWrite
	if canWrite {
		canRead = true // write implies read, as everywhere else in this API
	}
	if !canRead && !canWrite {
		writeError(w, http.StatusBadRequest, "a token must be able to read, write, or both — set can_read or can_write")
		return
	}

	never := req.TTLSeconds == nil
	var ttl time.Duration
	if !never {
		if *req.TTLSeconds <= 0 {
			writeError(w, http.StatusBadRequest,
				"ttl_seconds must be positive, or omitted/null for a token that never expires")
			return
		}
		ttl = time.Duration(*req.TTLSeconds) * time.Second
		if s.cfg.TokenMaxTTL > 0 && ttl > s.cfg.TokenMaxTTL {
			writeError(w, http.StatusBadRequest,
				"ttl_seconds exceeds this server's maximum token lifetime (COFFER_TOKEN_MAX_TTL)")
			return
		}
	}
	if never && s.cfg.DisableNeverTokens {
		writeError(w, http.StatusBadRequest,
			"this server refuses tokens that never expire (COFFER_ALLOW_NEVER_TOKENS is off) — give the token a finite ttl_seconds")
		return
	}

	// Narrower-or-equal to the minter. Running s.check on the namespace
	// root means the token gate and namespace gate apply to the question
	// exactly as they will to the token's own requests — with the caveat
	// that the presented credential here is a session, so the token gate
	// is inert and what remains is membership plus grants, which is the
	// comparison that matters.
	root := "/" + ns
	needed := ActionRead
	if canWrite {
		needed = ActionWrite
	}
	if _, acc := s.check(r.Context(), needed, root); !acc.Allowed {
		s.auditSecret(r.Context(), "token.create", *u, "token:"+name, s.clientIP(r), "deny")
		writeError(w, http.StatusBadRequest,
			"a token cannot be wider than the session that mints it: "+acc.Reason)
		return
	}

	existing, err := s.store.ListTokensForUser(r.Context(), u.ID)
	if err != nil {
		s.log.Error("list tokens failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	for _, t := range existing {
		if t.Name == name && !t.Revoked {
			writeError(w, http.StatusConflict,
				"you already have a live token named \""+name+"\" — revoke it (`keyring tokens revoke "+name+"`) or choose another name")
			return
		}
	}

	raw, hash, err := auth.MintToken()
	if err != nil {
		s.log.Error("mint token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	now := time.Now().UTC()
	tok := &store.Token{
		ID: newID(), UserID: u.ID, TokenHash: hash,
		Name: name, Kind: store.TokenKindAPI, Namespace: ns,
		CanRead: canRead, CanWrite: canWrite, NeverExpires: never,
		CreatedAt: now,
	}
	if never {
		tok.ExpiresAt = store.NeverExpiresAt
	} else {
		tok.ExpiresAt = now.Add(ttl)
	}
	if err := s.store.CreateToken(r.Context(), tok); err != nil {
		s.log.Error("create token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.refreshNeverTokenMetric(r.Context())
	s.auditSecret(r.Context(), "token.create", *u, "token:"+name, s.clientIP(r), "allow")

	resp := struct {
		tokenResponse
		Token string `json:"token"`
	}{tokenResponse: tokenResponseOf(tok), Token: raw} // sdg:ignore — the one-time raw token in the create response; only its hash is stored
	writeJSON(w, http.StatusCreated, resp)
}

// handleListTokens lists the caller's own tokens. Never a hash, never a
// value — those do not exist server-side to be listed.
func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
		return
	}
	tokens, err := s.store.ListTokensForUser(r.Context(), u.ID)
	if err != nil {
		s.log.Error("list tokens failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	nsFilter := r.URL.Query().Get("namespace")
	out := make([]tokenResponse, 0, len(tokens))
	for i := range tokens {
		if nsFilter != "" && tokens[i].Namespace != nsFilter {
			continue
		}
		out = append(out, tokenResponseOf(&tokens[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out, "count": len(out)})
}

// handleGetToken returns one of the caller's tokens by id or name.
func (s *Server) handleGetToken(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
		return
	}
	tok, err := s.store.TokenForUser(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no token named or numbered "+r.PathValue("id"))
			return
		}
		s.log.Error("get token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, tokenResponseOf(tok))
}

// handleRevokeToken revokes one of the caller's tokens by id or name.
// Idempotent: revoking an already-revoked token is a 200, because the
// state the caller asked for is the state that exists.
func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	if !s.requireSession(w, r) {
		return
	}
	u := userFrom(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
		return
	}
	tok, err := s.store.TokenForUser(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no token named or numbered "+r.PathValue("id"))
			return
		}
		s.log.Error("get token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if !tok.Revoked {
		if err := s.store.RevokeToken(r.Context(), tok.ID); err != nil {
			s.log.Error("revoke token failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	s.refreshNeverTokenMetric(r.Context())
	label := tok.Name
	if label == "" {
		label = tok.ID
	}
	s.auditSecret(r.Context(), "token.revoke", *u, "token:"+label, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": tok.ID, "name": tok.Name, "revoked": true})
}

// refreshNeverTokenMetric recounts the forever tokens so the gauge is
// right after a mint or a revoke without waiting for a scrape or a probe.
func (s *Server) refreshNeverTokenMetric(ctx context.Context) {
	if n, err := s.store.CountNeverExpiringTokens(ctx); err == nil {
		s.metrics.SetNeverExpiringTokens(n)
	}
}
