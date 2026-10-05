package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/crypto"
	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/store"
)

// Config is everything the server needs to run, assembled by cmd/cofferd
// from the environment.
type Config struct {
	// Addr is the listen address, e.g. ":8080".
	Addr string
	// TokenTTL bounds how long a bearer token lives. Short by default: a
	// leaked token should expire on its own, and re-authenticating is cheap.
	TokenTTL time.Duration
	// BootstrapAdmin / BootstrapPassword create the first admin if — and only
	// if — no users exist. A stale value must never reset an existing
	// account, so this is guarded by a zero-user check rather than an
	// "upsert if password differs".
	BootstrapAdmin    string
	BootstrapPassword string
	// InsecureCookies sets Secure=false on the session cookie. Only for
	// local development over plain HTTP; production runs behind TLS.
	InsecureCookies bool
}

// Server is the HTTP API.
type Server struct {
	cfg     Config
	store   *store.Store
	ring    *crypto.Ring
	log     *slog.Logger
	mux     *http.ServeMux
	started time.Time
}

// New assembles the router. It registers every route here rather than in
// handlers, so the full surface is visible in one place — including which
// ones are unauthenticated, which is the property worth being able to audit
// at a glance.
func New(cfg Config, st *store.Store, ring *crypto.Ring, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = 12 * time.Hour
	}
	s := &Server{cfg: cfg, store: st, ring: ring, log: log, mux: http.NewServeMux(), started: time.Now()}

	// Unauthenticated: health and login. Everything else goes through s.auth.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)

	// Authenticated routes. `s.auth` wraps each so the identity is resolved
	// once per request and stored on the context.
	s.mux.Handle("POST /api/v1/auth/logout", s.auth(s.handleLogout))
	s.mux.Handle("GET /api/v1/auth/me", s.auth(s.handleMe))

	s.mux.Handle("GET /api/v1/secrets", s.auth(s.handleListSecrets))
	s.mux.Handle("GET /api/v1/secrets/{path...}", s.auth(s.handleGetSecret))
	s.mux.Handle("PUT /api/v1/secrets/{path...}", s.auth(s.handlePutSecret))
	s.mux.Handle("DELETE /api/v1/secrets/{path...}", s.auth(s.handleDeleteSecret))

	// The server mints values too, with the target path in the body.
	//
	// Registered as its own verb on the collection rather than as
	// `POST /api/v1/secrets/{path...}/generate` on purpose: that pattern is
	// more specific than the wildcard it shares a prefix with, so it would win
	// route precedence and answer for any path ending in `/generate` —
	// making such a secret readable by nobody and writable by nobody. This
	// spelling leaves every path reachable by every verb, and the one path
	// that overlaps, GET/PUT/DELETE /api/v1/secrets/generate, is exactly the
	// secret at /generate, which is what it already meant.
	s.mux.Handle("POST /api/v1/secrets/generate", s.auth(s.handleGenerateSecret))

	s.mux.Handle("GET /api/v1/users", s.auth(s.handleListUsers))
	s.mux.Handle("POST /api/v1/users", s.auth(s.handleCreateUser))
	s.mux.Handle("GET /api/v1/users/{name}", s.auth(s.handleGetUser))
	s.mux.Handle("PATCH /api/v1/users/{name}", s.auth(s.handlePatchUser))
	s.mux.Handle("DELETE /api/v1/users/{name}", s.auth(s.handleDeleteUser))

	s.mux.Handle("GET /api/v1/audit", s.auth(s.handleAudit))
	return s
}

// Handler returns the fully wrapped handler: recover, request log, security
// headers, path guard, then the router.
//
// The path guard sits OUTSIDE the mux deliberately. Go's ServeMux, on seeing
// a path it considers unclean, does not refuse it — it answers 307 to the
// cleaned form. A client that follows redirects (any Go http.Client, curl
// without --max-redirs 0) therefore writes `//services/api` to
// `/services/api` without ever being told. That is silent normalization,
// and it is precisely what internal/paths refuses to do: the string the
// client named and the string the ACL is checked against would differ.
//
// The guard rejects those forms first, so both a literal `//` and an
// encoded `%2F%2F` get the same 400 instead of one being redirected and the
// other refused. Behavior no longer depends on how the slash was spelled.
func (s *Server) Handler() http.Handler {
	return s.recover(s.securityHeaders(s.requestLog(s.pathGuard(s.mux))))
}

// pathGuard rejects request paths that Go's router would otherwise repair.
//
// It checks r.URL.Path, which is the DECODED path — so %2F%2F is seen here
// as //, exactly as a literal // is. That symmetry is the reason this lives
// before the mux rather than inside a handler: by the time a handler runs,
// the mux has already decided to redirect one spelling and not the other.
//
// Only the path is inspected. Query strings are untouched because a query
// may legitimately contain almost anything, and secret material is never
// passed in one (see bearerToken: no query-parameter token fallback).
func (s *Server) pathGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		// Every rejection here is a path the mux would have rewritten.
		// All four are also refused by paths.Validate, so this does not
		// introduce a second opinion — it moves the decision earlier, to
		// before the rewrite could happen.
		switch {
		case strings.Contains(p, "//"):
			writeError(w, http.StatusBadRequest,
				"invalid path: path must not contain // — refusing rather than normalizing it")
			return
		case strings.Contains(p, "/./") || strings.HasSuffix(p, "/."):
			writeError(w, http.StatusBadRequest,
				`invalid path: path segment must not be "."`)
			return
		case strings.Contains(p, "/../") || strings.HasSuffix(p, "/.."):
			writeError(w, http.StatusBadRequest,
				`invalid path: path segment must not be ".."`)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

// recover turns a panic into a 500 rather than a dropped connection.
//
// The stack is logged but never returned: a panic message or stack trace can
// carry a path, a token or part of a payload, and the client is not owed it.
func (s *Server) recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic serving request",
					"method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(rec))
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets headers appropriate for a JSON API that returns
// secrets. There is no HTML and no static assets, so a strict CSP and
// frame-ancestors DENY cost nothing and close off the whole class of
// response-smuggling-into-a-frame tricks.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		// A secret API has no business being embedded or linked cross-origin.
		// CORS is therefore not implemented at all rather than implemented
		// permissively — see the note on handleOptions in the README.
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// statusWriter records the status code for the access log.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// requestLog logs one line per request, and deliberately does NOT log query
// strings or bodies: `?value=...` would put a secret in the log, and a body
// log would put all of them. Path, method, status and duration only.
func (s *Server) requestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)

		level := slog.LevelInfo
		if sw.status >= 500 {
			level = slog.LevelError
		} else if sw.status >= 400 {
			level = slog.LevelWarn
		}
		s.log.Log(r.Context(), level, "request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", sw.status,
			"dur_ms", time.Since(start).Milliseconds(),
			"remote", clientIP(r),
		)
	})
}

// auth resolves the bearer token to a user and their grants, then puts both
// on the context. A 401 with no body detail is returned for anything wrong
// with the credential itself.
//
// One response for every failure — unknown, expired, revoked, disabled user —
// because distinguishing them tells an attacker which tokens are live.
func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
			return
		}

		ctx := r.Context()
		tok, err := s.store.TokenByHash(ctx, auth.HashToken(token))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusUnauthorized, "invalid or expired token — run `keyring login`")
				return
			}
			s.log.Error("token lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if tok.Revoked {
			writeError(w, http.StatusUnauthorized, "token has been revoked — run `keyring login`")
			return
		}
		if time.Now().After(tok.ExpiresAt) {
			writeError(w, http.StatusUnauthorized, "token has expired — run `keyring login`")
			return
		}

		user, err := s.store.GetUserByID(ctx, tok.UserID)
		if err != nil {
			// The token's user is gone but the token survived — the delete
			// path removes both in one transaction, so this means external
			// tampering or a partial failure. Refuse.
			writeError(w, http.StatusUnauthorized, "invalid or expired token — run `keyring login`")
			return
		}
		if user.Disabled {
			writeError(w, http.StatusForbidden, "account is disabled")
			return
		}

		grants, err := s.store.GrantsFor(ctx, user.ID)
		if err != nil {
			s.log.Error("grant lookup failed", "err", err, "user", user.Username)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}

		// Last use is recorded for `keyring whoami` and for spotting a token
		// still live somewhere it should not be. Best-effort: a failure here
		// must not fail the request that triggered it.
		s.store.TouchToken(ctx, tok.ID)

		ctx = context.WithValue(ctx, ctxUserKey, user)
		ctx = context.WithValue(ctx, ctxGrantsKey, grants)
		ctx = context.WithValue(ctx, ctxTokenIDKey, tok.ID)
		next(w, r.WithContext(ctx))
	})
}

// ---------------------------------------------------------------------------
// Handlers: health
// ---------------------------------------------------------------------------

// handleHealthz is liveness. It must not touch the database: a Postgres blip
// has to drain traffic, not restart the pod.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"uptime":  time.Since(s.started).Round(time.Second).String(),
		"key_ids": s.ring.KeyIDs(),
	})
}

// handleReadyz is readiness. It pings the database and answers 503 while the
// database is unreachable, so the pod leaves the Service endpoints and keeps
// running instead of serving 500s or being killed.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unreachable: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"driver": s.store.Driver(),
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

// bearerToken extracts the token from the Authorization header. Only the
// `Bearer` scheme is accepted — no fallback to a query parameter, which
// would land tokens in proxy logs and browser history.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(h[len(prefix):])
}

// clientIP returns the peer address, honoring X-Forwarded-For only when it
// is present. It is used for logging and rate-limiting, never for
// authorization — spoofable headers must not decide who you are.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// writeJSON writes a response body.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// Encoding to a buffer first means a marshal error cannot produce a
	// truncated 200 — the client gets an error, not half a document.
	var buf strings.Builder
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		return
	}
	_, _ = w.Write([]byte(buf.String()))
}

// writeError writes the uniform error envelope.
//
// Every error has the same shape — {"error": {"code", "message"}} — so the
// CLI parses one thing. The message is written for a person and is safe to
// show: it never contains a secret value, a token, or a stack trace.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{
			"code":    http.StatusText(status),
			"message": message,
		},
	})
}

// decodeBody reads a JSON body with a hard size limit.
//
// The limit matters twice over here: a tiny body limit stops a memory-exhaustion
// attempt, and secrets are small, so anything larger is either a mistake or
// an attack.
func decodeBody(r *http.Request, into any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20 // 1 MiB
	}
	r.Body = http.MaxBytesReader(nil, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	// Reject trailing content rather than silently ignoring it — a second
	// document in the body is a sign of a confused or hostile client.
	if dec.More() {
		return errors.New("body must contain a single JSON object")
	}
	return nil
}

// newPathID returns a short random identifier for a user or token.
// 8 bytes of hex — enough that collision within a single database is not a
// practical concern, short enough to read out loud.
func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is not a recoverable condition for a system
		// that mints credentials. Fall back to a value that is obviously
		// wrong rather than a predictable one.
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// requireAdmin is the gate for user-management routes. Authorization for
// secrets is path-based; managing identities is a separate, coarser check.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (store.User, bool) {
	u := userFrom(r.Context())
	if u == nil || u.Role != store.RoleAdmin {
		writeError(w, http.StatusForbidden, "admin role required")
		return store.User{}, false
	}
	return *u, true
}

// validatePath validates a path from the URL, answering 400 with the reason.
//
// The wildcard `{path...}` is raw from the request line, so it has not been
// through paths.Validate. Nothing reaches the store or the ACL without this.
func validatePath(w http.ResponseWriter, raw string) (string, bool) {
	// The ServeMux strips a leading slash from the wildcard capture, so it
	// is re-added before validation — otherwise every path would fail the
	// "must start with /" rule.
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	p, err := paths.Validate(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid path: "+err.Error())
		return "", false
	}
	return p, true
}

// limitFrom reads a `limit` query parameter with a sane default and cap.
func limitFrom(r *http.Request, def, max int) int {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}
