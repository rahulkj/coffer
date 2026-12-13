package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/crypto"
	"github.com/rahulkj/coffer/internal/docs"
	"github.com/rahulkj/coffer/internal/metrics"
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
	// Version is stamped into build_info metrics and logs. Empty means "dev".
	Version string
	// TrustedProxies names the peers whose X-Forwarded-For header is honored
	// for audit attribution and login rate-limiting. Zero value trusts none.
	TrustedProxies TrustedProxies
	// MetricsToken authorizes GET /metrics independently of a user session.
	// When empty, only an admin session can read metrics. When set, both the
	// token and an admin session are accepted.
	MetricsToken string
	// LoginAttemptsPerMinute bounds login attempts from one client address.
	// Zero uses the default (10).
	LoginAttemptsPerMinute int
	// DisablePersonalNamespace turns off the automatic read/write grant on
	// /users/<username> that every non-admin otherwise receives.
	DisablePersonalNamespace bool
	// DisableNamespaces turns off namespace membership enforcement. The
	// namespace still exists as the first path segment and the CLI still
	// scopes to it; what is switched off is the server refusing a
	// non-member. This is the rollback for the membership gate, not a
	// second way to spell the old behaviour — grants still decide.
	DisableNamespaces bool
	// DisableNeverTokens refuses API tokens with no expiry. The default
	// (false) allows them, per the operator's choice that a DB-backed,
	// revocable, namespace-scoped forever token is acceptable for CI;
	// setting it makes "forever" a 400 the operator has opted into
	// refusing. Login sessions are never affected either way.
	DisableNeverTokens bool
	// TokenMaxTTL caps a finite API token lifetime. Zero is no cap.
	TokenMaxTTL time.Duration
	// DynamicPGURL is an admin connection string for issuing ephemeral
	// Postgres roles (dynamic credentials). Empty disables the feature.
	DynamicPGURL string
	// LeaseMaxTTL caps any lease (static TTL secrets and dynamic creds).
	// Zero uses the 1-year default in leaseMaxTTL.
	LeaseMaxTTL time.Duration
	// AuditWebhookURL, when set, receives every audit entry as JSON via
	// best-effort async POST (SIEM streaming). Empty disables it.
	AuditWebhookURL string
}

// Server is the HTTP API.
type Server struct {
	cfg            Config
	store          *store.Store
	ring           *crypto.Ring
	log            *slog.Logger
	mux            *http.ServeMux
	started        time.Time
	metrics        *metrics.Metrics
	trustedProxies TrustedProxies
	loginLimiter   *loginLimiter
	tokenToucher   *tokenToucher // sdg:ignore — struct field, not a credential value
	auditWebhookCh chan store.AuditEntry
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
	s := &Server{
		cfg:            cfg,
		store:          st,
		ring:           ring,
		log:            log,
		mux:            http.NewServeMux(),
		started:        time.Now(),
		metrics:        metrics.New(cfg.Version),
		trustedProxies: cfg.TrustedProxies,
		loginLimiter:   newLoginLimiter(cfg.LoginAttemptsPerMinute, time.Minute),
		tokenToucher:   newTokenToucher(time.Minute),
	}
	if n, err := st.CountNeverExpiringTokens(context.Background()); err == nil {
		s.metrics.SetNeverExpiringTokens(n)
	}
	if cfg.AuditWebhookURL != "" {
		s.auditWebhookCh = make(chan store.AuditEntry, 1024)
		go s.auditWebhookWorker(cfg.AuditWebhookURL, s.auditWebhookCh)
	}

	// Unauthenticated: health and login. Everything else goes through s.auth.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	// Embedded API reference. Unauthenticated: it contains no secrets and is
	// the documentation a new client needs before it can even log in.
	s.mux.HandleFunc("GET /docs", s.handleDocs)
	// Metrics are operational data, not secret material, but they still name
	// routes and volumes. They are admin-only unless a scrape token is set.
	s.mux.HandleFunc("GET /metrics", s.metricsGate(s.handleMetrics))
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)

	// Authenticated routes. `s.auth` wraps each so the identity is resolved
	// once per request and stored on the context.
	s.mux.Handle("POST /api/v1/auth/logout", s.auth(s.handleLogout))
	s.mux.Handle("GET /api/v1/auth/me", s.auth(s.handleMe))

	// Named API tokens. Creation and revocation require a session token
	// (enforced in the handlers, which can see the presented token's
	// kind); listing one's own is allowed with any token.
	s.mux.Handle("POST /api/v1/auth/tokens", s.auth(s.handleCreateToken))
	s.mux.Handle("GET /api/v1/auth/tokens", s.auth(s.handleListTokens))
	s.mux.Handle("GET /api/v1/auth/tokens/{id}", s.auth(s.handleGetToken))
	s.mux.Handle("DELETE /api/v1/auth/tokens/{id}", s.auth(s.handleRevokeToken))

	// Namespaces: the first-segment tenants. Registration and deletion are
	// global-admin; membership management is namespace-admin. The secret
	// routes stay where they are — a namespace is in the path, not beside
	// it, so there is exactly one canonical route per secret.
	s.mux.Handle("GET /api/v1/namespaces", s.auth(s.handleListNamespaces))
	s.mux.Handle("POST /api/v1/namespaces", s.auth(s.handleCreateNamespace))
	s.mux.Handle("GET /api/v1/namespaces/{ns}", s.auth(s.handleGetNamespace))
	s.mux.Handle("PATCH /api/v1/namespaces/{ns}", s.auth(s.handlePatchNamespace))
	s.mux.Handle("DELETE /api/v1/namespaces/{ns}", s.auth(s.handleDeleteNamespace))
	s.mux.Handle("GET /api/v1/namespaces/{ns}/members", s.auth(s.handleListMembers))
	s.mux.Handle("POST /api/v1/namespaces/{ns}/members", s.auth(s.handleAddMember))
	s.mux.Handle("DELETE /api/v1/namespaces/{ns}/members/{user}", s.auth(s.handleRemoveMember))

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

	// Transit engine: encrypt/sign as a service; paths in bodies for the
	// verb endpoints (same shadowing reason as /secrets/generate).
	s.mux.Handle("POST /api/v1/transit/keys", s.auth(s.handleCreateTransitKey))
	s.mux.Handle("GET /api/v1/transit/keys", s.auth(s.handleListTransitKeys))
	s.mux.Handle("GET /api/v1/transit/keys/{path...}", s.auth(s.handleGetTransitKey))
	s.mux.Handle("DELETE /api/v1/transit/keys/{path...}", s.auth(s.handleDeleteTransitKey))
	s.mux.Handle("POST /api/v1/transit/encrypt", s.auth(s.handleTransitEncrypt))
	s.mux.Handle("POST /api/v1/transit/decrypt", s.auth(s.handleTransitDecrypt))
	s.mux.Handle("POST /api/v1/transit/sign", s.auth(s.handleTransitSign))
	s.mux.Handle("POST /api/v1/transit/verify", s.auth(s.handleTransitVerify))
	s.mux.Handle("POST /api/v1/transit/rotate", s.auth(s.handleTransitRotate))

	// Leases + dynamic credentials.
	s.mux.Handle("POST /api/v1/database/creds", s.auth(s.handleIssueDynamicCreds))
	s.mux.Handle("GET /api/v1/leases", s.auth(s.handleListLeases))
	s.mux.Handle("GET /api/v1/leases/{id}", s.auth(s.handleGetLease))
	s.mux.Handle("POST /api/v1/leases/{id}/renew", s.auth(s.handleRenewLease))
	s.mux.Handle("DELETE /api/v1/leases/{id}", s.auth(s.handleRevokeLease))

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
	return s.recover(s.securityHeaders(s.requestID(s.requestLog(s.pathGuard(s.mux)))))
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
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		// A secret API has no business being embedded or linked cross-origin.
		// CORS is therefore not implemented at all rather than implemented
		// permissively — see the note on handleOptions in the README.
		h.Set("Cache-Control", "no-store")
		// Browsers ignore HSTS on a plain-HTTP origin, so sending it costs
		// nothing locally and closes the downgrade window as soon as TLS is
		// terminated in front of the server (the normal deployment).
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// requestInfo is a per-request scratch pad shared between the logging
// middleware and the auth middleware. The actor is not known until auth runs,
// but the access log line is written by an outer handler, so a pointer in the
// context is the one value both can see.
type requestInfo struct {
	Actor string
}

// requestID assigns a correlation id to every request.
//
// An inbound X-Request-ID is accepted only if it is short and uses a
// log-safe alphabet; otherwise it is replaced. Echoing an arbitrary header
// into the log would let a caller inject newlines or fabricate another
// request's line.
func (s *Server) requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if !validRequestID(id) {
			id = newID()
		}
		w.Header().Set("X-Request-ID", id)
		ctx := context.WithValue(r.Context(), ctxRequestIDKey, id)
		ctx = context.WithValue(ctx, ctxRequestInfoKey, &requestInfo{})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func validRequestID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
		if !ok {
			return false
		}
	}
	return true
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
		s.metrics.RequestStarted()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		elapsed := time.Since(start)
		s.metrics.RequestFinished()

		route := r.Pattern
		if route == "" {
			route = "unmatched"
		}
		s.metrics.ObserveRequest(r.Method, route, sw.status, elapsed)

		level := slog.LevelInfo
		if sw.status >= 500 {
			level = slog.LevelError
		} else if sw.status >= 400 {
			level = slog.LevelWarn
		}
		attr := []any{
			"request_id", requestIDFrom(r.Context()),
			"method", r.Method,
			"path", r.URL.Path,
			"route", route,
			"status", sw.status,
			"dur_ms", elapsed.Milliseconds(),
			"remote", s.clientIP(r),
		}
		if info, _ := r.Context().Value(ctxRequestInfoKey).(*requestInfo); info != nil && info.Actor != "" {
			attr = append(attr, "user", info.Actor)
		}
		s.log.Log(r.Context(), level, "request", attr...)
	})
}

// auth resolves the bearer token to a user and their grants, then puts both
// on the context. A 401 with no body detail is returned for anything wrong
// with the credential itself.
//
// One response for every failure — unknown, expired, revoked, disabled user —
// because distinguishing them tells an attacker which tokens are live.
//
// The token, user and grants are fetched in one query (see
// store.AuthByTokenHash). This middleware runs on every authenticated request;
// three sequential round trips here used to dominate a request that otherwise
// did one read.
func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := bearerToken(r)
		if token == "" {
			writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
			return
		}

		ctx := r.Context()
		tok, user, grants, err := s.store.AuthByTokenHash(ctx, auth.HashToken(token))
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
		if !tok.NeverExpires && time.Now().After(tok.ExpiresAt) {
			writeError(w, http.StatusUnauthorized, "token has expired — run `keyring login`")
			return
		}
		if user.Disabled {
			writeError(w, http.StatusForbidden, "account is disabled")
			return
		}

		grants = s.effectiveGrants(user, grants)

		// Last use is recorded for `keyring whoami` and for spotting a token
		// still live somewhere it should not be. Best-effort: a failure here
		// must not fail the request that triggered it, and it is throttled to
		// one write per token per minute rather than one per request.
		if s.tokenToucher.shouldTouch(tok.ID) {
			s.store.TouchToken(ctx, tok.ID)
		}

		if info, _ := ctx.Value(ctxRequestInfoKey).(*requestInfo); info != nil {
			info.Actor = user.Username
		}

		ctx = context.WithValue(ctx, ctxUserKey, user)
		ctx = context.WithValue(ctx, ctxGrantsKey, grants)
		ctx = context.WithValue(ctx, ctxTokenIDKey, tok.ID)
		ctx = context.WithValue(ctx, ctxTokenKey, tok)
		// One memberships query per request (non-admins only; the gate
		// skips admins anyway) so namespaceGate answers from context
		// instead of querying per secret checked — a listing checks every
		// row. A failure here is not fatal: the gate falls back to its
		// per-check lookups.
		if !s.cfg.DisableNamespaces && user.Role != store.RoleAdmin {
			if memberships, err := s.store.MembershipsForUser(ctx, user.ID); err == nil {
				byNamespace := make(map[string]store.NamespaceMember, len(memberships))
				for _, m := range memberships {
					byNamespace[m.Namespace] = m
				}
				ctx = context.WithValue(ctx, ctxMembershipsKey, byNamespace)
			} else {
				s.log.Error("load namespace memberships failed", "err", err)
			}
		}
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
		// Advertising the wrap format lets clients/operators see PQ
		// posture without a login: every new wrap is ML-KEM-1024 hybrid.
		"pq_wrap": crypto.PQWrapFormat,
	})
}

// handleReadyz is readiness. It pings the database and answers 503 while the
// database is unreachable, so the pod leaves the Service endpoints and keeps
// running instead of serving 500s or being killed.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		// The driver error can contain a host, a username or a DSN fragment.
		// It belongs in the operator's log, not in an unauthenticated body.
		s.log.Error("readiness probe failed", "err", err)
		s.metrics.SetDatabaseReady(false)
		writeError(w, http.StatusServiceUnavailable, "database unreachable")
		return
	}
	s.metrics.SetDatabaseReady(true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"driver": s.store.Driver(),
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// handleDocs serves the embedded HTTP API reference.
func (s *Server) handleDocs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(docs.API))
}

// metricsGate authorizes /metrics.
//
// A scrape token is accepted when configured, so Prometheus does not need a
// user account. An admin session is accepted too, which is what `keyring
// metrics` uses. Anyone else is refused: metrics name routes and volumes and
// are not public for the same reason the audit log is not.
func (s *Server) metricsGate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.MetricsToken != "" && tokenMatches(bearerToken(r), s.cfg.MetricsToken) {
			next(w, r)
			return
		}
		s.auth(func(w http.ResponseWriter, r *http.Request) {
			u := userFrom(r.Context())
			if u == nil || u.Role != store.RoleAdmin {
				writeError(w, http.StatusForbidden, "admin role required")
				return
			}
			next(w, r)
		}).ServeHTTP(w, r)
	}
}

// tokenMatches compares two secrets without an early-exit timing signal. The
// values are hashed first so a length difference is not observable either.
func tokenMatches(provided, want string) bool {
	if provided == "" || want == "" {
		return false
	}
	a := sha256.Sum256([]byte(provided))
	b := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.metrics.WritePrometheus(w); err != nil {
		// The response is already underway; log rather than try to replace it.
		s.log.Debug("metrics write failed", "err", err)
	}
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

// writeJSON writes a response body.
//
// The body is encoded into a buffer before the status line is written, so a
// marshal failure can still become a 500. Writing the header first (as an
// obvious implementation does) turns that failure into an empty 200, which
// tells the client a request succeeded when it produced nothing.
func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"Internal Server Error","message":"internal error"}}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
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
	// An API token is a service credential. Even an administrator's API
	// token may not manage users, grants, namespaces or tokens: a leaked
	// CI token must not become a persistence mechanism, and the fix
	// (log in with a password) is cheap for the human it happens to.
	if tok := tokenFrom(r.Context()); tok.IsAPI() {
		writeError(w, http.StatusForbidden,
			"a named API token cannot administer Coffer — authenticate with a password session (`keyring login`) for this")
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
