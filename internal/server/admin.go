package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/auth"
	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// User management
//
// Every handler here is admin-gated by requireAdmin, checked before the body
// is read so a non-admin cannot use a large body to make the server work.
// ---------------------------------------------------------------------------

type userResponse struct {
	ID        string        `json:"id"`
	Username  string        `json:"username"`
	Role      store.Role    `json:"role"`
	Disabled  bool          `json:"disabled"`
	Grants    []store.Grant `json:"grants,omitempty"`
	CreatedAt time.Time     `json:"created_at"`
	UpdatedAt time.Time     `json:"updated_at"`
}

type createUserRequest struct {
	Username string `json:"username"`
	// Password is required on create. There is deliberately no
	// "server generates one" mode in the API — that path is the bootstrap
	// admin at boot, where the password is printed once to the operator's
	// terminal. An API that generates passwords has to return them, and a
	// response body is a worse place for a new credential than a log the
	// operator is watching.
	Password string      `json:"password"`
	Role     store.Role  `json:"role"`
	Grants   []grantSpec `json:"grants"`
}

// grantSpec is the wire form of a grant. Prefix is validated with
// ValidatePrefix, which strips a trailing slash and rejects anything that is
// not a path — so an admin cannot accidentally grant "/services/" and
// "/services" as two different entries that behave identically.
type grantSpec struct {
	Prefix   string `json:"prefix"`
	CanRead  bool   `json:"can_read"`
	CanWrite bool   `json:"can_write"`
}

type patchUserRequest struct {
	Password *string      `json:"password,omitempty"`
	Role     *store.Role  `json:"role,omitempty"`
	Disabled *bool        `json:"disabled,omitempty"`
	Grants   *[]grantSpec `json:"grants,omitempty"`
}

// handleListUsers returns every user and their grants. Admin-only.
//
// Password hashes are excluded by the store.User `json:"-"` tag, so they
// cannot leak even if a handler forgets to project the struct — the type
// does the work, not the discipline of whoever writes the next handler.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		s.log.Error("list users failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	grants, err := s.store.AllGrants(r.Context())
	if err != nil {
		s.log.Error("list grants failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	byUser := map[string][]store.Grant{}
	for _, g := range grants {
		byUser[g.UserID] = append(byUser[g.UserID], g)
	}

	out := make([]userResponse, 0, len(users))
	for _, u := range users {
		out = append(out, userResponse{
			ID: u.ID, Username: u.Username, Role: u.Role, Disabled: u.Disabled,
			Grants: byUser[u.ID], CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "count": len(out)})
}

// handleCreateUser creates an account and its initial grants.
//
// The last-admin guard is the important part: deleting or demoting the only
// admin locks everyone out of user management permanently, and the bootstrap
// password only works when zero users exist. Refusing is recoverable;
// succeeding is not.
func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req createUserRequest
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	username, err := validateUsername(req.Username)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := auth.CheckPasswordStrength(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	role := req.Role
	if role == "" {
		role = store.RoleUser
	}
	if role != store.RoleAdmin && role != store.RoleUser {
		writeError(w, http.StatusBadRequest, "role must be \"admin\" or \"user\"")
		return
	}

	grants, err := normalizeGrants(req.Grants)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	u := &store.User{
		ID:           newID(),
		Username:     username,
		PasswordHash: hash,
		Role:         role,
	}
	if err := s.store.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		s.log.Error("create user failed", "err", err, "username", username)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.store.ReplaceGrants(r.Context(), u.ID, grants); err != nil {
		// Roll the user back rather than leaving an account with no grants
		// — a user who cannot reach anything is a support ticket, and one
		// who appears configured but is not is worse.
		_ = s.store.DeleteUser(r.Context(), u.ID)
		s.log.Error("apply grants failed", "err", err, "username", username)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Memberships follow grants: a namespace a grant touches is a
	// namespace the user is a member of, so granting access never leaves
	// the membership gate to refuse a user the grants just admitted.
	if err := s.syncMemberships(r.Context(), u, grants); err != nil {
		_ = s.store.DeleteUser(r.Context(), u.ID)
		s.log.Error("sync namespace memberships failed", "err", err, "username", username)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	s.audit(r.Context(), "user.create", admin.Username, s.clientIP(r), "allow")
	writeJSON(w, http.StatusCreated, userResponse{
		ID: u.ID, Username: u.Username, Role: u.Role, Grants: grants,
		CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	})
}

// handleGetUser returns one user with their grants.
func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	name := r.PathValue("name")
	u, err := s.store.GetUserByUsername(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no user named "+name)
			return
		}
		s.log.Error("get user failed", "err", err, "username", name)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	grants, err := s.store.GrantsFor(r.Context(), u.ID)
	if err != nil {
		s.log.Error("get grants failed", "err", err, "username", name)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, userResponse{
		ID: u.ID, Username: u.Username, Role: u.Role, Disabled: u.Disabled,
		Grants: grants, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	})
}

// handlePatchUser updates password, role, disabled flag, or grants — any
// subset, in one request.
//
// Two guards matter here and both exist because a mistake is unrecoverable:
//
//   - the last enabled admin cannot be demoted or disabled,
//   - and changing your own password revokes your own tokens, so the new
//     credential takes effect immediately rather than leaving old sessions
//     live against a password that no longer matches.
func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	var req patchUserRequest
	if err := decodeBody(r, &req, 64<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	target, err := s.store.GetUserByUsername(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no user named "+name)
			return
		}
		s.log.Error("get user failed", "err", err, "username", name)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Everything that would remove an admin from the eligible set is
	// checked up front, before any write, so a refused request changes
	// nothing at all.
	losingAdmin := false
	if req.Role != nil && *req.Role != store.RoleAdmin && target.Role == store.RoleAdmin {
		losingAdmin = true
	}
	if req.Disabled != nil && *req.Disabled && target.Role == store.RoleAdmin {
		losingAdmin = true
	}
	if losingAdmin {
		if last, err := s.lastEnabledAdmin(r.Context(), target.ID); err != nil {
			s.log.Error("count admins failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		} else if last {
			writeError(w, http.StatusConflict,
				target.Username+" is the last enabled admin — promote another admin first, "+
					"otherwise nobody can manage users again")
			return
		}
	}

	if req.Password != nil {
		if err := auth.CheckPasswordStrength(*req.Password); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := auth.HashPassword(*req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.store.SetPassword(r.Context(), target.ID, hash); err != nil {
			s.log.Error("set password failed", "err", err, "username", name)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		// A password change that leaves old tokens valid has not really
		// changed anything for someone who stole one.
		if err := s.store.RevokeUserTokens(r.Context(), target.ID); err != nil {
			s.log.Error("revoke tokens failed", "err", err, "username", name)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}

	if req.Role != nil {
		if *req.Role != store.RoleAdmin && *req.Role != store.RoleUser {
			writeError(w, http.StatusBadRequest, "role must be \"admin\" or \"user\"")
			return
		}
		if err := s.store.SetRole(r.Context(), target.ID, string(*req.Role)); err != nil {
			s.log.Error("set role failed", "err", err, "username", name)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}

	if req.Disabled != nil {
		if err := s.store.SetDisabled(r.Context(), target.ID, *req.Disabled); err != nil {
			s.log.Error("set disabled failed", "err", err, "username", name)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		// Disabling must also kill live sessions, or the account is only
		// nominally disabled.
		if *req.Disabled {
			if err := s.store.RevokeUserTokens(r.Context(), target.ID); err != nil {
				s.log.Error("revoke tokens failed", "err", err, "username", name)
				writeError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
	}

	if req.Grants != nil {
		grants, err := normalizeGrants(*req.Grants)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.store.ReplaceGrants(r.Context(), target.ID, grants); err != nil {
			s.log.Error("replace grants failed", "err", err, "username", name)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err := s.syncMemberships(r.Context(), target, grants); err != nil {
			s.log.Error("sync namespace memberships failed", "err", err, "username", name)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}

	s.audit(r.Context(), "user.update", admin.Username, s.clientIP(r), "allow")

	// Re-read so the response reflects what was actually stored.
	refreshed, err := s.store.GetUserByUsername(r.Context(), name)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	grants, err := s.store.GrantsFor(r.Context(), refreshed.ID)
	if err != nil {
		grants = nil
	}
	writeJSON(w, http.StatusOK, userResponse{
		ID: refreshed.ID, Username: refreshed.Username, Role: refreshed.Role,
		Disabled: refreshed.Disabled, Grants: grants,
		CreatedAt: refreshed.CreatedAt, UpdatedAt: refreshed.UpdatedAt,
	})
}

// handleDeleteUser removes an account, its grants and its tokens.
func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")

	target, err := s.store.GetUserByUsername(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no user named "+name)
			return
		}
		s.log.Error("get user failed", "err", err, "username", name)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	// Deleting the last enabled admin would leave the deployment with no
	// way to add anyone. The bootstrap password does not help — it only
	// applies when the users table is empty, which it will not be.
	if target.Role == store.RoleAdmin {
		last, err := s.lastEnabledAdmin(r.Context(), target.ID)
		if err != nil {
			s.log.Error("count admins failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if last {
			writeError(w, http.StatusConflict,
				target.Username+" is the last enabled admin — promote another admin first, "+
					"otherwise nobody can manage users again")
			return
		}
	}

	if err := s.store.DeleteUser(r.Context(), target.ID); err != nil {
		s.log.Error("delete user failed", "err", err, "username", name)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.audit(r.Context(), "user.delete", admin.Username, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": name})
}

// lastEnabledAdmin reports whether id is the only enabled admin.
//
// Excluding the target itself lets the guard be written once for all three
// cases — demote, disable, delete — since each asks "would this leave no
// enabled admin?" with the target already on its way out.
func (s *Server) lastEnabledAdmin(ctx context.Context, targetID string) (bool, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return false, err
	}
	n := 0
	for _, u := range users {
		if u.Role == store.RoleAdmin && !u.Disabled && u.ID != targetID {
			n++
		}
	}
	return n == 0, nil
}

// normalizeGrants validates and de-duplicates a grant set.
//
// De-duplication matters because prefixes are compared literally after
// ValidatePrefix strips a trailing slash: without it, {"prefix": "/a"} and
// {"prefix": "/a/"} would both be stored under "/a" and the second insert
// would either conflict or silently replace the first, depending on the
// driver. Collapsing them up front makes the result the same everywhere.
//
// Grants come back longest-prefix-first, which is the order authorize
// requires. The sort is here rather than in the store because this is the
// only place a grant set is assembled from user input; the store's ORDER BY
// is a backstop, not the contract.
func normalizeGrants(specs []grantSpec) ([]store.Grant, error) {
	seen := map[string]bool{}
	out := make([]store.Grant, 0, len(specs))
	for _, sp := range specs {
		prefix, err := paths.ValidatePrefix(sp.Prefix)
		if err != nil {
			return nil, errInvalidPrefix(sp.Prefix, err)
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		out = append(out, store.Grant{
			Prefix: prefix, CanRead: sp.CanRead, CanWrite: sp.CanWrite,
		})
	}
	// Longest first, ties broken lexically so the order is deterministic and
	// two identical sets always produce identical bytes.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && len(out[j].Prefix) > len(out[j-1].Prefix); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	for i := 1; i < len(out); i++ {
		if len(out[i].Prefix) == len(out[i-1].Prefix) && out[i].Prefix < out[i-1].Prefix {
			for j := i; j > 0 && out[j].Prefix < out[j-1].Prefix; j-- {
				out[j], out[j-1] = out[j-1], out[j]
			}
		}
	}
	return out, nil
}

// errInvalidPrefix formats a rejection so the bad value is named. An admin
// typo in a prefix should say which prefix, not just "invalid" — quoting it
// also makes an accidental trailing space visible, which is otherwise the
// most common cause of a grant that mysteriously does not match.
func errInvalidPrefix(prefix string, err error) error {
	return &badFieldError{field: "prefix " + strconv.Quote(prefix), err: err}
}

type badFieldError struct {
	field string
	err   error
}

func (e *badFieldError) Error() string {
	return "invalid " + e.field + ": " + e.err.Error()
}
func (e *badFieldError) Unwrap() error { return e.err }

// validateUsername applies the naming rules.
//
// The alphabet matches internal/paths — letters, digits, and `. _ - @ + :` —
// because usernames appear in audit entries and are often used as the start
// of a path. A username containing a slash would make `keyring` unable to
// tell a user from a namespace.
func validateUsername(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", &badFieldError{field: "username", err: errors.New("must not be empty")}
	}
	if len(name) > 64 {
		return "", &badFieldError{field: "username", err: errors.New("must be at most 64 characters")}
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		ok := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' || b == '@' || b == '+' || b == ':'
		if !ok {
			return "", &badFieldError{field: "username", err: errors.New("contains a character that is not allowed")}
		}
	}
	// A name that reads as a path segment would be ambiguous in the audit
	// log and in `keyring users`.
	if name == "." || name == ".." {
		return "", &badFieldError{field: "username", err: errors.New("must not be \".\" or \"..\"")}
	}
	return name, nil
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

// handleAudit returns recent audit entries. Admin-only.
//
// The log carries paths, actors, addresses and outcomes — never values. A
// read of a secret records that a read happened, not what was read.
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	q := r.URL.Query()
	for _, param := range []string{"since", "until"} {
		if v := q.Get(param); v != "" {
			if _, err := time.Parse(time.RFC3339, v); err != nil {
				writeError(w, http.StatusBadRequest, param+" must be an RFC3339 timestamp, got "+v)
				return
			}
		}
	}
	filter := store.AuditFilter{
		Actor:      q.Get("actor"),
		Action:     q.Get("action"),
		Outcome:    q.Get("outcome"),
		PathPrefix: q.Get("path"),
		Since:      q.Get("since"),
		Until:      q.Get("until"),
		Limit:      limitFrom(r, 100, 1000),
	}
	if v := q.Get("before"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "before must be a positive audit entry id")
			return
		}
		filter.BeforeID = id
	}
	entries, err := s.store.ListAuditFiltered(r.Context(), filter)
	if err != nil {
		s.log.Error("list audit failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if entries == nil {
		entries = []store.AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"count":   len(entries),
	})
}
