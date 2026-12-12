package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/store"
)

// ---------------------------------------------------------------------------
// Namespaces
//
// A namespace is a named tenant over the first path segment: registration,
// described membership, and an enabled flag. It deliberately adds no new
// secret routes — paths already begin with the namespace, so a secret's
// canonical address is unchanged and there is still exactly one route per
// secret. What the registry adds is the membership ceiling in
// namespaceGate and a name an operator can point at, disable, or delete.
// ---------------------------------------------------------------------------

type namespaceResponse struct {
	Name        string                  `json:"name"`
	Description string                  `json:"description,omitempty"`
	Disabled    bool                    `json:"disabled"`
	CreatedAt   time.Time               `json:"created_at"`
	UpdatedAt   time.Time               `json:"updated_at"`
	CreatedBy   string                  `json:"created_by,omitempty"`
	MemberRole  string                  `json:"member_role,omitempty"`
	SecretCount int                     `json:"secret_count"`
	Members     []store.NamespaceMember `json:"members,omitempty"`
}

func (s *Server) namespaceResponseOf(ctx context.Context, u *store.User, ns *store.Namespace, withMembers bool) namespaceResponse {
	out := namespaceResponse{
		Name: ns.Name, Description: ns.Description, Disabled: ns.Disabled,
		CreatedAt: ns.CreatedAt, UpdatedAt: ns.UpdatedAt, CreatedBy: ns.CreatedBy,
	}
	isMember := u != nil && u.Role == store.RoleAdmin
	if u != nil && u.Role != store.RoleAdmin {
		if m, err := s.store.MemberFor(ctx, ns.Name, u.ID); err == nil {
			out.MemberRole = m.Role
			isMember = true
		}
	}
	if u != nil && u.Role == store.RoleAdmin {
		out.MemberRole = store.NamespaceRoleAdmin
	}
	if isMember {
		if n, err := s.store.NamespaceSecretCount(ctx, ns.Name); err == nil {
			out.SecretCount = n
		}
		if withMembers {
			if members, err := s.store.ListMembers(ctx, ns.Name); err == nil {
				out.Members = members
			}
		}
	}
	return out
}

// isNamespaceAdmin reports whether u may administer ns: a global admin, or
// a member holding the namespace-admin role. API tokens never administer
// (requireAdmin's rule, applied here too because namespace-admin is not
// only for global admins).
func (s *Server) isNamespaceAdmin(ctx context.Context, u *store.User, nsName string) bool {
	if u == nil || tokenFrom(ctx).IsAPI() {
		return false
	}
	if u.Role == store.RoleAdmin {
		return true
	}
	m, err := s.store.MemberFor(ctx, nsName, u.ID)
	return err == nil && m.Role == store.NamespaceRoleAdmin
}

func validNamespaceName(w http.ResponseWriter, raw string) (string, bool) {
	name, err := paths.ValidateNamespace(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid namespace: "+err.Error())
		return "", false
	}
	return name, true
}

// handleListNamespaces lists every registered namespace with the caller's
// membership in it. Any authenticated user may list: the names are already
// visible in grants, and a client needs the list to offer a current
// namespace. Counts and members stay member-only.
func (s *Server) handleListNamespaces(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	list, err := s.store.ListNamespaces(r.Context())
	if err != nil {
		s.log.Error("list namespaces failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]namespaceResponse, 0, len(list))
	for i := range list {
		out = append(out, s.namespaceResponseOf(r.Context(), u, &list[i], false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"namespaces": out, "count": len(out)})
}

type createNamespaceRequest struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// handleCreateNamespace registers a namespace. Global-admin only: creating
// a tenant is an operator act, and the creator becomes its first
// administrator, with a matching /<ns>:read,write grant so secret access
// works through the existing grant path from the first write.
func (s *Server) handleCreateNamespace(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req createNamespaceRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name, ok := validNamespaceName(w, req.Name)
	if !ok {
		return
	}
	ns := &store.Namespace{Name: name, Description: strings.TrimSpace(req.Description), CreatedBy: admin.Username}
	if err := s.store.CreateNamespace(r.Context(), ns); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "namespace \""+name+"\" already exists")
			return
		}
		s.log.Error("create namespace failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Grants that predate the namespace (a legacy subtree now being
	// registered) become memberships, so registering it cannot lock out
	// access those grants already describe.
	s.syncGrantsForNamespace(r.Context(), name)
	if err := s.store.UpsertMember(r.Context(), name, admin.ID, store.NamespaceRoleAdmin); err != nil {
		s.log.Error("add creator to namespace failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// The creator's grant set gains /<ns>:read,write. Replacing it whole is
	// the store's contract, so fetch, merge, replace.
	if grants, err := s.store.GrantsFor(r.Context(), admin.ID); err == nil {
		merged := make([]store.Grant, 0, len(grants)+1)
		for _, g := range grants {
			if g.Prefix != "/"+name {
				merged = append(merged, g)
			}
		}
		merged = append(merged, store.Grant{UserID: admin.ID, Prefix: "/" + name, CanRead: true, CanWrite: true})
		_ = s.store.ReplaceGrants(r.Context(), admin.ID, merged)
	}

	s.auditSecret(r.Context(), "namespace.create", admin, "/"+name, s.clientIP(r), "allow")
	got, _ := s.store.GetNamespace(r.Context(), name)
	writeJSON(w, http.StatusCreated, s.namespaceResponseOf(r.Context(), &admin, got, true))
}

// handleGetNamespace returns one namespace. Members and global admins see
// members and counts; anyone else gets the bare record with no count, or a
// 403 if the namespace is registered — listing already names them, so
// existence is not the secret here, membership is.
func (s *Server) handleGetNamespace(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	name, ok := validNamespaceName(w, r.PathValue("ns"))
	if !ok {
		return
	}
	ns, err := s.store.GetNamespace(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no namespace named \""+name+"\"")
			return
		}
		s.log.Error("get namespace failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if u == nil {
		writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
		return
	}
	if !s.isNamespaceAdmin(r.Context(), u, name) && !s.isMember(r.Context(), u, name) {
		writeError(w, http.StatusForbidden, "user "+u.Username+" is not a member of namespace \""+name+"\"")
		return
	}
	writeJSON(w, http.StatusOK, s.namespaceResponseOf(r.Context(), u, ns, true))
}

type patchNamespaceRequest struct {
	Description *string `json:"description,omitempty"`
	Disabled    *bool   `json:"disabled,omitempty"`
}

// handlePatchNamespace updates description/disabled. Namespace-admin or
// global admin.
func (s *Server) handlePatchNamespace(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	name, ok := validNamespaceName(w, r.PathValue("ns"))
	if !ok {
		return
	}
	if u == nil || !s.isNamespaceAdmin(r.Context(), u, name) {
		writeError(w, http.StatusForbidden, "namespace admin role required")
		return
	}
	var req patchNamespaceRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ns, err := s.store.GetNamespace(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no namespace named \""+name+"\"")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	desc, disabled := ns.Description, ns.Disabled
	if req.Description != nil {
		desc = strings.TrimSpace(*req.Description)
	}
	if req.Disabled != nil {
		disabled = *req.Disabled
	}
	if err := s.store.UpdateNamespace(r.Context(), name, desc, disabled); err != nil {
		s.log.Error("patch namespace failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "namespace.update", *u, "/"+name, s.clientIP(r), "allow")
	got, _ := s.store.GetNamespace(r.Context(), name)
	writeJSON(w, http.StatusOK, s.namespaceResponseOf(r.Context(), u, got, true))
}

// handleDeleteNamespace removes a namespace. Global-admin only. A
// non-empty namespace refuses without ?purge=true: deleting a tenant and
// its secrets in one call is the kind of mistake that is discovered at
// restore time, so it has to be spelled.
func (s *Server) handleDeleteNamespace(w http.ResponseWriter, r *http.Request) {
	admin, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	name, ok := validNamespaceName(w, r.PathValue("ns"))
	if !ok {
		return
	}
	if _, err := s.store.GetNamespace(r.Context(), name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no namespace named \""+name+"\"")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	count, err := s.store.NamespaceSecretCount(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	purge := r.URL.Query().Get("purge") == "true"
	if count > 0 && !purge {
		writeError(w, http.StatusConflict,
			"namespace \""+name+"\" holds "+strconv.Itoa(count)+" secret(s) — delete them first, or pass ?purge=true to delete the namespace and every secret in it")
		return
	}
	if purge && count > 0 {
		if _, err := s.store.DeleteNamespaceSecrets(r.Context(), name); err != nil {
			s.log.Error("purge namespace failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	if err := s.store.DeleteNamespace(r.Context(), name); err != nil {
		s.log.Error("delete namespace failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "namespace.delete", admin, "/"+name, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": name, "purged_secrets": count})
}

// handleListMembers returns a namespace's members. Members and global
// admins may see them; the list names who can reach a tenant.
func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	name, ok := validNamespaceName(w, r.PathValue("ns"))
	if !ok {
		return
	}
	if _, err := s.store.GetNamespace(r.Context(), name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no namespace named \""+name+"\"")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if u == nil {
		writeError(w, http.StatusUnauthorized, "missing bearer token — run `keyring login`")
		return
	}
	if u.Role != store.RoleAdmin && !s.isNamespaceAdmin(r.Context(), u, name) && !s.isMember(r.Context(), u, name) {
		writeError(w, http.StatusForbidden, "user "+u.Username+" is not a member of namespace \""+name+"\"")
		return
	}
	members, err := s.store.ListMembers(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if members == nil {
		members = []store.NamespaceMember{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members, "count": len(members)})
}

func (s *Server) isMember(ctx context.Context, u *store.User, ns string) bool {
	if u == nil {
		return false
	}
	_, err := s.store.MemberFor(ctx, ns, u.ID)
	return err == nil
}

type addMemberRequest struct {
	User string `json:"user"`
	Role string `json:"role"`
}

// handleAddMember adds or re-roles a member. Namespace-admin or global
// admin. Membership alone opens nothing — the member still needs grants —
// so adding someone here is safe to do before their grants, and the CLI
// pairs the two steps explicitly.
func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	name, ok := validNamespaceName(w, r.PathValue("ns"))
	if !ok {
		return
	}
	if u == nil || !s.isNamespaceAdmin(r.Context(), u, name) {
		writeError(w, http.StatusForbidden, "namespace admin role required")
		return
	}
	if _, err := s.store.GetNamespace(r.Context(), name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no namespace named \""+name+"\"")
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	var req addMemberRequest
	if err := decodeBody(r, &req, 4<<10); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	role := req.Role
	if role == "" {
		role = store.NamespaceRoleReader
	}
	switch role {
	case store.NamespaceRoleAdmin, store.NamespaceRoleWriter, store.NamespaceRoleReader:
	default:
		writeError(w, http.StatusBadRequest, "role must be admin, writer or reader")
		return
	}
	target, err := s.store.GetUserByUsername(r.Context(), req.User)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no user named "+req.User)
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Grant follows membership at the namespace root, at the membership's
	// own level: a writer member who holds no grant under /<ns> would be
	// a member of a namespace they cannot touch, which reads as access
	// and is not. Merging (never narrowing an existing broader grant)
	// keeps the two records telling the same story.
	grants, err := s.store.GrantsFor(r.Context(), target.ID)
	if err == nil {
		prefix := "/" + name
		wantRead, wantWrite := true, role != store.NamespaceRoleReader
		merged := make([]store.Grant, 0, len(grants)+1)
		found := false
		for _, g := range grants {
			if g.Prefix == prefix {
				found = true
				g.CanRead = g.CanRead || wantRead
				g.CanWrite = g.CanWrite || wantWrite
			}
			merged = append(merged, g)
		}
		if !found {
			merged = append(merged, store.Grant{UserID: target.ID, Prefix: prefix, CanRead: wantRead, CanWrite: wantWrite})
		}
		sortGrantsLongestFirst(merged)
		_ = s.store.ReplaceGrants(r.Context(), target.ID, merged)
	}
	if err := s.store.UpsertMember(r.Context(), name, target.ID, role); err != nil {
		s.log.Error("add namespace member failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "namespace.member.add", *u, "/"+name, s.clientIP(r), "allow")
	m, _ := s.store.MemberFor(r.Context(), name, target.ID)
	writeJSON(w, http.StatusOK, m)
}

// sortGrantsLongestFirst keeps the invariant authorize depends on when a
// grant set is assembled outside normalizeGrants.
func sortGrantsLongestFirst(grants []store.Grant) {
	sort.SliceStable(grants, func(i, j int) bool {
		if len(grants[i].Prefix) != len(grants[j].Prefix) {
			return len(grants[i].Prefix) > len(grants[j].Prefix)
		}
		return grants[i].Prefix < grants[j].Prefix
	})
}

// handleRemoveMember removes a membership. The last namespace admin
// cannot be removed — a namespace with nobody able to administer it is
// the tenant version of the last-admin guard. Grants are left alone:
// removing membership already cuts access at the gate, and a grant
// removed in the same breath would be two changes to undo by hand.
func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r.Context())
	name, ok := validNamespaceName(w, r.PathValue("ns"))
	if !ok {
		return
	}
	if u == nil || !s.isNamespaceAdmin(r.Context(), u, name) {
		writeError(w, http.StatusForbidden, "namespace admin role required")
		return
	}
	targetName := r.PathValue("user")
	target, err := s.store.GetUserByUsername(r.Context(), targetName)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "no user named "+targetName)
			return
		}
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	member, err := s.store.MemberFor(r.Context(), name, target.ID)
	if err != nil {
		writeError(w, http.StatusNotFound, targetName+" is not a member of \""+name+"\"")
		return
	}
	if member.Role == store.NamespaceRoleAdmin {
		members, _ := s.store.ListMembers(r.Context(), name)
		admins := 0
		for _, m := range members {
			if m.Role == store.NamespaceRoleAdmin {
				admins++
			}
		}
		if admins <= 1 {
			writeError(w, http.StatusConflict,
				targetName+" is the last admin of namespace \""+name+"\" — promote another member first")
			return
		}
	}
	if err := s.store.DeleteMember(r.Context(), name, target.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditSecret(r.Context(), "namespace.member.remove", *u, "/"+name, s.clientIP(r), "allow")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": targetName, "namespace": name})
}
