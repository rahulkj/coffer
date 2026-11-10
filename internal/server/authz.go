// Package server is the HTTP API: routing, authentication, authorization and
// the handlers themselves.
//
// The layering is strict and worth stating, because getting it wrong is how
// secrets APIs leak:
//
//	internal/crypto   knows plaintext
//	internal/store    sees ciphertext only, never plaintext
//	internal/server   is the ONLY package that holds both at once
//
// Handlers decrypt into a response and nothing else. No plaintext is logged,
// put in an error string, or written to a shared struct that outlives the
// request.
package server

import (
	"context"
	"sort"
	"strings"

	"github.com/rahulkj/coffer/internal/paths"
	"github.com/rahulkj/coffer/internal/store"
)

// Action is what a caller wants to do to a path. Read and write are distinct
// because the two are granted separately — a CI runner that deploys a config
// reads secrets it must never be able to change, and a human rotating a
// credential needs write without needing to read every value underneath.
type Action string

const (
	// ActionRead covers GET and list.
	ActionRead Action = "read"
	// ActionWrite covers PUT (create and update).
	ActionWrite Action = "write"
	// ActionDelete is distinct from write in the API surface so the audit log
	// can tell "rotated a value" from "removed it" — not because it is
	// separately grantable. See authorize: a grant that can rewrite a value
	// can already destroy it.
	ActionDelete Action = "delete"
)

// Access is the result of an authorization check.
type Access struct {
	Allowed bool
	// Reason is a sentence written for a person — it is returned to the
	// caller in the 403 body. "permission denied" tells an operator nothing;
	// "user bob has no write grant covering /services/api/db" tells them
	// exactly which grant to add.
	Reason string
}

// authorize reports whether a grant set covers an action on a path.
//
// # The rule: the most specific grant covering the path decides
//
// Grants are evaluated longest-prefix-first (GrantsFor returns them in that
// order) and the FIRST one whose prefix matches the path is authoritative —
// whether it allows or refuses. There is no fall-through to a broader grant
// after a narrow one declines.
//
// This is what makes a carve-out possible at all. An admin grants `/` read
// to everyone and then adds `/internal/secrets` with read unset: under
// fall-through semantics that second grant would be inert, because the broad
// one would still answer. Under most-specific-decides it means what it looks
// like — this subtree is read-only *here*, and the broader grant does not
// reach back in.
//
// It also means ordering is load-bearing rather than cosmetic, which is why
// the store sorts by `LENGTH(prefix) DESC` and why this function refuses to
// authorize at all if the order is wrong. Guessing an order would be a
// silent security hole.
//
// # The implication rules within one grant
//
//	read    allowed by CanRead  OR CanWrite
//	write   allowed by CanWrite
//	delete  allowed by CanWrite
//
// Write implies read: being allowed to change a secret without being able to
// see it is not a coherent permission, and forcing two grants for one
// operation is the ceremony that makes people paste a root grant everywhere
// instead. Delete is not separately grantable — a grant that can rewrite a
// value can already destroy it, so a separate delete bit would be a control
// that reads as security and is not.
func authorize(user *store.User, grants []store.Grant, action Action, path string) Access {
	if user == nil {
		return Access{Allowed: false, Reason: "not authenticated"}
	}
	if user.Disabled {
		return Access{Allowed: false, Reason: "account is disabled"}
	}
	if user.Role == store.RoleAdmin {
		return Access{Allowed: true, Reason: "admin role"}
	}

	// Authorization depends entirely on this ordering, so it is asserted
	// rather than assumed. An unordered set does not produce a wrong answer —
	// it produces an unpredictable one, which is worse.
	if !isLongestFirst(grants) {
		return Access{
			Allowed: false,
			Reason:  "grants for " + user.Username + " are not ordered longest-prefix-first; refusing to authorize rather than guess",
		}
	}

	for _, g := range grants {
		if !paths.Match(path, g.Prefix) {
			continue
		}
		// The first prefix covering the path is the answer, allow or deny.
		if allows(action, g) {
			return Access{Allowed: true, Reason: grantReason(action, g)}
		}
		return Access{
			Allowed: false,
			Reason: "grant on " + g.Prefix + " does not permit " + string(action) +
				" on " + path + " for user " + user.Username +
				" — it is the most specific grant covering that path",
		}
	}

	// Nothing matched: a coverage problem rather than a permission problem.
	// The fix is different (add a grant vs widen one), so the message is too.
	var have []string
	for _, g := range grants {
		have = append(have, g.Prefix)
	}
	if len(have) == 0 {
		return Access{
			Allowed: false,
			Reason:  "user " + user.Username + " has no path grants — ask an admin for a grant on " + path,
		}
	}
	// Naming the action matters as much as naming the path: "no grant
	// covers /team_b/token" leaves open whether reading or writing was
	// refused, and they call for different fixes.
	return Access{
		Allowed: false,
		Reason: "no grant covers " + string(action) + " of " + path + " for user " + user.Username +
			" (grants: " + strings.Join(have, ", ") + ")",
	}
}

// isLongestFirst checks the invariant authorize depends on: no entry may be
// shorter than the one before it. Equal lengths may tie.
func isLongestFirst(grants []store.Grant) bool {
	for i := 1; i < len(grants); i++ {
		if len(grants[i].Prefix) > len(grants[i-1].Prefix) {
			return false
		}
	}
	return true
}

// allows applies the implication rules above to one grant.
func allows(action Action, g store.Grant) bool {
	switch action {
	case ActionWrite, ActionDelete:
		return g.CanWrite
	default: // ActionRead
		return g.CanRead || g.CanWrite
	}
}

// grantReason names the grant that authorized the request, so an audit entry
// and a debug log can both say which grant was used rather than "allowed".
func grantReason(action Action, g store.Grant) string {
	if action != ActionRead && g.CanWrite {
		return "write grant on " + g.Prefix
	}
	if g.CanRead {
		return "read grant on " + g.Prefix
	}
	return "write grant on " + g.Prefix
}

// personalHome is the path a user owns without an explicit grant.
//
// It is additive to the grant model, not a replacement: an admin still grants
// shared prefixes, but every non-admin also gets read/write on their own
// namespace. A username is used verbatim when it is already a valid path
// segment; otherwise (usernames may contain -, @, + or :) the stable user id
// is used so every account still has a private home. The path is returned to
// the client in /auth/me and shown by `keyring whoami`.
func personalHome(u *store.User) string {
	if u == nil {
		return ""
	}
	if p, err := paths.Validate("/users/" + u.Username); err == nil {
		return p
	}
	if u.ID != "" {
		return "/users/" + u.ID
	}
	return ""
}

// homeFor is personalHome honoring the server's opt-out. It is what the
// session endpoints report; effectiveGrants uses the same switch.
func (s *Server) homeFor(u *store.User) string {
	if s.cfg.DisablePersonalNamespace {
		return ""
	}
	return personalHome(u)
}

// effectiveGrants merges the stored grants with the implicit personal-home
// grant. Explicit grants stay first on an equal-length tie, so an admin who
// deliberately configured /users/<name> still decides what it means.
//
// The result is sorted longest-first, which is the invariant authorize
// depends on.
func (s *Server) effectiveGrants(u *store.User, explicit []store.Grant) []store.Grant {
	if u == nil || u.Role == store.RoleAdmin || s.cfg.DisablePersonalNamespace {
		return explicit
	}
	home := personalHome(u)
	if home == "" {
		return explicit
	}
	for _, g := range explicit {
		if g.Prefix == home {
			// Already configured explicitly; do not add a second, equal
			// grant that could shadow the admin's read/write choice.
			return explicit
		}
	}
	out := make([]store.Grant, 0, len(explicit)+1)
	out = append(out, explicit...)
	out = append(out, store.Grant{
		UserID:   u.ID,
		Prefix:   home,
		CanRead:  true,
		CanWrite: true,
	})
	sort.SliceStable(out, func(i, j int) bool {
		return len(out[i].Prefix) > len(out[j].Prefix)
	})
	return out
}

// listTargets returns the prefixes a listing should query.
//
// For a non-admin each readable grant is intersected with the requested
// prefix: the narrower of the two is the target. That is also what makes a
// non-recursive listing of `/team_a/prod` query that subtree rather than the
// grant root and then filter a tree that never contained it.
//
// Nested targets are collapsed when recursive, because the broader query
// already covers the narrower one. For a non-recursive listing they stay
// separate: a query for direct children of `/a` does not include the direct
// children of `/a/b`.
func listTargets(user *store.User, grants []store.Grant, requested string, recursive bool) []string {
	if user == nil {
		return nil
	}
	if user.Role == store.RoleAdmin {
		return []string{requested}
	}

	seen := make(map[string]bool, len(grants))
	var out []string
	for _, g := range grants {
		if !g.CanRead {
			continue
		}
		var target string
		switch {
		case paths.Match(requested, g.Prefix):
			// The request is inside the grant, so it is the narrower one.
			target = requested
		case paths.Match(g.Prefix, requested):
			// The grant is inside the request, so it is the narrower one.
			target = g.Prefix
		default:
			continue
		}
		if seen[target] {
			continue
		}
		seen[target] = true
		out = append(out, target)
	}
	if recursive {
		out = collapseNested(out)
	}
	return out
}

// collapseNested removes a prefix covered by another prefix in the set.
func collapseNested(prefixes []string) []string {
	out := make([]string, 0, len(prefixes))
	for i, p := range prefixes {
		nested := false
		for j, other := range prefixes {
			if i == j {
				continue
			}
			if paths.Match(p, other) {
				nested = true
				break
			}
		}
		if !nested {
			out = append(out, p)
		}
	}
	return out
}

// contextKey is the unexported key type for context values, so no other
// package can collide with or forge an identity.
type contextKey int

const (
	ctxUserKey contextKey = iota
	ctxGrantsKey
	ctxTokenIDKey
	ctxRequestIDKey
	ctxRequestInfoKey
)

// userFrom extracts the authenticated user, or nil.
func userFrom(ctx context.Context) *store.User {
	u, _ := ctx.Value(ctxUserKey).(*store.User)
	return u
}

// grantsFrom extracts the user's grants (nil for none).
func grantsFrom(ctx context.Context) []store.Grant {
	g, _ := ctx.Value(ctxGrantsKey).([]store.Grant)
	return g
}

// tokenIDFrom extracts the bearer token's id, needed by logout to revoke the
// exact credential in use.
func tokenIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(ctxTokenIDKey).(string)
	return id
}

// requestIDFrom returns the correlation id assigned by requestID.
func requestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(ctxRequestIDKey).(string)
	return id
}
