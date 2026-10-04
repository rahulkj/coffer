package server

import (
	"strings"
	"testing"

	"github.com/rahulkj/coffer/internal/store"
)

func admin() *store.User { return &store.User{Username: "root", Role: store.RoleAdmin} }
func user() *store.User  { return &store.User{Username: "bob", Role: store.RoleUser} }
func disabled() *store.User {
	return &store.User{Username: "bob", Role: store.RoleUser, Disabled: true}
}

// The implication rules are the design, not an implementation detail: a write
// grant must cover read and delete, a read grant must not cover write.
func TestAuthorizeGrantImplications(t *testing.T) {
	// Longest-prefix-first, which is the order the store returns and the
	// order authorize requires — equal-length prefixes may tie in any order.
	grants := []store.Grant{
		{Prefix: "/w-only", CanWrite: true},
		{Prefix: "/ro", CanRead: true},
		{Prefix: "/rw", CanRead: true, CanWrite: true},
	}

	cases := []struct {
		path   string
		action Action
		want   bool
	}{
		// Read-only grant: reads yes, writes no, deletes no.
		{"/ro/x", ActionRead, true},
		{"/ro/x", ActionWrite, false},
		{"/ro/x", ActionDelete, false},

		// Read-write grant: everything.
		{"/rw/x", ActionRead, true},
		{"/rw/x", ActionWrite, true},
		{"/rw/x", ActionDelete, true},

		// Write-only grant implies read — you cannot coherently change a
		// secret you are forbidden to see.
		{"/w-only/x", ActionRead, true},
		{"/w-only/x", ActionWrite, true},
		{"/w-only/x", ActionDelete, true},

		// Outside every grant.
		{"/other/x", ActionRead, false},
		{"/other/x", ActionWrite, false},
	}
	for _, tc := range cases {
		got := authorize(user(), grants, tc.action, tc.path)
		if got.Allowed != tc.want {
			t.Errorf("authorize(bob, %s %s) = %v (%s), want %v",
				tc.action, tc.path, got.Allowed, got.Reason, tc.want)
		}
	}
}

func TestAuthorizeAdminBypassesGrants(t *testing.T) {
	// An admin with no grants at all must still reach everything. The
	// reason must say "admin role" so a log line explains the bypass rather
	// than looking like a grant match.
	for _, action := range []Action{ActionRead, ActionWrite, ActionDelete} {
		got := authorize(admin(), nil, action, "/anything/at/all")
		if !got.Allowed {
			t.Errorf("admin %s denied: %s", action, got.Reason)
		}
		if got.Reason != "admin role" {
			t.Errorf("reason = %q, want it to name the admin bypass", got.Reason)
		}
	}
}

func TestAuthorizeRefusesDisabledAndAnonymous(t *testing.T) {
	if got := authorize(disabled(), []store.Grant{{Prefix: "/", CanRead: true, CanWrite: true}}, ActionRead, "/a"); got.Allowed {
		t.Error("disabled user was allowed")
	}
	if got := authorize(nil, nil, ActionRead, "/a"); got.Allowed {
		t.Error("anonymous was allowed")
	}
}

// Matching is segment-aware. The whole reason paths.Match exists rather than
// strings.HasPrefix is that a grant on /team-a must not reach /team-ab.
func TestAuthorizeIsSegmentAware(t *testing.T) {
	grants := []store.Grant{{Prefix: "/team-a", CanRead: true, CanWrite: true}}

	if got := authorize(user(), grants, ActionRead, "/team-ab/secrets"); got.Allowed {
		t.Errorf("/team-ab reached through a /team-a grant: %s", got.Reason)
	}
	if got := authorize(user(), grants, ActionRead, "/team-a/service"); !got.Allowed {
		t.Errorf("/team-a/service denied by its own grant: %s", got.Reason)
	}
	if got := authorize(user(), grants, ActionRead, "/team-a"); !got.Allowed {
		t.Errorf("the granted prefix itself denied: %s", got.Reason)
	}
}

// The refusal must name the user, the action, the path and the grants that
// exist. "permission denied" at 3am costs an operator another ten minutes.
func TestDenialReasonIsActionable(t *testing.T) {
	grants := []store.Grant{{Prefix: "/services", CanRead: true}}
	got := authorize(user(), grants, ActionWrite, "/services/api/db/password")

	if got.Allowed {
		t.Fatal("read-only grant allowed a write")
	}
	for _, want := range []string{"bob", "write", "/services/api/db/password", "/services"} {
		if !strings.Contains(got.Reason, want) {
			t.Errorf("reason %q does not mention %q", got.Reason, want)
		}
	}
}

// A user with no grants gets told that specifically — the message differs
// from "grants exist but do not cover this path", because the fix is
// different: create a grant vs extend one.
func TestDenialReasonDistinguishesNoGrants(t *testing.T) {
	got := authorize(user(), nil, ActionRead, "/a/b")
	if got.Allowed {
		t.Fatal("user with no grants was allowed")
	}
	if !strings.Contains(got.Reason, "no path grants") {
		t.Errorf("reason = %q, want it to say there are no grants at all", got.Reason)
	}
}

// The most specific matching grant wins. Longest-prefix-first ordering is
// what makes a narrow grant on a deep path override a broad one above it.
func TestMostSpecificGrantWins(t *testing.T) {
	grants := []store.Grant{
		{Prefix: "/", CanRead: true},                 // broad: read everything
		{Prefix: "/services/api/db", CanRead: false}, // narrow: read denied here
	}

	// The narrow read-denied grant must win on its own path. Note that
	// grants are sorted longest-first by the store; simulate that ordering
	// here since authorization depends on it.
	sorted := []store.Grant{grants[1], grants[0]}
	if got := authorize(user(), sorted, ActionRead, "/services/api/db/password"); got.Allowed {
		t.Errorf("narrow read-denied grant lost to the broad one: %s", got.Reason)
	}
	if got := authorize(user(), sorted, ActionRead, "/services/api/other"); !got.Allowed {
		t.Errorf("broad read grant not applied outside the narrow prefix: %s", got.Reason)
	}
}

func TestListablePrefixes(t *testing.T) {
	// Admin sees everything.
	if got := listablePrefixes(admin(), nil); len(got) != 1 || got[0] != "/" {
		t.Errorf("admin listable = %v, want [/]", got)
	}

	// A user sees only the prefixes they can read. Write-only grants are
	// excluded: listing reveals existence, which is a read.
	grants := []store.Grant{
		{Prefix: "/team-a", CanRead: true},
		{Prefix: "/team-b", CanWrite: true},
		{Prefix: "/team-c", CanRead: true, CanWrite: true},
		{Prefix: "/team-d"}, // no permissions at all
	}
	got := listablePrefixes(user(), grants)
	want := []string{"/team-a", "/team-c"}
	if len(got) != len(want) {
		t.Fatalf("listable = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("listable[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	if listablePrefixes(nil, grants) != nil {
		t.Error("anonymous should list nothing")
	}
	if got := listablePrefixes(user(), nil); len(got) != 0 {
		t.Errorf("user with no grants listable = %v, want none", got)
	}
}
