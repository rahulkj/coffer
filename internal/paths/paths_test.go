package paths

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateAcceptsNormalPaths(t *testing.T) {
	good := []string{
		"/password",
		"/services/api/db/password",
		"/a/b/c/d/e",
		"/team_name/service_name/v1.2.3",
		"/certs/tls_primary.pem",
		"/a.b/c_d",
		"/" + strings.Repeat("x", MaxSegmentLength),
	}
	for _, p := range good {
		got, err := Validate(p)
		if err != nil {
			t.Errorf("Validate(%q) = %v, want nil", p, err)
			continue
		}
		// Validate must be a check, not a rewrite. If it ever starts
		// returning a different string, the ACL checked and the path stored
		// could diverge — which is the whole reason it does not normalize.
		if got != p {
			t.Errorf("Validate(%q) = %q — must return the input unchanged", p, got)
		}
	}
}

// The alphabet is letters, digits, `.` and `_`. The characters this project
// used to allow and no longer does are pinned here as rejections, because an
// alphabet that only ever grows gets a relaxed by an edit that nobody meant
// as a relaxation — and because each of these four had a concrete reason to go
// (see allowed).
func TestValidateRejectsRetiredCharacters(t *testing.T) {
	retired := map[string]string{
		"hyphen":        "/team-a",
		"at sign":       "/user@example.com",
		"plus":          "/a.b/c+d",
		"colon":         "/certs/tls:primary",
		"hyphen mid":    "/services/api/db-password",
		"hyphen alone":  "/-",
		"at alone":      "/@",
		"plus alone":    "/+",
		"colon at root": "/:read",
	}
	for name, p := range retired {
		t.Run(name, func(t *testing.T) {
			if _, err := Validate(p); !errors.Is(err, ErrBadChar) {
				t.Errorf("Validate(%q) = %v, want ErrBadChar — %q is not in the segment alphabet", p, err, p)
			}
		})
	}
}

// The narrow alphabet exists partly to make the grant syntax unambiguous: a
// grant is `<prefix>:<modes>`, so a colon inside a prefix would give
// `/a:b:read` two readings. With `:` refused in a segment, exactly one parse
// survives.
func TestColonInASegmentCannotBeConfusedWithGrantSyntax(t *testing.T) {
	if _, err := Validate("/a:b"); err == nil {
		t.Error(`Validate("/a:b") was accepted — /a:b:read would then parse as two different grants`)
	}
}

func TestValidateRejects(t *testing.T) {
	long := "/" + strings.Repeat("x", MaxSegmentLength+1)
	deep := "/" + strings.Repeat("a/", MaxSegments+1) + "b"
	tooLong := "/" + strings.Repeat("a", MaxPathLength+1)

	cases := []struct {
		name, path string
		want       error
	}{
		{"empty", "", ErrEmpty},
		{"root is not a secret", "/", ErrRootAsSecret},
		{"no leading slash", "services/api", ErrNoLeading},
		{"trailing slash", "/services/api/", ErrTrailing},
		{"double slash", "/services//api", ErrDoubleSlash},
		{"double slash with trailing", "/a//", ErrTrailing}, // trailing is checked first; either refusal is correct
		{"dot segment", "/services/./api", ErrDotSegment},
		{"dotdot segment", "/services/../api", ErrDotSegment},
		{"dotdot no slash guard", "/..", ErrDotSegment},
		{"space", "/my secret", ErrBadChar},
		{"newline", "/a\nb", ErrBadChar},
		{"backslash", `/a\b`, ErrBadChar},
		{"percent", "/a%2Fb", ErrBadChar},
		{"star", "/a*", ErrBadChar},
		{"non-ascii", "/café", ErrBadChar},
		{"nul", "/a\x00b", ErrBadChar},
		{"segment too long", long, ErrSegmentLong},
		{"too deep", deep, ErrTooDeep},
		{"path too long", tooLong, ErrTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Validate(tc.path)
			if !errors.Is(err, tc.want) {
				t.Errorf("Validate(%q) = %v, want %v", tc.path, err, tc.want)
			}
		})
	}
}

// The rejection cases that matter most are the ones that could widen a
// grant. Each of these, if accepted and then normalized, would let a path
// that reads as one thing be checked against an ACL as another.
func TestValidationDoesNotNormalize(t *testing.T) {
	hostile := []string{
		"/services//api",
		"/services/../api",
		"/services/./api",
		"/services/api/",
		"services/api",
	}
	for _, p := range hostile {
		if got, err := Validate(p); err == nil {
			t.Errorf("Validate(%q) accepted and returned %q — normalization would let a rewritten path pass an ACL written for the original", p, got)
		}
	}
}

func TestValidatePrefix(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"/", "/", false},                  // root prefix means everything
		{"/services", "/services", false},  // already clean
		{"/services/", "/services", false}, // trailing slash stripped
		{"/services//", "", true},
		{"services", "", true},
		{"", "", true},
		{"/a/../b", "", true},
	}
	for _, tc := range cases {
		got, err := ValidatePrefix(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ValidatePrefix(%q) = %q, want an error", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ValidatePrefix(%q) = %v, want %q", tc.in, err, tc.want)
			continue
		}
		if got != tc.want {
			t.Errorf("ValidatePrefix(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		path, prefix string
		want         bool
	}{
		{"/services/api", "/services/api", true},
		{"/services/api/db", "/services/api", true},
		{"/services/api/deep/nested", "/services/api", true},
		{"/services", "/services/api", false},
		{"/services/apix", "/services/api", false},
		{"/services/apix/db", "/services/api", false},
		{"/other", "/services", false},

		// The prefix-string case, spelled out because it is the one that
		// hands one service's secrets to its neighbour: plain
		// strings.HasPrefix("/services/apix", "/services/api") is true.
		{"/services/apix/y", "/services/api", false},

		{"/anything/at/all", "/", true},
		{"/", "/", true},
	}
	for _, tc := range cases {
		got := Match(tc.path, tc.prefix)
		if got != tc.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tc.path, tc.prefix, got, tc.want)
		}
	}
}

// A prefix grant must never match a sibling that merely shares characters.
func TestMatchIsSegmentAware(t *testing.T) {
	grant := "/team_a"
	siblings := []string{
		"/team_ab",
		"/team_ab/c",
		"/team_aX",
		"/team_a_old",
	}
	for _, s := range siblings {
		if Match(s, grant) {
			t.Errorf("Match(%q, %q) = true — a grant on %q must not reach a sibling", s, grant, grant)
		}
	}
	if !Match("/team_a/service", grant) {
		t.Error("Match(/team_a/service, /team_a) = false — a grant must reach its own subtree")
	}
}

func TestParent(t *testing.T) {
	cases := map[string]string{
		"/a":              "/",
		"/a/b":            "/a",
		"/a/b/c":          "/a/b",
		"/services/api/x": "/services/api",
	}
	for in, want := range cases {
		if got := Parent(in); got != want {
			t.Errorf("Parent(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDepth(t *testing.T) {
	cases := map[string]int{
		"/a":     1,
		"/a/b":   2,
		"/a/b/c": 3,
	}
	for in, want := range cases {
		if got := Depth(in); got != want {
			t.Errorf("Depth(%q) = %d, want %d", in, got, want)
		}
	}
}

// The bounds are not decorative: an unbounded path is a way to inflate the
// index and the audit log with one request.
func TestBoundsAreEnforcedNotJustDocumented(t *testing.T) {
	if _, err := Validate("/" + strings.Repeat("x", MaxSegmentLength)); err != nil {
		t.Errorf("a segment at exactly the limit was rejected: %v", err)
	}
	if _, err := Validate("/" + strings.Repeat("x", MaxSegmentLength+1)); err == nil {
		t.Error("a segment one byte over the limit was accepted")
	}
	if _, err := Validate(strings.Repeat("/a", MaxSegments)); err != nil {
		t.Errorf("a path at exactly the depth limit was rejected: %v", err)
	}
	if _, err := Validate(strings.Repeat("/a", MaxSegments+1)); err == nil {
		t.Error("a path one level deeper than the limit was accepted")
	}
}
