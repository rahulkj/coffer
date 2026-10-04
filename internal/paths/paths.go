// Package paths validates and matches the hierarchical addresses secrets are
// stored under, like `/services/api/db/password`.
//
// Validation is deliberately strict and deliberately *rejects* rather than
// repairs. The obvious convenience — collapsing `//`, stripping a trailing
// slash, resolving `.` and `..` — would make the string a user typed and the
// string the ACL is checked against two different things. An ACL that reads
// `/services/api` must not be bypassable by writing `/services//api`, and a
// silent normalization is exactly how that happens.
package paths

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxPathLength bounds a path so a hostile one cannot blow up the index,
	// the audit log or a `keyring ls` listing.
	MaxPathLength = 512
	// MaxSegments bounds the nesting depth for the same reason.
	MaxSegments = 32
	// MaxSegmentLength bounds a single segment.
	MaxSegmentLength = 128
)

var (
	ErrEmpty        = errors.New("path is empty")
	ErrNoLeading    = errors.New("path must start with /")
	ErrTrailing     = errors.New("path must not end with /")
	ErrDoubleSlash  = errors.New("path must not contain //")
	ErrDotSegment   = errors.New(`path segment must not be "." or ".."`)
	ErrBadChar      = errors.New("path contains a character that is not allowed")
	ErrTooLong      = fmt.Errorf("path is longer than %d characters", MaxPathLength)
	ErrTooDeep      = fmt.Errorf("path has more than %d segments", MaxSegments)
	ErrSegmentLong  = fmt.Errorf("path segment is longer than %d characters", MaxSegmentLength)
	ErrRootAsSecret = errors.New("the root / is a prefix, not a secret path")
)

// allowed reports whether a byte may appear inside a single path segment.
//
// The alphabet is ASCII letters, digits, and `. _ - @ + :`. Everything else —
// spaces, slashes, backslashes, control bytes, non-ASCII — is rejected rather
// than percent-encoded, because a path that needs escaping is a path that gets
// escaped differently by the next tool that touches it.
func allowed(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z':
		return true
	case b >= 'A' && b <= 'Z':
		return true
	case b >= '0' && b <= '9':
		return true
	case b == '.' || b == '_' || b == '-' || b == '@' || b == '+' || b == ':':
		return true
	}
	return false
}

// Validate checks a full secret path and returns it unchanged.
//
// It is a check, not a normalizer: the returned value is byte-for-byte what
// went in. Every string that reaches the database goes through this first.
func Validate(p string) (string, error) {
	if p == "" {
		return "", ErrEmpty
	}
	if len(p) > MaxPathLength {
		return "", ErrTooLong
	}
	if p[0] != '/' {
		return "", ErrNoLeading
	}
	if p == "/" {
		return "", ErrRootAsSecret
	}
	if strings.HasSuffix(p, "/") {
		return "", ErrTrailing
	}
	if strings.Contains(p, "//") {
		return "", ErrDoubleSlash
	}

	segments := strings.Split(p[1:], "/")
	if len(segments) > MaxSegments {
		return "", ErrTooDeep
	}
	for _, seg := range segments {
		if seg == "" {
			return "", ErrDoubleSlash
		}
		if seg == "." || seg == ".." {
			return "", ErrDotSegment
		}
		if len(seg) > MaxSegmentLength {
			return "", ErrSegmentLong
		}
		for i := 0; i < len(seg); i++ {
			if !allowed(seg[i]) {
				return "", fmt.Errorf("%w: %q", ErrBadChar, seg[i])
			}
		}
	}
	return p, nil
}

// ValidatePrefix checks a grant prefix. Unlike a secret path it may be the
// root `/` (meaning "everything") and it may end in `/`, which is stripped so
// that matching never has to think about two spellings of the same prefix.
func ValidatePrefix(p string) (string, error) {
	if p == "" {
		return "", ErrEmpty
	}
	if len(p) > MaxPathLength {
		return "", ErrTooLong
	}
	if p[0] != '/' {
		return "", ErrNoLeading
	}
	if p == "/" {
		return "/", nil
	}
	// A trailing slash is the one thing Normalize would strip, and for a
	// prefix it is unambiguous: `/services/api/` and `/services/api` denote
	// the same subtree.
	p = strings.TrimSuffix(p, "/")
	if strings.Contains(p, "//") {
		return "", ErrDoubleSlash
	}
	// Re-run the full path rules on the trimmed form.
	if _, err := Validate(p); err != nil {
		return "", err
	}
	return p, nil
}

// Match reports whether path sits inside the subtree rooted at prefix.
//
// Matching is segment-aware: the prefix `/services/api` matches
// `/services/api` itself and everything under it, but must not match
// `/services/apix` — which plain `strings.HasPrefix` gets wrong, and which
// would hand a grant for one service's configuration to its neighbour.
// The root prefix `/` matches everything.
func Match(path, prefix string) bool {
	if prefix == "/" {
		return true
	}
	if path == prefix {
		return true
	}
	return strings.HasPrefix(path, prefix+"/")
}

// Parent returns the path of the containing "directory", or "/" for a
// top-level secret. Used to render `keyring ls` and to walk up for grant
// checks.
func Parent(p string) string {
	i := strings.LastIndex(p, "/")
	if i <= 0 {
		return "/"
	}
	return p[:i]
}

// Depth returns the number of segments in a validated path.
func Depth(p string) int {
	return strings.Count(strings.Trim(p, "/"), "/") + 1
}
