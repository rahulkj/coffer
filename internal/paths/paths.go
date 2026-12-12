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
	ErrReservedNS   = errors.New(`"users" is reserved for personal homes and cannot be a namespace`)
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
// The alphabet is ASCII letters, ASCII digits, `.` and `_`. Nothing else.
//
// The set was narrowed from `. _ - @ + :` because every character outside it
// bought something for one tool and cost something for another:
//
//   - `:` was the worst of them. A grant is written `<prefix>:<modes>`, so a
//     colon inside a prefix made `/a:b:read` parse as the prefix `/a` with
//     the nonsense mode `b:read`. The grant syntax was ambiguous by
//     construction and the alphabet is what resolves it.
//   - `-`, `@` and `+` are punctuation that means something different in a
//     different context every time: a flag, an `@` in a TOML table header, a
//     `+` in a query string that some tools decode to a space. A path
//     segment is an unquoted token in a shell, a YAML key and a URL path
//     component, and the shortest alphabet all three agree on is the one to
//     require.
//   - Spaces, slashes, backslashes, control bytes and non-ASCII were always
//     refused, because a path that needs percent-encoding is a path the next
//     tool encodes differently.
//
// `.` survives because a secret whose name ends in a file extension is a
// real and common thing — `/services/tls/tls.crt` — and refusing the dot
// would push those to `tlscrt`, which is less readable and no safer. `_`
// survives as the one character allowed to join words in a segment, since a
// slash already separates hierarchy and a multi-word segment needs some way
// to say so.
func allowed(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z':
		return true
	case b >= 'A' && b <= 'Z':
		return true
	case b >= '0' && b <= '9':
		return true
	case b == '.' || b == '_':
		return true
	}
	return false
}

// AllowedByte is allowed, exported for the one other caller that needs the
// same answer: the CLI, which has to refuse a bad path before it becomes a
// request.
//
// Exported rather than left as a second switch inside internal/cli on
// purpose. A client with its own opinion of the alphabet is a client that
// eventually disagrees with the server — accepting a path the server refuses,
// which costs a round trip and an error message about a character the user
// was just told was fine. Sharing the predicate cannot drift; a copy can.
func AllowedByte(b byte) bool { return allowed(b) }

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
				// The whole segment and the whole alphabet, not just the
				// offending byte: the question someone asks is "so what
				// CAN I write", and a lone %q for '-' does not answer it.
				return "", fmt.Errorf("%w: %q in segment %q — a segment may contain "+
					"ASCII letters, digits, %s and %s", ErrBadChar, seg[i], seg, ".", "_")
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

// NamespaceOf returns the first segment of a path — the namespace a secret
// belongs to when namespaces are modelled as the first segment (see
// ValidateNamespace). It returns "" for the root and for a path with no
// segments. The input is assumed validated; this is a derivation, not a
// check.
func NamespaceOf(p string) string {
	p = strings.TrimPrefix(p, "/")
	if i := strings.Index(p, "/"); i >= 0 {
		return p[:i]
	}
	return p
}

// ValidateNamespace checks a namespace name: exactly one path segment, by
// the same alphabet and bounds as any other segment, and never the reserved
// "users" (which is where personal homes live, and which must never be
// creatable as a shared namespace a membership could widen).
//
// A namespace is deliberately flat — one segment, not a prefix — so that
// "which namespace owns this path" always has exactly one answer. Nested
// teams belong *inside* a namespace as ordinary paths (/prod/team_a/…),
// where prefix grants already carve them up.
func ValidateNamespace(name string) (string, error) {
	if name == "" {
		return "", ErrEmpty
	}
	if strings.Contains(name, "/") {
		return "", fmt.Errorf("namespace %q must be a single name, not a path", name)
	}
	if name == "users" {
		return "", ErrReservedNS
	}
	if _, err := Validate("/" + name); err != nil {
		return "", err
	}
	return name, nil
}

// JoinNamespace returns the canonical path for a relative path inside a
// namespace: "/"+namespace+"/"+rel. rel is a path in the same spelling a
// caller types without a namespace — no leading slash — and the result is
// validated as a whole, so a rel that would escape ("..", "//") is refused
// rather than resolved.
func JoinNamespace(namespace, rel string) (string, error) {
	ns, err := ValidateNamespace(namespace)
	if err != nil {
		return "", err
	}
	rel = strings.TrimPrefix(rel, "/")
	return Validate("/" + ns + "/" + rel)
}
