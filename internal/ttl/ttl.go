// Package ttl parses the human durations token lifetimes are given in.
//
// Go's time.ParseDuration stops at hours ("720h"), which is a fine wire
// format and a poor human one: nobody computes 8760h for a year. This
// package adds d (24h), w (7d) and y (365d) so a lifetime can be asked for
// the way it is meant — 24h, 7d, 52w, 1y, 5y — and understands the words
// for "no expiry" so the default can be stated rather than encoded.
//
// A year is exactly 365 days here, on purpose. Calendar years vary (leap
// days), and an expiry computed "this time next year" would make the stored
// value depend on when it was read. A fixed duration is reproducible: the
// same input always names the same deadline, which is what a CLI flag and
// its documentation need to agree about.
package ttl

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Never is the sentinel duration for "no expiry". It is not a duration a
// token can meaningfully live for; callers check never() before using the
// value as one.
const Never = time.Duration(-1)

// IsNever reports whether s names "no expiry": never, unlimited, none,
// forever, or a bare 0.
func IsNever(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "never", "unlimited", "none", "forever", "0":
		return true
	}
	return false
}

// Parse resolves a human duration to a time.Duration, or Never when s names
// no expiry.
//
// Units: ns, us, µs, ms, s, m, h (as in time.ParseDuration), plus d, w and y
// added by this package. Compound values are accepted ("1y30d", "720h").
// Zero and negative finite durations are refused: a token that is already
// expired is never what the caller meant, and accepting it would mint a
// credential that fails on first use with a confusing 401 instead of a
// clear error here.
func Parse(s string) (time.Duration, error) {
	raw := strings.TrimSpace(s)
	if raw == "" {
		return 0, errors.New("empty duration")
	}
	if IsNever(raw) {
		return Never, nil
	}
	if strings.HasPrefix(raw, "-") {
		return 0, fmt.Errorf("duration %q must not be negative", s)
	}

	// Rewrite the long units time.ParseDuration does not know, longest
	// first so "ms" is not mistaken for "m" followed by "s".
	var b strings.Builder
	for i := 0; i < len(raw); {
		c := raw[i]
		switch {
		case c >= '0' && c <= '9' || c == '.':
			b.WriteByte(c)
			i++
		case strings.HasPrefix(raw[i:], "ms"):
			b.WriteString("ms")
			i += 2
		case strings.HasPrefix(raw[i:], "us"):
			b.WriteString("us")
			i += 2
		case strings.HasPrefix(raw[i:], "µs"):
			b.WriteString("us")
			i += len("µs")
		case strings.HasPrefix(raw[i:], "ns"):
			b.WriteString("ns")
			i += 2
		case c == 'd':
			// Multiply the trailing number by 24 and re-emit it in hours:
			// scaling the number rather than emitting "24h" after it is
			// what keeps "1.5d" at 36h instead of 1.5h24h.
			scaled, err := scaleTrailing(b.String(), 24)
			if err != nil {
				return 0, fmt.Errorf("invalid duration %q: %v", s, err)
			}
			b.Reset()
			b.WriteString(scaled)
			i++
		case c == 'w':
			scaled, err := scaleTrailing(b.String(), 7*24)
			if err != nil {
				return 0, fmt.Errorf("invalid duration %q: %v", s, err)
			}
			b.Reset()
			b.WriteString(scaled)
			i++
		case c == 'y':
			scaled, err := scaleTrailing(b.String(), 365*24)
			if err != nil {
				return 0, fmt.Errorf("invalid duration %q: %v", s, err)
			}
			b.Reset()
			b.WriteString(scaled)
			i++
		case c == 'h' || c == 'm' || c == 's':
			b.WriteByte(c)
			i++
		default:
			return 0, fmt.Errorf("invalid duration %q: unknown unit %q (want ns, us, ms, s, m, h, d, w or y)", s, string(c))
		}
	}
	d, err := time.ParseDuration(b.String())
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %v", s, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration %q must be positive (or never/unlimited for no expiry)", s)
	}
	return d, nil
}

// scaleTrailing multiplies the trailing decimal number in s by factor and
// re-emits it in hours, which is the unit the d/w/y rewriting above folds
// into. "720" scaled by 24 is "17280h"; "1.5" by 24 is "36h".
func scaleTrailing(s string, factor int) (string, error) {
	i := len(s)
	for i > 0 {
		c := s[i-1]
		if (c >= '0' && c <= '9') || c == '.' {
			i--
			continue
		}
		break
	}
	if i == len(s) {
		return "", errors.New("a unit with no number before it")
	}
	var n float64
	if _, err := fmt.Sscanf(s[i:], "%g", &n); err != nil {
		return "", fmt.Errorf("bad number %q", s[i:])
	}
	return s[:i] + fmt.Sprintf("%gh", n*float64(factor)), nil
}
