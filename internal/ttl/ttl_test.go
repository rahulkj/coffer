package ttl

import (
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
	}{
		{"1h", time.Hour},
		{"720h", 720 * time.Hour},
		{"24h", 24 * time.Hour},
		{"7d", 7 * 24 * time.Hour},
		{"52w", 52 * 7 * 24 * time.Hour},
		{"1y", 365 * 24 * time.Hour},
		{"5y", 5 * 365 * 24 * time.Hour},
		{"1y30d", (365 + 30) * 24 * time.Hour},
		{"90m", 90 * time.Minute},
		{"1.5d", 36 * time.Hour},
		{"500ms", 500 * time.Millisecond},
	}
	for _, c := range cases {
		got, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("Parse(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestParseNever(t *testing.T) {
	for _, in := range []string{"never", "unlimited", "none", "forever", "0", "NEVER", " Unlimited "} {
		got, err := Parse(in)
		if err != nil {
			t.Errorf("Parse(%q): %v", in, err)
		}
		if got != Never {
			t.Errorf("Parse(%q) = %v, want Never", in, got)
		}
		if !IsNever(in) {
			t.Errorf("IsNever(%q) = false", in)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{"", "-1h", "0h", "0.0d", "abc", "1x", "d", "1d2"} {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %v, want error", in, got)
		}
	}
}
