package server

import (
	"sync"
	"time"
)

// tokenToucher rate-limits last_used_at updates.
//
// Every authenticated request used to write `tokens.last_used_at`, which on
// Postgres is a committed UPDATE and on SQLite contends with the single
// writer — for a column whose only consumers are `keyring whoami` and a human
// investigating a live token. A minute of lag is invisible to both, and this
// removes a write from almost every request.
type tokenToucher struct {
	interval time.Duration
	now      func() time.Time

	mu   sync.Mutex
	last map[string]time.Time
}

func newTokenToucher(interval time.Duration) *tokenToucher {
	if interval <= 0 {
		interval = time.Minute
	}
	return &tokenToucher{
		interval: interval,
		now:      time.Now,
		last:     make(map[string]time.Time),
	}
}

// shouldTouch reports whether this token is due another last_used_at write.
// It records the touch when it returns true, so concurrent requests for the
// same token coalesce to one write per interval.
func (t *tokenToucher) shouldTouch(tokenID string) bool {
	if t == nil || tokenID == "" {
		return true
	}
	now := t.now()

	t.mu.Lock()
	defer t.mu.Unlock()

	if last, ok := t.last[tokenID]; ok && now.Sub(last) < t.interval {
		return false
	}
	t.last[tokenID] = now

	// Bound the map: a long-lived process sees token ids come and go. Entries
	// older than ten intervals are no longer useful for throttling. If a
	// burst of distinct live tokens still exceeds the cap (a 1M-user fleet
	// can ping that many distinct tokens inside ten minutes), evict
	// arbitrarily until bounded — the cost is one extra last_used_at write
	// for an evicted token, never correctness. Mirrors loginLimiter.
	const maxTracked = 4096
	if len(t.last) > maxTracked {
		for id, at := range t.last {
			if now.Sub(at) > 10*t.interval {
				delete(t.last, id)
			}
		}
		for id := range t.last {
			if len(t.last) <= maxTracked {
				break
			}
			delete(t.last, id)
		}
	}
	return true
}
