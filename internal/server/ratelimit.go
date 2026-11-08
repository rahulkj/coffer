package server

import (
	"sync"
	"time"
)

// loginLimiter is a fixed-window attempt counter keyed by client address.
//
// It lives in memory on purpose. Coffer has one process and no Redis; a
// shared limiter would add an availability dependency to the one path that
// must always work. The consequence is honest and documented: each replica
// counts independently, so N replicas allow N times the limit.
//
// The key is the address clientIP returned, which is only as trustworthy as
// the trusted-proxy configuration. That is why TrustedProxies defaults to
// trusting nobody.
type loginLimiter struct {
	mu      sync.Mutex
	buckets map[string]*loginBucket
	limit   int
	window  time.Duration
	now     func() time.Time
}

type loginBucket struct {
	count int
	reset time.Time
}

func newLoginLimiter(limit int, window time.Duration) *loginLimiter {
	if limit <= 0 {
		limit = 10
	}
	if window <= 0 {
		window = time.Minute
	}
	return &loginLimiter{
		buckets: make(map[string]*loginBucket),
		limit:   limit,
		window:  window,
		now:     time.Now,
	}
}

// allow records one attempt and reports whether it may proceed. When it may
// not, the returned duration is how long until the current window resets.
func (l *loginLimiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b := l.buckets[key]
	if b == nil || !now.Before(b.reset) {
		b = &loginBucket{reset: now.Add(l.window)}
		l.buckets[key] = b
	}
	if b.count >= l.limit {
		return false, b.reset.Sub(now)
	}
	b.count++

	// Bound the map even under a spoofed or rotating source. A real map of
	// live clients is tiny; this only matters when the key is not trustworthy
	// or an attacker is cycling addresses. Expired entries go first; if a
	// burst of distinct live keys still exceeds the cap, arbitrary entries
	// are evicted, which may allow one extra attempt but keeps memory bounded.
	const maxBuckets = 4096
	if len(l.buckets) > maxBuckets {
		for k, v := range l.buckets {
			if !now.Before(v.reset) {
				delete(l.buckets, k)
			}
		}
		for k := range l.buckets {
			if len(l.buckets) <= maxBuckets {
				break
			}
			delete(l.buckets, k)
		}
	}
	return true, 0
}
