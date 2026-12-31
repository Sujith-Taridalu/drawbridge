package admission

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// MaxCacheTTL is the longest a verdict may be used after the API gave it.
// It bounds how long a stale allow can outlive a change that should have
// denied: a waiver revoked, a new KEV listing, a new scan.
const MaxCacheTTL = time.Minute

// maxCached bounds the cache's memory. Anyone who may create pods can make
// the webhook ask about new digests; when the cache is full, new verdicts
// are not kept until old ones expire, which costs only availability
// during an outage.
const maxCached = 4096

// Cache keeps the API's recent verdicts and uses them only when the API
// cannot answer: "stale if error" (RFC 5861), never instead of asking.
// While the API is up every admission is judged by the API, as without a
// cache. When it is down, a pod whose every image was judged within the
// TTL is decided from those verdicts, allows and denials alike, instead of
// being denied as "could not decide".
//
// A verdict's age is counted from when the API gave it, and using it does
// not renew it, so an outage cannot keep a verdict alive past the TTL.
// Each webhook replica has its own cache.
type Cache struct {
	next Verdicts
	ttl  time.Duration
	now  func() time.Time

	mu      sync.Mutex
	entries map[string]cachedVerdict
}

type cachedVerdict struct {
	verdict Verdict
	at      time.Time // when the API gave it
}

// NewCache wraps next. ttl must be in (0, MaxCacheTTL].
func NewCache(next Verdicts, ttl time.Duration) *Cache {
	return &Cache{next: next, ttl: ttl, now: time.Now, entries: map[string]cachedVerdict{}}
}

// Verdicts asks the API, and falls back to the cache only if the API could
// not answer and every digest has a fresh verdict. A pod partly covered is
// not decided from the cache: the API's error is returned, and the pod is
// denied as "could not decide".
func (c *Cache) Verdicts(ctx context.Context, digests []string, about Admission) (map[string]Verdict, error) {
	v, err := c.next.Verdicts(ctx, digests, about)
	if err == nil {
		c.keep(v)
		return v, nil
	}
	if !Unavailable(err) {
		return nil, err
	}
	if cached, ok := c.lookup(digests); ok {
		return cached, nil
	}
	return nil, err
}

func (c *Cache) keep(verdicts map[string]Verdict) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries)+len(verdicts) > maxCached {
		for d, e := range c.entries {
			if !c.fresh(e, now) {
				delete(c.entries, d)
			}
		}
	}
	for d, v := range verdicts {
		if _, known := c.entries[d]; !known && len(c.entries) >= maxCached {
			continue
		}
		v.Reasons = boundReasons(v.Reasons)
		c.entries[d] = cachedVerdict{verdict: v, at: now}
	}
}

func (c *Cache) lookup(digests []string) (map[string]Verdict, bool) {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]Verdict, len(digests))
	for _, d := range digests {
		e, ok := c.entries[d]
		if !ok || !c.fresh(e, now) {
			return nil, false
		}
		v := e.verdict
		v.Reasons = append([]string(nil), v.Reasons...)
		v.Cached, v.Age = true, now.Sub(e.at)
		out[d] = v
	}
	return out, true
}

// fresh is false for a verdict from the future too: a clock that went
// backwards must not make a verdict live longer.
func (c *Cache) fresh(e cachedVerdict, now time.Time) bool {
	age := now.Sub(e.at)
	return age >= 0 && age < c.ttl
}

// boundReasons keeps what a denial message could show, so that one verdict
// with thousands of findings cannot take much of the cache's memory.
func boundReasons(reasons []string) []string {
	var out []string
	total := 0
	for i, r := range reasons {
		total += len(r) + len("; ")
		if total > maxMessageLen {
			return append(out, fmt.Sprintf("and %d more", len(reasons)-i))
		}
		out = append(out, r)
	}
	return out
}
