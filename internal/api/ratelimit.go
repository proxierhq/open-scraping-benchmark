package api

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const defaultRateLimiterMaxEntries = 10000

// IPRateLimiter enforces a sliding-window request limit per client IP with
// bounded memory eviction.
type IPRateLimiter struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxEntries int
	now        func() time.Time
	entries    map[string][]time.Time
}

// NewIPRateLimiter creates a sliding-window IP rate limiter.
func NewIPRateLimiter(limit int, window time.Duration, maxEntries int, nowFn func() time.Time) *IPRateLimiter {
	if limit <= 0 {
		limit = 3
	}
	if window <= 0 {
		window = time.Hour
	}
	if maxEntries <= 0 {
		maxEntries = defaultRateLimiterMaxEntries
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	return &IPRateLimiter{
		limit:      limit,
		window:     window,
		maxEntries: maxEntries,
		now:        nowFn,
		entries:    make(map[string][]time.Time),
	}
}

// Allow checks whether ip is within its sliding-window allowance.
// When denied, retryAfter indicates how long until the oldest event expires.
func (l *IPRateLimiter) Allow(ip string) (allowed bool, retryAfter time.Duration) {
	if l == nil {
		return true, 0
	}
	key := strings.TrimSpace(ip)
	if key == "" {
		key = "unknown"
	}

	now := l.now().UTC()
	cutoff := now.Add(-l.window)

	l.mu.Lock()
	defer l.mu.Unlock()

	stamps := pruneStamps(l.entries[key], cutoff)
	if len(stamps) >= l.limit {
		l.entries[key] = stamps
		wait := stamps[0].Add(l.window).Sub(now)
		if wait < time.Second {
			wait = time.Second
		}
		return false, wait
	}

	// Evict expired or oldest keys before inserting a brand-new key past capacity.
	if _, exists := l.entries[key]; !exists && len(l.entries) >= l.maxEntries {
		l.evictLocked(cutoff)
	}

	l.entries[key] = append(stamps, now)
	return true, 0
}

// Len returns the current number of tracked IP keys (useful for tests/metrics).
func (l *IPRateLimiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.entries)
}

func (l *IPRateLimiter) evictLocked(cutoff time.Time) {
	// Pass 1: remove all completely expired entries.
	for k, stamps := range l.entries {
		pruned := pruneStamps(stamps, cutoff)
		if len(pruned) == 0 {
			delete(l.entries, k)
		} else {
			l.entries[k] = pruned
		}
	}
	if len(l.entries) < l.maxEntries {
		return
	}

	// Pass 2: evict the entry with the oldest most-recent timestamp.
	var (
		oldestKey string
		oldestTS  time.Time
		found     bool
	)
	for k, stamps := range l.entries {
		last := stamps[len(stamps)-1]
		if !found || last.Before(oldestTS) {
			oldestKey = k
			oldestTS = last
			found = true
		}
	}
	if found {
		delete(l.entries, oldestKey)
	}
}

func pruneStamps(stamps []time.Time, cutoff time.Time) []time.Time {
	if len(stamps) == 0 {
		return nil
	}
	firstValid := 0
	for firstValid < len(stamps) && !stamps[firstValid].After(cutoff) {
		firstValid++
	}
	if firstValid == 0 {
		return stamps
	}
	if firstValid >= len(stamps) {
		return nil
	}
	out := make([]time.Time, len(stamps)-firstValid)
	copy(out, stamps[firstValid:])
	return out
}

// ExtractClientIP extracts the normalized client IP address from r.
// Forwarding headers are ONLY inspected when the immediate socket peer IP
// (r.RemoteAddr) falls inside trustedProxyCIDRs. CF-Connecting-IP is honored
// only when trustCloudflareHeader is explicitly enabled (for Cloudflare-fronted
// deployments); otherwise hops in X-Forwarded-For are walked from the rightmost
// (trusted) end, skipping configured trusted proxy CIDRs and selecting the
// first untrusted client IP.
func ExtractClientIP(r *http.Request, trustedProxyCIDRs []netip.Prefix, trustCloudflareHeader bool) string {
	remote := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	peerAddr, peerErr := netip.ParseAddr(remote)
	if peerErr != nil {
		return remote
	}
	peerAddr = peerAddr.Unmap()

	if !isTrustedProxy(peerAddr, trustedProxyCIDRs) {
		return peerAddr.String()
	}

	if trustCloudflareHeader {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if addr, err := netip.ParseAddr(cfIP); err == nil {
				return addr.Unmap().String()
			}
		}
	}

	if xffHeaders := r.Header.Values("X-Forwarded-For"); len(xffHeaders) > 0 {
		var hops []string
		for _, hdr := range xffHeaders {
			for _, part := range strings.Split(hdr, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					hops = append(hops, trimmed)
				}
			}
		}
		for i := len(hops) - 1; i >= 0; i-- {
			addr, err := netip.ParseAddr(hops[i])
			if err != nil {
				// Fail safe to the verified peer IP on malformed X-Forwarded-For entries.
				return peerAddr.String()
			}
			addr = addr.Unmap()
			if !isTrustedProxy(addr, trustedProxyCIDRs) {
				return addr.String()
			}
		}
	}

	return peerAddr.String()
}

func isTrustedProxy(addr netip.Addr, cidrs []netip.Prefix) bool {
	if !addr.IsValid() || len(cidrs) == 0 {
		return false
	}
	unmapped := addr.Unmap()
	for _, prefix := range cidrs {
		if prefix.Contains(unmapped) {
			return true
		}
	}
	return false
}
