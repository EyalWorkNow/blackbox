package pool

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Limit is a token bucket: Burst requests at once, refilled at one per Every.
type Limit struct {
	Burst int
	Every time.Duration
}

// Default limits (per process; see D-pool-rooms.md "Rate limiting").
var (
	// Redemption per verified subject and per client address. Tokens are 256-bit,
	// so this is not what makes guessing infeasible; it bounds abuse of the only
	// endpoint that resolves a tenant without a membership, and the deny audit
	// events that attempts write into the inviting tenant.
	DefaultRedeemPerSubject = Limit{Burst: 10, Every: 6 * time.Second}
	DefaultRedeemPerAddr    = Limit{Burst: 30, Every: 2 * time.Second}
	// Requests with a missing/invalid bearer token, per client address.
	DefaultAuthFailPerAddr = Limit{Burst: 20, Every: 3 * time.Second}
)

type bucket struct {
	tokens float64
	at     time.Time
}

// limiter holds token buckets keyed by string. Idle buckets are dropped once
// full again, so memory is bounded by the keys active within one refill period.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
	sweep   time.Time
}

func newLimiter() *limiter { return &limiter{buckets: map[string]*bucket{}, now: time.Now} }

func (l *limiter) refill(key string, lim Limit, now time.Time) *bucket {
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: float64(lim.Burst), at: now}
		l.buckets[key] = b
		return b
	}
	if el := now.Sub(b.at); el > 0 {
		b.tokens = math.Min(float64(lim.Burst), b.tokens+float64(el)/float64(lim.Every))
		b.at = now
	}
	return b
}

func (l *limiter) gc(now time.Time) {
	if now.Sub(l.sweep) < time.Minute {
		return
	}
	l.sweep = now
	for k, b := range l.buckets {
		if now.Sub(b.at) > 10*time.Minute {
			delete(l.buckets, k)
		}
	}
}

// take consumes one token; it returns false and the wait until the next token
// when the bucket is empty. Invalid limits deny (fail closed).
func (l *limiter) take(key string, lim Limit) (bool, time.Duration) {
	if lim.Burst < 1 || lim.Every <= 0 {
		return false, time.Minute
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.gc(now)
	b := l.refill(key, lim, now)
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) * float64(lim.Every))
	}
	b.tokens--
	return true, 0
}

// blocked reports, without consuming, whether key has no token left.
func (l *limiter) blocked(key string, lim Limit) (bool, time.Duration) {
	if lim.Burst < 1 || lim.Every <= 0 {
		return true, time.Minute
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.refill(key, lim, l.now())
	if b.tokens < 1 {
		return true, time.Duration((1 - b.tokens) * float64(lim.Every))
	}
	return false, 0
}

// clientAddr is the TCP peer address. X-Forwarded-For is NOT trusted: behind a
// proxy every client shares the proxy's bucket until a trusted-proxy setting
// exists (documented limitation).
func clientAddr(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	if ip := net.ParseIP(h); ip != nil && ip.To4() == nil {
		// IPv6: bucket per /64, one host usually owns the whole prefix
		return (&net.IPNet{IP: ip.Mask(net.CIDRMask(64, 128)), Mask: net.CIDRMask(64, 128)}).String()
	}
	return h
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(max(d, time.Second).Seconds()))))
}
