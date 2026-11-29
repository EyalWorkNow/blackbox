package pool

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
)

// Limit is a token bucket: Burst requests at once, refilled at one per Every.
// FailOpen says what happens when the shared limiter cannot be reached:
// false (the default) refuses the request with DEPENDENCY_UNAVAILABLE.
type Limit struct {
	Burst    int
	Every    time.Duration
	FailOpen bool
}

// Default limits. They are GLOBAL: every API instance shares the buckets in
// PostgreSQL (pool.rate_take), so adding instances does not multiply them.
var (
	// Redemption per verified subject and per client address. Tokens are 256-bit,
	// so this is not what makes guessing infeasible; it bounds abuse of the only
	// endpoint that resolves a tenant without a membership, and the deny audit
	// events that attempts write into the inviting tenant. Fail closed.
	DefaultRedeemPerSubject = Limit{Burst: 10, Every: 6 * time.Second}
	DefaultRedeemPerAddr    = Limit{Burst: 30, Every: 2 * time.Second}
	// Guest access: per (tenant, guest subject, route). Fail closed.
	DefaultGuestPerSubject = Limit{Burst: 120, Every: 500 * time.Millisecond}
	// Requests with a missing/invalid bearer token, per client address. Fails
	// OPEN when the limiter is down: the bearer token is still verified, and an
	// outage of the limiter must not lock every client out of authenticating.
	DefaultAuthFailPerAddr = Limit{Burst: 20, Every: 3 * time.Second, FailOpen: true}
)

// Limiter is a rate limiter shared by all API instances. Take returns 0 when
// a token was taken (consume) or is available (peek), else the wait until the
// next token. Any error means "unknown": the caller applies Limit.FailOpen.
type Limiter interface {
	Take(ctx context.Context, key string, l Limit, consume bool) (time.Duration, error)
}

// PGLimiter keeps token buckets in PostgreSQL (migration 0102). One atomic
// INSERT ... ON CONFLICT DO UPDATE per request; keys are stored as SHA-256.
// Timeout bounds one decision (default 2 s); a timeout is an error, and the
// caller then applies Limit.FailOpen.
type PGLimiter struct {
	DB      *pgxpool.Pool
	Timeout time.Duration
}

var errBadLimit = errors.New("pool: invalid rate limit")

func (p PGLimiter) Take(ctx context.Context, key string, l Limit, consume bool) (time.Duration, error) {
	every := l.Every.Milliseconds()
	if l.Burst < 1 || every < 1 || every > 86400000 || p.DB == nil {
		return 0, errBadLimit
	}
	h := sha256.Sum256([]byte("bb-ratelimit-v1\x00" + key))
	to := p.Timeout
	if to <= 0 {
		to = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	var waitMS int64
	if err := p.DB.QueryRow(ctx, `SELECT pool.rate_take($1, $2, $3, $4)`, h[:], l.Burst, every, consume).Scan(&waitMS); err != nil {
		return 0, err
	}
	return time.Duration(waitMS) * time.Millisecond, nil
}

// limited applies l to key and reports whether the request must stop. It
// writes the answer itself: 429 + Retry-After, or 503 DEPENDENCY_UNAVAILABLE
// when the limiter cannot answer and l is fail-closed.
func (s *Service) limited(w http.ResponseWriter, r *http.Request, key string, l Limit, consume bool) bool {
	wait, err := s.limiter().Take(r.Context(), key, l, consume)
	switch {
	case err != nil && l.FailOpen:
		s.Log.Warn("rate limiter unavailable, failing open", "correlation_id", corrID(w), "err", err)
		return false
	case err != nil:
		s.Log.Error("rate limiter unavailable, failing closed", "correlation_id", corrID(w), "err", err)
		apierr.Write(w, apierr.DependencyUnavailable, corrID(w))
		return true
	case wait > 0:
		s.Log.Warn("rate limited", "correlation_id", corrID(w), "route", r.Pattern, "addr", s.clientAddr(r))
		retryAfter(w, wait)
		apierr.Write(w, apierr.QuotaExceeded, corrID(w))
		return true
	}
	return false
}

// clientAddr is the client address for rate limits. It is the TCP peer,
// unless the peer is one of TrustedProxies: then it is the right-most
// X-Forwarded-For entry that is not itself a trusted proxy (entries to its
// left are client-controlled and ignored). Untrusted peers' X-Forwarded-For is
// ignored. IPv6 addresses are bucketed per /64.
func (s *Service) clientAddr(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	ip := ap.Addr().Unmap()
	if s.trusted(ip) {
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			h, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				break // malformed: stop at the last trusted hop
			}
			ip = h.Unmap()
			if !s.trusted(ip) {
				break
			}
		}
	}
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

func (s *Service) trusted(ip netip.Addr) bool {
	for _, p := range s.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func retryAfter(w http.ResponseWriter, d time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(max(d, time.Second).Seconds()))))
}
