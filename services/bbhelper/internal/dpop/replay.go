package dpop

import (
	"errors"
	"sync"
	"time"
)

// Replay errors. Every one is a deny.
var (
	ErrReplayed    = errors.New("replay: jti already used for this key")
	ErrReplayFull  = errors.New("replay: cache full (fail closed)")
	ErrRateLimited = errors.New("replay: too many proofs for this key")
)

// Replay is a bounded, time-bucketed DPoP jti cache keyed by (key thumbprint, jti), with a
// per-key rate limit. Entries are grouped by expiry bucket, so expiring them costs one map
// delete per bucket, not a walk over all entries. When Max entries are live, new proofs are
// refused (fail closed). Single process only: a multi-instance deployment needs a shared
// store (ADR-0011 limitations).
// Same design as services/control/internal/kascap/replay.go (separate Go module)..
type Replay struct {
	Bucket time.Duration // expiry bucket width
	Max    int           // live entries before failing closed
	PerKey int           // proofs per key per Bucket window

	mu      sync.Mutex
	buckets map[int64]map[string]struct{}
	n       int
	window  int64
	perKey  map[string]int
}

// NewReplay returns a cache with 10 s buckets, 100000 entries, 60 proofs per key per 10 s.
func NewReplay() *Replay { return &Replay{Bucket: 10 * time.Second, Max: 100000, PerKey: 60} }

// Use records (jkt, jti) until exp. It returns nil only for a first use within limits.
func (r *Replay) Use(jkt, jti string, exp, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.buckets == nil {
		r.buckets, r.perKey = map[int64]map[string]struct{}{}, map[string]int{}
	}
	w := int64(r.Bucket)
	cur := now.UnixNano() / w
	for b, m := range r.buckets { // one entry per live bucket (about maxAge/Bucket + 2)
		if b < cur {
			r.n -= len(m)
			delete(r.buckets, b)
		}
	}
	k := jkt + "\x00" + jti
	for _, m := range r.buckets {
		if _, ok := m[k]; ok {
			return ErrReplayed
		}
	}
	if r.n >= r.Max {
		return ErrReplayFull
	}
	if r.window != cur {
		r.window, r.perKey = cur, map[string]int{}
	}
	if r.perKey[jkt] >= r.PerKey {
		return ErrRateLimited
	}
	r.perKey[jkt]++
	eb := (exp.UnixNano() + w - 1) / w // bucket that ends at or after exp
	if eb < cur {
		eb = cur
	}
	m := r.buckets[eb]
	if m == nil {
		m = map[string]struct{}{}
		r.buckets[eb] = m
	}
	m[k] = struct{}{}
	r.n++
	return nil
}
