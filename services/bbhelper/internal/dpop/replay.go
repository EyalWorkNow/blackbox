package dpop

import (
	"errors"
	"sync"
	"time"
)

// Replay errors. Every one is a deny.
var (
	ErrReplayed     = errors.New("replay: jti already used for this key")
	ErrReplayFull   = errors.New("replay: global cache hard cap reached (fail closed)")
	ErrSubjectQuota = errors.New("replay: too many live proofs for this subject")
	ErrRateLimited  = errors.New("replay: too many proofs for this key")
)

// Replay is a bounded, time-bucketed DPoP jti cache keyed by (key thumbprint, jti).
//
// Availability (ADR-0011 R1): one signed-in subject must not be able to fill the cache and
// block everyone. Each verified subject may hold at most PerSubject live entries and each
// key at most PerKey new proofs per Bucket window; past that only THAT subject or key is
// refused. Max is a much higher global hard cap that fails closed for everyone; reaching it
// needs about Max/PerSubject distinct authenticated subjects flooding at once.
// Entries are grouped by expiry bucket, so expiry costs one delete per bucket.
// Single process only: a multi-instance deployment needs a shared store.
// Same design as services/control/internal/kascap/replay.go (separate Go module).
type Replay struct {
	Bucket     time.Duration // expiry bucket width
	Max        int           // global hard cap on live entries (fail closed)
	PerSubject int           // live entries per verified subject
	PerKey     int           // new proofs per key per Bucket window

	mu      sync.Mutex
	buckets map[int64]map[string]string // expiry bucket -> key -> subject
	n       int
	subj    map[string]int
	window  int64
	perKey  map[string]int
}

// NewReplay: 10 s buckets, 1 000 000 global, 2 000 live per subject, 60 per key per 10 s.
func NewReplay() *Replay {
	return &Replay{Bucket: 10 * time.Second, Max: 1_000_000, PerSubject: 2000, PerKey: 60}
}

func (r *Replay) expire(now time.Time) int64 {
	if r.buckets == nil {
		r.buckets, r.subj, r.perKey = map[int64]map[string]string{}, map[string]int{}, map[string]int{}
	}
	cur := now.UnixNano() / int64(r.Bucket)
	for b, m := range r.buckets { // one entry per live bucket (about maxAge/Bucket + 2)
		if b < cur {
			for _, s := range m {
				if r.subj[s]--; r.subj[s] <= 0 {
					delete(r.subj, s)
				}
			}
			r.n -= len(m)
			delete(r.buckets, b)
		}
	}
	return cur
}

func (r *Replay) seen(k string) bool {
	for _, m := range r.buckets {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// Seen reports whether (jkt, jti) is already recorded (an early check that records nothing).
func (r *Replay) Seen(jkt, jti string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expire(now)
	return r.seen(jkt + "\x00" + jti)
}

// Use records (jkt, jti) for subject until exp. It returns nil only for a first use within limits.
func (r *Replay) Use(subject, jkt, jti string, exp, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur := r.expire(now)
	k := jkt + "\x00" + jti
	if r.seen(k) {
		return ErrReplayed
	}
	if r.subj[subject] >= r.PerSubject {
		return ErrSubjectQuota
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
	w := int64(r.Bucket)
	eb := (exp.UnixNano() + w - 1) / w // bucket that ends at or after exp
	if eb < cur {
		eb = cur
	}
	m := r.buckets[eb]
	if m == nil {
		m = map[string]string{}
		r.buckets[eb] = m
	}
	m[k] = subject
	r.n++
	r.subj[subject]++
	return nil
}
