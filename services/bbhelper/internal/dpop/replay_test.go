package dpop

import (
	"testing"
	"time"
)

func TestReplayCache(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Replay{Bucket: 10 * time.Second, Max: 3, PerKey: 2}
	exp := now.Add(time.Minute)
	if err := r.Use("k1", "j1", exp, now); err != nil {
		t.Fatal(err)
	}
	if err := r.Use("k1", "j1", exp, now); err != ErrReplayed {
		t.Errorf("replay: %v", err)
	}
	if err := r.Use("k2", "j1", exp, now); err != nil {
		t.Errorf("same jti under another key must be independent: %v", err)
	}
	if err := r.Use("k1", "j2", exp, now); err != nil {
		t.Fatal(err)
	}
	if err := r.Use("k1", "j3", exp, now); err != ErrReplayFull {
		t.Errorf("full cache must fail closed: %v", err)
	}
	r.Max = 100
	if err := r.Use("k1", "j3", exp, now); err != ErrRateLimited {
		t.Errorf("per-key rate limit: %v", err)
	}
	later := exp.Add(time.Minute)
	if err := r.Use("k1", "j1", later.Add(time.Minute), later); err != nil {
		t.Errorf("expired entries must be dropped: %v", err)
	}
	if r.n != 1 {
		t.Errorf("live entries after expiry = %d, want 1", r.n)
	}
}
