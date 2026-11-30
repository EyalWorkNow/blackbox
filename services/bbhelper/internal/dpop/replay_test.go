package dpop

import (
	"fmt"
	"testing"
	"time"
)

func TestReplayCache(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Replay{Bucket: 10 * time.Second, Max: 100, PerSubject: 3, PerKey: 2}
	exp := now.Add(time.Minute)
	if err := r.Use("alice", "k1", "j1", exp, now); err != nil {
		t.Fatal(err)
	}
	if err := r.Use("alice", "k1", "j1", exp, now); err != ErrReplayed {
		t.Errorf("replay: %v", err)
	}
	if !r.Seen("k1", "j1", now) || r.Seen("k2", "j1", now) {
		t.Error("Seen must be keyed by (jkt, jti)")
	}
	if err := r.Use("alice", "k2", "j1", exp, now); err != nil {
		t.Errorf("same jti under another key must be independent: %v", err)
	}
	if err := r.Use("alice", "k1", "j2", exp, now); err != nil {
		t.Fatal(err)
	}
	if err := r.Use("bob", "k1", "j3", exp, now); err != ErrRateLimited {
		t.Errorf("per-key rate limit: %v", err)
	}
	later := exp.Add(time.Minute)
	if err := r.Use("alice", "k1", "j1", later.Add(time.Minute), later); err != nil {
		t.Errorf("expired entries must be dropped: %v", err)
	}
	if r.n != 1 || r.subj["alice"] != 1 {
		t.Errorf("after expiry: live=%d alice=%d, want 1/1", r.n, r.subj["alice"])
	}
}

// One authenticated subject flooding with fresh keys must not block another subject.
func TestReplayFloodIsolatedPerSubject(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	r := &Replay{Bucket: 10 * time.Second, Max: 50, PerSubject: 10, PerKey: 60}
	exp := now.Add(time.Minute)
	var err error
	i := 0
	for ; i < 1000 && err == nil; i++ {
		err = r.Use("mallory", fmt.Sprintf("key-%d", i), "jti", exp, now) // a fresh DPoP key per proof
	}
	if err != ErrSubjectQuota || i != 11 {
		t.Fatalf("flooding subject: stopped after %d with %v, want ErrSubjectQuota after 10", i, err)
	}
	if err := r.Use("alice", "alice-key", "j1", exp, now); err != nil {
		t.Fatalf("another subject blocked by the flood: %v", err)
	}
	for s := 0; s < 4; s++ { // the global hard cap still fails closed when reached
		for j := 0; j < 10; j++ {
			_ = r.Use(fmt.Sprintf("s%d", s), fmt.Sprintf("s%d-k%d", s, j), "j", exp, now)
		}
	}
	if err := r.Use("carol", "carol-key", "j", exp, now); err != ErrReplayFull {
		t.Errorf("global hard cap: %v (live=%d)", err, r.n)
	}
}
