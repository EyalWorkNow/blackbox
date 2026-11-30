package checkpoint

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5/pgconn"
)

// memWORM is an in-memory put-once store; down simulates an outage.
type memWORM struct {
	mu     sync.Mutex
	objs   map[string][]byte
	down   bool
	block  chan struct{} // First waits on it (or ctx) when set
	firsts atomic.Int64
}

func (m *memWORM) PutOnce(_ context.Context, name string, body []byte, _ time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return errors.New("worm unreachable")
	}
	if m.objs == nil {
		m.objs = map[string][]byte{}
	}
	if _, ok := m.objs[name]; ok {
		return ErrExists
	}
	m.objs[name] = body
	return nil
}

func (m *memWORM) First(ctx context.Context, prefix string) (string, []byte, error) {
	m.firsts.Add(1)
	if m.block != nil {
		select {
		case <-m.block:
		case <-ctx.Done():
			return "", nil, ctx.Err()
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return "", nil, errors.New("worm unreachable")
	}
	var names []string
	for n := range m.objs {
		if strings.HasPrefix(n, prefix) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return "", nil, ErrNotFound
	}
	sort.Strings(names)
	return names[0], m.objs[names[0]], nil
}

func (m *memWORM) drop(name string) { m.mu.Lock(); delete(m.objs, name); m.mu.Unlock() }

const lid = "0b5f4c8e-0000-4000-8000-000000000001"

// fakeLedger is a correct hash chain (MACs are not modelled: ChainSource
// implementations verify them). Since mirrors ledger.Store.Since.
type fakeLedger struct {
	mu      sync.Mutex
	entries []ledger.Entry
	delay   time.Duration // Since takes this long (or until ctx ends)
	err     error         // Since fails with it
	calls   atomic.Int64
}

func (f *fakeLedger) add(target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prev := make([]byte, 32)
	if n := len(f.entries); n > 0 {
		prev = f.entries[n-1].Hash
	}
	e := ledger.Entry{Seq: int64(len(f.entries) + 1), TenantID: lid, Kind: "grant.revoke", TargetID: target, At: time.UnixMicro(int64(len(f.entries)) + 1), PrevHash: prev}
	h := sha256.Sum256(append(append([]byte{}, prev...), e.Canonical()...))
	e.Hash = h[:]
	f.entries = append(f.entries, e)
}

func (f *fakeLedger) hash(seq int64) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	if seq == 0 {
		return make([]byte, 32)
	}
	return f.entries[seq-1].Hash
}

func (f *fakeLedger) Since(ctx context.Context, seq int64, after []byte) ([]ledger.Entry, error) {
	f.calls.Add(1)
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if f.err != nil {
		return nil, f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if seq > int64(len(f.entries)) {
		return nil, ledger.ErrGap
	}
	if seq > 0 && !bytes.Equal(f.entries[seq-1].Hash, after) {
		return nil, ledger.ErrTampered
	}
	return append([]ledger.Entry{}, f.entries[seq:]...), nil
}

func (f *fakeLedger) facts(targets ...string) (out []ledger.Fact) {
	for _, e := range f.entries {
		for _, t := range targets {
			if e.TargetID == t {
				out = append(out, ledger.Fact{Seq: e.Seq, TenantID: e.TenantID, Kind: e.Kind, TargetID: e.TargetID, Detail: e.Detail})
			}
		}
	}
	return
}

type env struct {
	w   *memWORM
	l   *fakeLedger
	dev DevEd25519
	now time.Time
	a   *Anchor
}

func newEnv(t *testing.T) *env {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	dev, err := NewDevEd25519(seed)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{w: &memWORM{}, l: &fakeLedger{}, dev: dev, now: time.Unix(1_800_000_000, 0)}
	for i := range 10 {
		e.l.add(fmt.Sprintf("target-%d", i%3))
	}
	e.a = &Anchor{WORM: e.w, Pub: dev.Public(), LedgerID: lid, Prefix: "cp/", Ledger: e.l, MaxAge: time.Minute, MaxSkew: 5 * time.Second,
		Refresh: time.Second, Timeout: 200 * time.Millisecond, Now: func() time.Time { return e.now }}
	return e
}

// put stores a checkpoint signed by s (the writer's encoding, without a ledger).
func (e *env) put(t *testing.T, s Signer, c Checkpoint) string {
	t.Helper()
	if c.LedgerID == "" {
		c.LedgerID = lid
	}
	if c.Hash == nil {
		c.Hash = e.l.hash(c.Seq)
	}
	if c.At == 0 {
		c.At = e.now.UnixMicro()
	}
	var err error
	if c.Sig, err = s.Sign(context.Background(), c.signed()); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(c)
	n := nameFor("cp/", c.Counter)
	if err := e.w.PutOnce(context.Background(), n, b, time.Time{}); err != nil {
		t.Fatal(err)
	}
	return n
}

// latest forces a refresh (as the next due call would start) and then reads.
func (e *env) latest() (Checkpoint, error) {
	<-e.a.startRefresh(e.now)
	return e.a.Latest(context.Background())
}

func (e *env) snap() (Snapshot, error) {
	<-e.a.startRefresh(e.now)
	return e.a.Snapshot(context.Background())
}

func (e *env) check(head int64) error {
	s, err := e.snap()
	if err != nil {
		return err
	}
	return s.Verify(head, nil, nil)
}

func TestAnchor(t *testing.T) {
	ctx := context.Background()

	t.Run("ledger head behind the newest checkpoint is a rollback", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 0})
		if err := e.check(0); err != nil {
			t.Fatalf("empty ledger at genesis checkpoint: %v", err)
		}
		e.put(t, e.dev, Checkpoint{Counter: 2, Seq: 7})
		e.now = e.now.Add(2 * time.Second) // past Refresh
		if err := e.check(6); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("head 6 < checkpoint 7: %v", err)
		}
	})

	t.Run("forged checkpoint (other key, flipped field, wrong ledger, copied name) is refused", func(t *testing.T) {
		e := newEnv(t)
		seed := make([]byte, 32)
		seed[0] = 1
		other, _ := NewDevEd25519(seed)
		e.put(t, other, Checkpoint{Counter: 1})
		if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("other signer: %v", err)
		}

		e = newEnv(t)
		n := e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 9})
		var c Checkpoint
		_ = json.Unmarshal(e.w.objs[n], &c)
		c.Seq = 3 // an attacker lowers the seq to match a rolled-back ledger
		e.w.objs[n], _ = json.Marshal(c)
		if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("edited seq: %v", err)
		}

		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, LedgerID: "0b5f4c8e-0000-4000-8000-0000000000ff"})
		if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("other ledger: %v", err)
		}

		e = newEnv(t)
		old := e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 2})
		e.w.objs[nameFor("cp/", 50)] = e.w.objs[old] // valid body re-stored under a newer name
		if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("copied body: %v", err)
		}
		if err := e.check(100); !errors.Is(err, ErrInvalid) {
			t.Fatalf("decision on a forged checkpoint: %v", err)
		}
	})

	t.Run("older checkpoint presented after a newer one (WORM rolled back) is refused, sticky", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 3})
		newer := e.put(t, e.dev, Checkpoint{Counter: 2, Seq: 5})
		if c, err := e.latest(); err != nil || c.Counter != 2 {
			t.Fatalf("baseline: %+v %v", c, err)
		}
		e.w.drop(newer) // what Object Lock must prevent; here simulated
		e.now = e.now.Add(2 * time.Second)
		for i := range 3 {
			if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("call %d: older checkpoint accepted: %v", i, err)
			}
		}
		e.w.drop(nameFor("cp/", 1))
		e.now = e.now.Add(2 * time.Second)
		if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("all checkpoints gone: %v", err)
		}
	})

	t.Run("unverifiable newer object after a valid cached one: deny every call, no cache fallback", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 3})
		if _, err := e.latest(); err != nil {
			t.Fatal(err)
		}
		seed := make([]byte, 32)
		seed[0] = 2
		other, _ := NewDevEd25519(seed)
		e.put(t, other, Checkpoint{Counter: 2, Seq: 3})
		e.now = e.now.Add(2 * time.Second)
		for i := range 3 {
			if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("call %d: fell back to the cached checkpoint: %v", i, err)
			}
		}
	})

	t.Run("WORM unavailable: cached checkpoint until MaxAge, then deny; none cached: deny", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 4})
		if _, err := e.latest(); err != nil {
			t.Fatal(err)
		}
		e.w.down = true
		e.now = e.now.Add(30 * time.Second)
		if _, err := e.latest(); err != nil {
			t.Fatalf("within MaxAge with cached checkpoint: %v", err)
		}
		if err := e.check(3); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("cached checkpoint still enforced: %v", err)
		}
		e.now = e.now.Add(31 * time.Second)
		if _, err := e.latest(); !errors.Is(err, ErrStale) {
			t.Fatalf("past MaxAge: %v", err)
		}
		cold := newEnv(t)
		cold.w.down = true
		if err := cold.check(4); err == nil {
			t.Fatal("no checkpoint ever read, WORM down: allowed")
		}
		empty := newEnv(t)
		if err := empty.check(0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("no checkpoint stored: %v", err)
		}
	})

	t.Run("skewed checkpoint time fails closed", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, At: e.now.Add(time.Hour).UnixMicro()}) // writer clock ahead
		if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("future checkpoint: %v", err)
		}
		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, At: e.now.Add(3 * time.Second).UnixMicro()}) // within MaxSkew
		if _, err := e.latest(); err != nil {
			t.Fatalf("small skew: %v", err)
		}
		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, At: e.now.Add(-2 * time.Minute).UnixMicro()}) // writer clock behind / stopped
		if _, err := e.latest(); !errors.Is(err, ErrStale) {
			t.Fatalf("old checkpoint: %v", err)
		}
	})

	t.Run("facts must equal the verified chain (H1: pasted row / dropped revocation)", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 9})
		s, err := e.snap()
		if err != nil || s.Seq != 9 {
			t.Fatalf("%+v %v", s, err)
		}
		all := e.l.facts("target-1", "target-2")
		if err := s.Verify(10, []string{"target-1", "target-2", "target-1"}, all); err != nil {
			t.Fatalf("honest answer: %v", err)
		}
		missing := append(append([]ledger.Fact{}, all[:1]...), all[2:]...) // the ledger "forgot" one revocation
		if err := s.Verify(10, []string{"target-1", "target-2"}, missing); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("missing fact: %v", err)
		}
		changed := append([]ledger.Fact{}, all...)
		changed[0].Kind = "asset.hold"
		if err := s.Verify(10, []string{"target-1", "target-2"}, changed); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("changed fact: %v", err)
		}
		extra := append(append([]ledger.Fact{}, all...), ledger.Fact{Seq: 10, TenantID: lid, Kind: "grant.revoke", TargetID: "target-1"})
		if err := s.Verify(10, []string{"target-1", "target-2"}, extra); err != nil {
			t.Fatalf("facts after the checkpoint are the ledger's: %v", err)
		}
	})

	t.Run("checkpoint not on the ledger chain: fork or ledger behind", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 5, Hash: bytes.Repeat([]byte{7}, 32)})
		if _, err := e.snap(); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("fork: %v", err)
		}
		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 3})
		if _, err := e.snap(); err != nil {
			t.Fatal(err)
		}
		e.l.entries = e.l.entries[:2] // ledger rolled back under a warm anchor
		e.l.add("x")
		e.put(t, e.dev, Checkpoint{Counter: 2, Seq: 3, Hash: bytes.Repeat([]byte{9}, 32)})
		e.now = e.now.Add(2 * time.Second)
		if _, err := e.snap(); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrRolledBack) {
			t.Fatalf("diverging checkpoint at the same seq: %v", err)
		}
	})

	t.Run("configuration is validated", func(t *testing.T) {
		for name, mod := range map[string]func(*Anchor){
			"no skew":       func(a *Anchor) { a.MaxSkew = 0 },
			"no refresh":    func(a *Anchor) { a.Refresh = 0 },
			"refresh > 1/4": func(a *Anchor) { a.Refresh = 30 * time.Second },
			"prefix no '/'": func(a *Anchor) { a.Prefix = "cp" },
			"no ledger":     func(a *Anchor) { a.Ledger = nil },
			"no max age":    func(a *Anchor) { a.MaxAge = 0 },
		} {
			e := newEnv(t)
			e.put(t, e.dev, Checkpoint{Counter: 1})
			mod(e.a)
			if _, err := e.a.Snapshot(ctx); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})

	t.Run("a slow WORM does not block decisions: one refresher, bounded by Timeout", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 2})
		if _, err := e.snap(); err != nil {
			t.Fatal(err)
		}
		e.w.block = make(chan struct{}) // never released: WORM hangs
		e.now = e.now.Add(2 * time.Second)
		done := make(chan error, 1)
		start := time.Now()
		go func() { _, err := e.a.Snapshot(ctx); done <- err }()
		time.Sleep(20 * time.Millisecond)
		t0 := time.Now()
		if _, err := e.a.Snapshot(ctx); err != nil || time.Since(t0) > 50*time.Millisecond {
			t.Fatalf("second caller blocked or failed: %v after %s", err, time.Since(t0))
		}
		if err := <-done; err != nil || time.Since(start) > time.Second {
			t.Fatalf("refresher not bounded by Timeout: %v after %s", err, time.Since(start))
		}
	})

	t.Run("N3 cold callers share one refresh; concurrent checkpoints never raise ErrInvalid", func(t *testing.T) {
		e := newEnv(t)
		e.now = time.Now()
		e.a.Now, e.a.Refresh = nil, time.Nanosecond // real clock: every call is due
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 2})
		e.l.delay = 50 * time.Millisecond // the cold refresh is in flight while the others arrive
		var wg sync.WaitGroup
		var errs atomic.Int64
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := e.a.Snapshot(ctx); err != nil {
					errs.Add(1)
				}
			}()
		}
		wg.Wait()
		if n := e.w.firsts.Load(); n != 1 || errs.Load() != 0 {
			t.Fatalf("20 cold callers: %d WORM reads (want 1), %d errors", n, errs.Load())
		}
		// Newer checkpoints keep landing while callers refresh: never a false ErrInvalid.
		e.l.delay = 0
		var bad atomic.Value
		stop := make(chan struct{})
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					if _, err := e.a.Snapshot(ctx); errors.Is(err, ErrInvalid) || errors.Is(err, ErrRolledBack) {
						bad.Store(err)
					}
				}
			}()
		}
		for c := uint64(2); c <= 9; c++ {
			e.put(t, e.dev, Checkpoint{Counter: c, Seq: int64(c)})
			time.Sleep(5 * time.Millisecond)
		}
		close(stop)
		wg.Wait()
		if err := bad.Load(); err != nil {
			t.Fatalf("false integrity failure under concurrent refreshes: %v", err)
		}
	})

	t.Run("N2 a slow cold start is not sticky: decisions deny fast, warm-up completes", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 9})
		e.a.Timeout = 20 * time.Millisecond // warm bound
		e.a.ColdStartTimeout = 5 * time.Second
		e.l.delay = 150 * time.Millisecond // full-ledger verification is slow
		short, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
		defer cancel()
		if _, err := e.a.Snapshot(short); err == nil {
			t.Fatal("decision allowed before the chain was verified")
		}
		if err := e.a.Sync(ctx); err != nil {
			t.Fatalf("warm-up longer than Timeout but within ColdStartTimeout: %v", err)
		}
		if _, err := e.a.Snapshot(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("N4 a permission error on the verification read is an integrity failure", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 3})
		if _, err := e.latest(); err != nil {
			t.Fatal(err)
		}
		e.l.err = &pgconn.PgError{Code: "42501", Message: "permission denied for table entries"}
		e.put(t, e.dev, Checkpoint{Counter: 2, Seq: 5})
		e.now = e.now.Add(2 * time.Second)
		for i := range 2 {
			if _, err := e.latest(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("call %d: permission error treated as an outage (cache kept): %v", i, err)
			}
		}
	})

	t.Run("ECDSA P-256 (KMS) signatures verify; other curves do not", func(t *testing.T) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		pub, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
		if err != nil {
			t.Fatal(err)
		}
		e := newEnv(t)
		e.a.Pub = pub
		e.put(t, ecdsaSigner{k}, Checkpoint{Counter: 1})
		if _, err := e.latest(); err != nil {
			t.Fatal(err)
		}
		k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		der, _ = x509.MarshalPKIXPublicKey(&k384.PublicKey)
		if _, err := ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})); err == nil {
			t.Fatal("P-384 accepted")
		}
	})
}

func sha256Sum(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

type ecdsaSigner struct{ k *ecdsa.PrivateKey }

func (s ecdsaSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, s.k, sha256Sum(msg))
}

// Status mirrors what decisions see: not ready before a verified checkpoint,
// ready when fresh, not ready when stale or after an integrity failure.
func TestAnchorStatus(t *testing.T) {
	e := newEnv(t)
	if s := e.a.Status(); s.Ready || s.Error == "" {
		t.Fatalf("cold: %+v", s)
	}
	e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 4})
	if _, err := e.latest(); err != nil {
		t.Fatal(err)
	}
	if s := e.a.Status(); !s.Ready || s.Counter != 1 || s.Seq != 4 || s.Error != "" {
		t.Fatalf("fresh: %+v", s)
	}
	e.now = e.now.Add(2 * time.Minute)
	if s := e.a.Status(); s.Ready || !strings.Contains(s.Error, "too old") {
		t.Fatalf("stale: %+v", s)
	}
	e = newEnv(t)
	seed := make([]byte, 32)
	seed[0] = 9
	other, _ := NewDevEd25519(seed)
	e.put(t, other, Checkpoint{Counter: 1})
	_, _ = e.latest()
	if s := e.a.Status(); s.Ready || !strings.Contains(s.Error, "not authentic") {
		t.Fatalf("forged: %+v", s)
	}
}

// ROLLBACK-WIRING (found by the enterprise demo): after an idle period longer
// than MaxAge the cached checkpoint is stale; the first decision must wait for
// the refresh instead of denying although a fresh checkpoint exists.
func TestAnchorFirstDecisionAfterIdle(t *testing.T) {
	e := newEnv(t)
	e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 10})
	if _, err := e.a.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(5 * time.Minute) // idle > MaxAge; the writer kept writing
	e.put(t, e.dev, Checkpoint{Counter: 2, Seq: 10})
	if s, err := e.a.Snapshot(context.Background()); err != nil || s.Seq != 10 {
		t.Fatalf("first decision after idle: %+v %v", s, err)
	}
	e.now = e.now.Add(5 * time.Minute) // and no new checkpoint: still denies
	if _, err := e.a.Snapshot(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatalf("no fresh checkpoint: %v", err)
	}
}

// L3: a caller that waited for a refresh checks the age against the time
// AFTER the wait, not the time it arrived.
func TestAnchorAgeAfterWait(t *testing.T) {
	e := newEnv(t)
	e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 10})
	var clock atomic.Pointer[time.Time]
	start := e.now
	clock.Store(&start)
	e.a.Now = func() time.Time { return *clock.Load() }
	e.w.block = make(chan struct{})
	go func() {
		later := start.Add(2 * time.Minute) // > MaxAge passes while the refresh hangs
		clock.Store(&later)
		close(e.w.block)
	}()
	if _, err := e.a.Snapshot(context.Background()); !errors.Is(err, ErrStale) {
		t.Fatalf("age measured before the wait: %v", err)
	}
}
