package checkpoint

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// memWORM is an in-memory put-once store; down simulates an outage.
type memWORM struct {
	mu   sync.Mutex
	objs map[string][]byte
	down bool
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

func (m *memWORM) First(_ context.Context, prefix string) (string, []byte, error) {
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

type env struct {
	w   *memWORM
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
	e := &env{w: &memWORM{}, dev: dev, now: time.Unix(1_800_000_000, 0)}
	e.a = &Anchor{WORM: e.w, Pub: dev.Public(), LedgerID: lid, Prefix: "cp/", MaxAge: time.Minute, MaxSkew: 5 * time.Second,
		Refresh: time.Second, Now: func() time.Time { return e.now }}
	return e
}

// put stores a checkpoint signed by s (the writer's encoding, without a ledger).
func (e *env) put(t *testing.T, s Signer, c Checkpoint) string {
	t.Helper()
	if c.LedgerID == "" {
		c.LedgerID = lid
	}
	if c.Hash == nil {
		c.Hash = make([]byte, 32)
		c.Hash[0] = byte(c.Seq)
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

func (e *env) check(head int64) error { return e.a.Check(context.Background(), ledger.Store{}, head) }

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
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
			t.Fatalf("other signer: %v", err)
		}

		e = newEnv(t)
		n := e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 9})
		var c Checkpoint
		_ = json.Unmarshal(e.w.objs[n], &c)
		c.Seq = 3 // an attacker lowers the seq to match a rolled-back ledger
		e.w.objs[n], _ = json.Marshal(c)
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
			t.Fatalf("edited seq: %v", err)
		}

		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, LedgerID: "0b5f4c8e-0000-4000-8000-0000000000ff"})
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
			t.Fatalf("other ledger: %v", err)
		}

		e = newEnv(t)
		old := e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 2})
		e.w.objs[nameFor("cp/", 50)] = e.w.objs[old] // valid body re-stored under a newer name
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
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
		if c, err := e.a.Latest(ctx); err != nil || c.Counter != 2 {
			t.Fatalf("baseline: %+v %v", c, err)
		}
		e.w.drop(newer) // what Object Lock must prevent; here simulated
		e.now = e.now.Add(2 * time.Second)
		for i := range 3 {
			if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
				t.Fatalf("call %d: older checkpoint accepted: %v", i, err)
			}
		}
		e.w.drop(nameFor("cp/", 1))
		e.now = e.now.Add(2 * time.Second)
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
			t.Fatalf("all checkpoints gone: %v", err)
		}
	})

	t.Run("unverifiable newer object after a valid cached one: deny every call, no cache fallback", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 3})
		if _, err := e.a.Latest(ctx); err != nil {
			t.Fatal(err)
		}
		seed := make([]byte, 32)
		seed[0] = 2
		other, _ := NewDevEd25519(seed)
		e.put(t, other, Checkpoint{Counter: 2, Seq: 3})
		e.now = e.now.Add(2 * time.Second)
		for i := range 3 {
			if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
				t.Fatalf("call %d: fell back to the cached checkpoint: %v", i, err)
			}
		}
	})

	t.Run("WORM unavailable: cached checkpoint until MaxAge, then deny; none cached: deny", func(t *testing.T) {
		e := newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, Seq: 4})
		if _, err := e.a.Latest(ctx); err != nil {
			t.Fatal(err)
		}
		e.w.down = true
		e.now = e.now.Add(30 * time.Second)
		if _, err := e.a.Latest(ctx); err != nil {
			t.Fatalf("within MaxAge with cached checkpoint: %v", err)
		}
		if err := e.check(3); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("cached checkpoint still enforced: %v", err)
		}
		e.now = e.now.Add(31 * time.Second)
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrStale) {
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
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrInvalid) {
			t.Fatalf("future checkpoint: %v", err)
		}
		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, At: e.now.Add(3 * time.Second).UnixMicro()}) // within MaxSkew
		if _, err := e.a.Latest(ctx); err != nil {
			t.Fatalf("small skew: %v", err)
		}
		e = newEnv(t)
		e.put(t, e.dev, Checkpoint{Counter: 1, At: e.now.Add(-2 * time.Minute).UnixMicro()}) // writer clock behind / stopped
		if _, err := e.a.Latest(ctx); !errors.Is(err, ErrStale) {
			t.Fatalf("old checkpoint: %v", err)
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
		if _, err := e.a.Latest(ctx); err != nil {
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
