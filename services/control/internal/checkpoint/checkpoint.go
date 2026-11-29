// Package checkpoint anchors the revocation ledger OUTSIDE the rollback domain
// of the main database and the ledger database (ROLLBACK, ADR-0010).
//
// A Writer periodically (and when notified after a ledger append) signs
// {ledger id, seq, head hash, time, monotonic counter} with a key held by a
// KMS and stores it put-once in WORM storage under retention. An Anchor reads
// the newest checkpoint and every decision and reconciliation fails closed if
// the ledger does not contain it: a joint restore of the main DB and the
// ledger to a point before the newest checkpoint is detected.
//
// Not detected: a rollback to a point after the newest checkpoint (the window,
// see docs/security/rollback-resistance.md), and an attacker who controls the
// WORM account or the signing key.
package checkpoint

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
)

var (
	ErrRolledBack = errors.New("checkpoint: ledger is behind or diverges from the newest signed checkpoint (rollback detected)")
	ErrInvalid    = errors.New("checkpoint: not authentic, malformed or out of order")
	ErrStale      = errors.New("checkpoint: newest verified checkpoint is too old")
	ErrNotFound   = errors.New("checkpoint: none stored")
	ErrExists     = errors.New("worm: object already exists")
)

// WORM is write-once storage outside the DB/ledger administrators' control.
type WORM interface {
	// PutOnce stores body under name. It must refuse to overwrite (ErrExists)
	// and must lock the object against deletion and change until retainUntil.
	PutOnce(ctx context.Context, name string, body []byte, retainUntil time.Time) error
	// First returns the object with the lexicographically smallest name under
	// prefix (ErrNotFound if none), including objects hidden by a delete marker.
	First(ctx context.Context, prefix string) (name string, body []byte, err error)
}

// Signer signs with a key its operators cannot extract (a KMS). Signatures
// are Ed25519 or ECDSA P-256/SHA-256 ASN.1, checked with Verify.
type Signer interface {
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

// Verify checks sig over msg with a pinned public key (Ed25519 or ECDSA P-256).
func Verify(pub crypto.PublicKey, msg, sig []byte) bool {
	switch k := pub.(type) {
	case ed25519.PublicKey:
		return len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig)
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		return k.Curve == elliptic.P256() && ecdsa.VerifyASN1(k, h[:], sig)
	}
	return false
}

// ParsePublicKeyPEM parses a PKIX public key (Ed25519 or ECDSA P-256). The
// verification key is configured out of band, never fetched from the KMS at
// decision time.
func ParsePublicKeyPEM(b []byte) (crypto.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("checkpoint: no PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	switch p := k.(type) {
	case ed25519.PublicKey:
		return p, nil
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P256() {
			return p, nil
		}
	}
	return nil, errors.New("checkpoint: public key must be Ed25519 or ECDSA P-256")
}

// Checkpoint is one signed statement "ledger L had head (Seq, Hash) at time At".
type Checkpoint struct {
	LedgerID string `json:"ledger_id"`
	Counter  uint64 `json:"counter"` // +1 per checkpoint, never reused
	Seq      int64  `json:"seq"`
	Hash     []byte `json:"head_hash"` // hash of entry Seq (32 zero bytes for an empty ledger)
	At       int64  `json:"at_us"`     // writer clock, unix µs
	Sig      []byte `json:"sig"`
}

func (c Checkpoint) signed() []byte {
	return fmt.Appendf(nil, "blackbox.ledger.checkpoint.v1|%s|%d|%d|%x|%d", c.LedgerID, c.Counter, c.Seq, c.Hash, c.At)
}

// nameFor orders names newest first, so WORM.First is the newest checkpoint.
func nameFor(prefix string, counter uint64) string {
	return fmt.Sprintf("%s%020d", prefix, math.MaxUint64-counter)
}

// newest reads and verifies the newest checkpoint: signature, ledger id, name
// bound to the counter (a signed body copied under another name is refused),
// and time not in the future beyond skew.
func newest(ctx context.Context, w WORM, prefix string, pub crypto.PublicKey, ledgerID string, now time.Time, skew time.Duration) (Checkpoint, error) {
	name, body, err := w.First(ctx, prefix)
	if err != nil {
		return Checkpoint{}, err
	}
	var c Checkpoint
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	switch {
	case !Verify(pub, c.signed(), c.Sig):
		return Checkpoint{}, fmt.Errorf("%w: bad signature on %s", ErrInvalid, name)
	case c.LedgerID != ledgerID:
		return Checkpoint{}, fmt.Errorf("%w: checkpoint for ledger %s", ErrInvalid, c.LedgerID)
	case c.Counter == 0 || name != nameFor(prefix, c.Counter):
		return Checkpoint{}, fmt.Errorf("%w: name %s does not match counter %d", ErrInvalid, name, c.Counter)
	case c.Seq < 0 || len(c.Hash) != 32:
		return Checkpoint{}, fmt.Errorf("%w: malformed head", ErrInvalid)
	case time.UnixMicro(c.At).After(now.Add(skew)):
		return Checkpoint{}, fmt.Errorf("%w: checkpoint time %s is in the future (clock skew > %s)", ErrInvalid, time.UnixMicro(c.At).UTC(), skew)
	}
	return c, nil
}

// writerSkew is the clock lead the writer tolerates on the previous checkpoint (another writer host).
const writerSkew = 5 * time.Second

// Writer is the only component that writes checkpoints. Run one per ledger;
// concurrent writers are safe (put-once on the counter) but waste work.
type Writer struct {
	WORM     WORM
	Signer   Signer
	Pub      crypto.PublicKey // the signer's public key: checks the previous checkpoint and our own signature
	Ledger   ledger.Store     // with Key: the chain since the previous checkpoint is verified before signing
	LedgerID string
	Prefix   string
	Retain   time.Duration // WORM retention per checkpoint (must exceed the Anchor's MaxAge)
	Now      func() time.Time

	once sync.Once
	kick chan struct{}
}

func (w *Writer) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

// Write signs and stores a checkpoint of the current ledger head. It refuses
// (ErrRolledBack) when the ledger does not extend the previous checkpoint, so
// it never signs a rolled-back or forked ledger.
func (w *Writer) Write(ctx context.Context) (Checkpoint, error) {
	if w.Retain <= 0 {
		return Checkpoint{}, errors.New("checkpoint: Retain must be set")
	}
	if id, err := w.Ledger.ID(ctx); err != nil {
		return Checkpoint{}, fmt.Errorf("ledger unavailable: %w", err)
	} else if id != w.LedgerID {
		return Checkpoint{}, fmt.Errorf("%w: ledger identity %s, expected %s", ErrInvalid, id, w.LedgerID)
	}
	now := w.now()
	prev, err := newest(ctx, w.WORM, w.Prefix, w.Pub, w.LedgerID, now, writerSkew)
	if errors.Is(err, ErrNotFound) {
		prev, err = Checkpoint{Hash: make([]byte, 32)}, nil
	}
	if err != nil {
		return Checkpoint{}, err
	}
	var after []byte
	if prev.Seq > 0 {
		after = prev.Hash
	}
	entries, err := w.Ledger.Since(ctx, prev.Seq, after)
	if errors.Is(err, ledger.ErrGap) || errors.Is(err, ledger.ErrTampered) {
		return Checkpoint{}, fmt.Errorf("%w: %v", ErrRolledBack, err)
	}
	if err != nil {
		return Checkpoint{}, err
	}
	c := Checkpoint{LedgerID: w.LedgerID, Counter: prev.Counter + 1, Seq: prev.Seq, Hash: prev.Hash, At: now.UnixMicro()}
	if n := len(entries); n > 0 {
		c.Seq, c.Hash = entries[n-1].Seq, entries[n-1].Hash
	}
	if c.Sig, err = w.Signer.Sign(ctx, c.signed()); err != nil {
		return Checkpoint{}, fmt.Errorf("checkpoint: sign: %w", err)
	}
	if !Verify(w.Pub, c.signed(), c.Sig) {
		return Checkpoint{}, errors.New("checkpoint: signer output does not verify with the configured public key")
	}
	body, err := json.Marshal(c)
	if err != nil {
		return Checkpoint{}, err
	}
	return c, w.WORM.PutOnce(ctx, nameFor(w.Prefix, c.Counter), body, now.Add(w.Retain))
}

// Notify asks Run for a checkpoint now (non-blocking; bursts coalesce into one write).
func (w *Writer) Notify() {
	w.once.Do(func() { w.kick = make(chan struct{}, 1) })
	select {
	case w.kick <- struct{}{}:
	default:
	}
}

// Run writes a checkpoint every interval and after each Notify until ctx ends.
// Failures go to onErr; decisions close on their own once the newest
// checkpoint is older than the Anchor's MaxAge.
func (w *Writer) Run(ctx context.Context, every time.Duration, onErr func(error)) {
	w.once.Do(func() { w.kick = make(chan struct{}, 1) })
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, err := w.Write(ctx); err != nil && onErr != nil {
			onErr(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-w.kick:
		}
	}
}

// Anchor is the reader used on every decision and reconciliation.
type Anchor struct {
	WORM     WORM
	Pub      crypto.PublicKey
	LedgerID string
	Prefix   string
	MaxAge   time.Duration // the newest checkpoint must be younger: bounds WORM and writer outages
	MaxSkew  time.Duration // tolerated writer-clock lead
	Refresh  time.Duration // WORM is re-read at most this often
	Now      func() time.Time

	mu   sync.Mutex
	cur  *Checkpoint
	read time.Time
}

// Latest returns the newest verified checkpoint, failing closed when it
// cannot be verified, goes backwards (an older checkpoint after a newer one,
// or none after some), or is older than MaxAge. While WORM is unreachable the
// last verified checkpoint is used until it is MaxAge old.
func (a *Anchor) Latest(ctx context.Context) (Checkpoint, error) {
	if a.MaxAge <= 0 {
		return Checkpoint{}, errors.New("checkpoint: MaxAge must be set")
	}
	now := time.Now()
	if a.Now != nil {
		now = a.Now()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cur == nil || now.Sub(a.read) >= a.Refresh || now.Before(a.read) {
		// a.read advances only on success or a transport error, so after a
		// verification failure every call re-reads (and fails) instead of
		// falling back to the cache.
		c, err := newest(ctx, a.WORM, a.Prefix, a.Pub, a.LedgerID, now, a.MaxSkew)
		switch {
		case err == nil && a.cur != nil && (c.Counter < a.cur.Counter || c.Seq < a.cur.Seq):
			return Checkpoint{}, fmt.Errorf("%w: WORM returned counter %d seq %d after counter %d seq %d", ErrInvalid, c.Counter, c.Seq, a.cur.Counter, a.cur.Seq)
		case err == nil && a.cur != nil && c.Counter == a.cur.Counter && (c.Seq != a.cur.Seq || !bytes.Equal(c.Hash, a.cur.Hash)):
			return Checkpoint{}, fmt.Errorf("%w: two different checkpoints with counter %d", ErrInvalid, c.Counter)
		case err == nil:
			a.cur, a.read = &c, now
		case errors.Is(err, ErrNotFound) && a.cur != nil:
			return Checkpoint{}, fmt.Errorf("%w: checkpoints disappeared from WORM", ErrInvalid)
		case errors.Is(err, ErrInvalid) || a.cur == nil:
			return Checkpoint{}, err
		default:
			// WORM unreachable: use the cached checkpoint, bounded by MaxAge.
			a.read = now
		}
	}
	c := *a.cur
	if age := now.Sub(time.UnixMicro(c.At)); age > a.MaxAge {
		return Checkpoint{}, fmt.Errorf("%w: %s old (max %s)", ErrStale, age.Round(time.Millisecond), a.MaxAge)
	}
	return c, nil
}

// Check fails closed unless the ledger, whose current head the caller just
// read from an authenticated answer, contains the newest checkpoint: head ≥
// its seq AND the entry at that seq has the checkpointed hash and a valid MAC.
func (a *Anchor) Check(ctx context.Context, st ledger.Store, head int64) error {
	c, err := a.Latest(ctx)
	if err != nil {
		return err
	}
	if head < c.Seq {
		return fmt.Errorf("%w: ledger head %d < checkpoint seq %d (counter %d)", ErrRolledBack, head, c.Seq, c.Counter)
	}
	if c.Seq == 0 {
		return nil
	}
	return contains(ctx, st, c)
}

// contains verifies the ledger entry at c.Seq (hash recomputed, MAC checked) and that its hash is c.Hash.
func contains(ctx context.Context, st ledger.Store, c Checkpoint) error {
	if len(st.Key) < 32 {
		return errors.New("checkpoint: ledger verification key not configured")
	}
	var e ledger.Entry
	err := st.Pool.QueryRow(ctx, `SELECT seq, tenant_id::text, kind, target_id::text, detail, at, prev_hash, hash, mac
		FROM entries WHERE seq = $1`, c.Seq).Scan(&e.Seq, &e.TenantID, &e.Kind, &e.TargetID, &e.Detail, &e.At, &e.PrevHash, &e.Hash, &e.MAC)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: entry %d missing", ErrRolledBack, c.Seq)
	}
	if err != nil {
		return fmt.Errorf("ledger unavailable: %w", err)
	}
	txt := e.Canonical()
	h := sha256.Sum256(append(append([]byte{}, e.PrevHash...), txt...))
	m := hmac.New(sha256.New, st.Key)
	m.Write([]byte(txt))
	if !bytes.Equal(h[:], e.Hash) || !hmac.Equal(m.Sum(nil), e.MAC) {
		return fmt.Errorf("%w: entry %d not authentic", ledger.ErrTampered, c.Seq)
	}
	if !bytes.Equal(e.Hash, c.Hash) {
		return fmt.Errorf("%w: entry %d differs from the checkpoint (forked ledger)", ErrRolledBack, c.Seq)
	}
	return nil
}
