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
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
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

// VerifyPrefix checks, inside the ledger database, that entries 1..seq form an
// unbroken hash chain from genesis: contiguous seqs, each prev_hash equal to
// the previous row's hash, each hash recomputed from the row's content, and
// the hash at seq equal to want (from a signed checkpoint). A row pasted on
// top of an older ledger, a missing or edited row below seq, or a forked
// chain fails. Cost: one O(seq) scan in the ledger database, constant
// transfer. It trusts the ledger's SQL engine to evaluate the query (an
// operator who can rewrite ledger functions/catalog is out of scope).
func VerifyPrefix(ctx context.Context, st ledger.Store, seq int64, want []byte) error {
	if seq == 0 {
		return nil
	}
	var n int64
	var ok bool
	var at []byte
	err := st.Pool.QueryRow(ctx, `SELECT count(*), coalesce(bool_and(ok), false), (SELECT hash FROM entries WHERE seq = $1)
		FROM (SELECT e.seq = row_number() OVER w
		         AND e.prev_hash = coalesce(lag(e.hash) OVER w, pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex'))
		         AND e.hash = pg_catalog.sha256(e.prev_hash || pg_catalog.convert_to(e.seq::text || '|' || e.tenant_id::text || '|' || e.kind
		             || '|' || e.target_id::text || '|' || e.detail || '|' || (EXTRACT(epoch FROM e.at) * 1000000)::int8::text, 'UTF8')) AS ok
		      FROM entries e WHERE e.seq <= $1 WINDOW w AS (ORDER BY e.seq)) x`, seq).Scan(&n, &ok, &at)
	if err != nil {
		return fmt.Errorf("ledger unavailable: %w", err)
	}
	if n != seq || !ok || !bytes.Equal(at, want) {
		return fmt.Errorf("%w: ledger entries 1..%d are not the checkpointed chain (rows %d, linked %v)", ErrRolledBack, seq, n, ok)
	}
	return nil
}

// Writer is the only component that writes checkpoints. Run one per ledger;
// concurrent writers are safe (put-once on the counter) but waste work.
type Writer struct {
	WORM         WORM
	Signer       Signer
	Pub          crypto.PublicKey // the signer's public key: checks the previous checkpoint and our own signature
	Ledger       ledger.Store     // with Key: the chain since the previous checkpoint is verified before signing
	LedgerID     string
	Prefix       string        // must end with '/'
	Retain       time.Duration // WORM retention per checkpoint; must exceed ReaderMaxAge
	ReaderMaxAge time.Duration // the readers' Anchor.MaxAge
	// Bootstrap allows the very first checkpoint when the prefix is empty.
	// A one-time human action: otherwise an empty prefix (wrong bucket,
	// deleted objects) would make the writer sign whatever ledger it sees. On
	// a ledger that already has entries it also needs BootstrapHead: the head
	// hash a human inspected and approved; any other head is refused.
	Bootstrap     bool
	BootstrapHead []byte
	Now           func() time.Time
	OnWrite       func(Checkpoint) // called by Run after each stored checkpoint (logging)
	// WriteTimeout bounds one Write in Run (ledger checks, KMS sign, WORM put);
	// default 30 s, so a hung KMS or WORM cannot stall the writer forever.
	WriteTimeout time.Duration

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
// (ErrRolledBack) unless entries 1..prev.Seq are exactly the chain of the
// previous signed checkpoint (VerifyPrefix) and the entries after it extend
// it (MACs and hashes checked), so it does not sign a rolled-back, pasted or
// forked ledger.
func (w *Writer) Write(ctx context.Context) (Checkpoint, error) {
	switch {
	case w.ReaderMaxAge <= 0 || w.Retain <= w.ReaderMaxAge:
		return Checkpoint{}, errors.New("checkpoint: Retain must be set and exceed ReaderMaxAge")
	case !strings.HasSuffix(w.Prefix, "/"):
		return Checkpoint{}, errors.New("checkpoint: Prefix must end with '/'")
	}
	if id, err := w.Ledger.ID(ctx); err != nil {
		return Checkpoint{}, fmt.Errorf("ledger unavailable: %w", err)
	} else if id != w.LedgerID {
		return Checkpoint{}, fmt.Errorf("%w: ledger identity %s, expected %s", ErrInvalid, id, w.LedgerID)
	}
	now := w.now()
	prev, err := newest(ctx, w.WORM, w.Prefix, w.Pub, w.LedgerID, now, writerSkew)
	if errors.Is(err, ErrNotFound) && w.Bootstrap {
		if err := w.checkBootstrapHead(ctx); err != nil {
			return Checkpoint{}, err
		}
		prev, err = Checkpoint{Hash: make([]byte, 32)}, nil
	} else if errors.Is(err, ErrNotFound) {
		return Checkpoint{}, fmt.Errorf("%w: refusing to start a new chain without Bootstrap", err)
	}
	if err != nil {
		return Checkpoint{}, err
	}
	if err := VerifyPrefix(ctx, w.Ledger, prev.Seq, prev.Hash); err != nil {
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
	if err := w.WORM.PutOnce(ctx, nameFor(w.Prefix, c.Counter), body, now.Add(w.Retain)); err != nil {
		return Checkpoint{}, err
	}
	return c, nil
}

func (w *Writer) checkBootstrapHead(ctx context.Context) error {
	entries, err := w.Ledger.Since(ctx, 0, nil)
	if err != nil {
		return fmt.Errorf("checkpoint: bootstrap: %w", err)
	}
	if n := len(entries); n > 0 && !bytes.Equal(entries[n-1].Hash, w.BootstrapHead) {
		return fmt.Errorf("checkpoint: bootstrap refused: ledger head %d hash %x is not the approved BootstrapHead %x", entries[n-1].Seq, entries[n-1].Hash, w.BootstrapHead)
	}
	return nil
}

// Notify asks Run for a checkpoint now (non-blocking). Bursts coalesce: at
// most one write in flight plus one pending, whatever the number of appends.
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
		wt := w.WriteTimeout
		if wt <= 0 {
			wt = 30 * time.Second
		}
		wctx, cancel := context.WithTimeout(ctx, wt)
		c, err := w.Write(wctx)
		cancel()
		if err != nil && onErr != nil {
			onErr(err)
		} else if err == nil && w.OnWrite != nil {
			w.OnWrite(c)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-w.kick:
		}
	}
}

// ChainSource returns verified ledger entries after seq (ledger.Store.Since).
type ChainSource interface {
	Since(ctx context.Context, seq int64, afterHash []byte) ([]ledger.Entry, error)
}

// HashChain is a ChainSource that needs no ledger key: it verifies sequence
// and hash links only. That suffices for the Anchor, whose chain must end in
// the hash of a signed checkpoint. Use it where the process holds only the
// ledger STATE key (e.g. the decision service).
type HashChain struct{ Pool *pgxpool.Pool }

func (h HashChain) Since(ctx context.Context, seq int64, after []byte) ([]ledger.Entry, error) {
	prev := make([]byte, 32)
	if seq > 0 {
		prev = after
	}
	rows, err := h.Pool.Query(ctx, `SELECT seq, tenant_id::text, kind, target_id::text, detail, at, prev_hash, hash
		FROM entries WHERE seq >= $1 ORDER BY seq`, max(seq, 1))
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (e ledger.Entry, err error) {
		err = r.Scan(&e.Seq, &e.TenantID, &e.Kind, &e.TargetID, &e.Detail, &e.At, &e.PrevHash, &e.Hash)
		return
	})
	if err != nil {
		return nil, err
	}
	if seq > 0 {
		if len(all) == 0 || all[0].Seq != seq {
			return nil, fmt.Errorf("%w: seq %d", ledger.ErrGap, seq)
		}
		if !bytes.Equal(all[0].Hash, after) {
			return nil, fmt.Errorf("%w: seq %d differs from the verified hash", ledger.ErrTampered, seq)
		}
		all = all[1:]
	}
	for i, e := range all {
		if e.Seq != seq+int64(i)+1 {
			return nil, fmt.Errorf("%w: expected seq %d, got %d", ledger.ErrGap, seq+int64(i)+1, e.Seq)
		}
		sum := sha256.Sum256(append(append([]byte{}, prev...), e.Canonical()...))
		if !bytes.Equal(e.PrevHash, prev) || !bytes.Equal(sum[:], e.Hash) {
			return nil, fmt.Errorf("%w at seq %d", ledger.ErrTampered, e.Seq)
		}
		prev = e.Hash
	}
	return all, nil
}

// Anchor is the reader used on every decision and reconciliation. It keeps,
// in process memory only, every ledger entry up to the newest checkpoint,
// verified from genesis against the signed checkpoints (never against values
// from the main DB or the ledger's own stored hashes). Decisions compare the
// ledger's live answer with that memory, so a ledger rebuilt underneath (old
// backup plus pasted rows, or a re-appended fork) cannot drop a fact.
//
// ponytail: memory and the cold-start scan grow with the ledger (O(entries));
// add segment snapshots signed alongside checkpoints when that matters.
type Anchor struct {
	WORM     WORM
	Pub      crypto.PublicKey
	LedgerID string
	Prefix   string        // must end with '/'
	Ledger   ChainSource   // ledger.Store with Key: used to extend the verified chain
	MaxAge   time.Duration // the newest checkpoint must be younger: bounds WORM and writer outages
	MaxSkew  time.Duration // tolerated writer-clock lead (> 0)
	Refresh  time.Duration // WORM is re-read at most this often (> 0, ≤ MaxAge/4)
	Timeout  time.Duration // bound on one warm refresh (WORM read + chain extension); default 2 s
	// ColdStartTimeout bounds the first refresh, which verifies the whole
	// ledger from genesis; default 10 min. Call Sync at process start to warm up.
	ColdStartTimeout time.Duration
	Now              func() time.Time

	mu      sync.RWMutex
	cur     *Checkpoint
	read    time.Time // when cur was last confirmed (monotonic when Now is nil)
	bad     error     // sticky integrity failure: denies until a later refresh verifies
	lastErr error     // last refresh failure while nothing is verified yet (not sticky)
	seq     int64     // verified chain: entries 1..seq, ending in hash
	hash    []byte
	facts   map[string][]ledger.Fact // verified entries by target id (append-only)

	flightMu sync.Mutex
	flight   chan struct{} // closed when the single in-flight refresh ends
}

func (a *Anchor) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Anchor) validate() error {
	switch {
	case a.MaxAge <= 0 || a.MaxSkew <= 0 || a.Refresh <= 0 || a.Refresh > a.MaxAge/4:
		return errors.New("checkpoint: Anchor needs MaxAge > 0, MaxSkew > 0 and 0 < Refresh <= MaxAge/4")
	case !strings.HasSuffix(a.Prefix, "/"):
		return errors.New("checkpoint: Prefix must end with '/'")
	case a.Ledger == nil:
		return errors.New("checkpoint: Anchor needs the ledger")
	}
	return nil
}

// Snapshot is the verified state one decision is checked against. Take it
// BEFORE reading the ledger head, so a checkpoint written concurrently can
// never be newer than the head the decision reads (no false rollback alarm).
type Snapshot struct {
	a    *Anchor
	Seq  int64
	hash []byte // chain hash at Seq, captured with it
}

// Snapshot returns the newest verified checkpoint state, failing closed when
// the checkpoint cannot be verified, goes backwards, does not match the
// ledger chain, or is older than MaxAge.
//
// Refreshes are single-flight and run detached, bounded by Timeout (or
// ColdStartTimeout before the first success). A warm caller never waits: it
// uses the cached state, bounded by MaxAge. A caller with nothing verified
// (cold, after an integrity failure, or with a cached checkpoint already older
// than MaxAge) waits for the in-flight refresh up to its own ctx deadline,
// then denies.
func (a *Anchor) Snapshot(ctx context.Context) (Snapshot, error) {
	if err := a.validate(); err != nil {
		return Snapshot{}, err
	}
	now := a.now()
	a.mu.RLock()
	// A cache whose checkpoint is already older than MaxAge is not "warm": the
	// caller waits for the refresh (bounded by its ctx) instead of being denied
	// on the first request after an idle period longer than MaxAge.
	ready := a.cur != nil && a.bad == nil && now.Sub(time.UnixMicro(a.cur.At)) <= a.MaxAge
	due := !ready || now.Sub(a.read) >= a.Refresh || now.Before(a.read)
	a.mu.RUnlock()
	if due {
		ch := a.startRefresh(now)
		if !ready {
			select {
			case <-ch:
			case <-ctx.Done():
				return Snapshot{}, fmt.Errorf("checkpoint: anchor not ready (refresh in progress): %w", ctx.Err())
			}
			now = a.now() // the age check uses the time after the wait
		}
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	switch {
	case a.bad != nil:
		return Snapshot{}, a.bad
	case a.cur == nil && a.lastErr != nil:
		return Snapshot{}, a.lastErr
	case a.cur == nil:
		return Snapshot{}, fmt.Errorf("%w: no checkpoint verified yet", ErrNotFound)
	}
	if age := now.Sub(time.UnixMicro(a.cur.At)); age > a.MaxAge {
		return Snapshot{}, fmt.Errorf("%w: %s old (max %s)", ErrStale, age.Round(time.Millisecond), a.MaxAge)
	}
	return Snapshot{a: a, Seq: a.seq, hash: a.hash}, nil
}

// Sync runs (or joins) a refresh and waits for it: use it to warm up at
// process start (e.g. go anchor.Sync(ctx)) so the from-genesis verification
// is done before decisions arrive.
func (a *Anchor) Sync(ctx context.Context) error {
	if err := a.validate(); err != nil {
		return err
	}
	select {
	case <-a.startRefresh(a.now()):
	case <-ctx.Done():
		return ctx.Err()
	}
	_, err := a.Snapshot(ctx)
	return err
}

// Latest returns the newest verified checkpoint (Snapshot plus its contents).
func (a *Anchor) Latest(ctx context.Context) (Checkpoint, error) {
	if _, err := a.Snapshot(ctx); err != nil {
		return Checkpoint{}, err
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return *a.cur, nil
}

// startRefresh starts a refresh unless one is in flight, and returns the
// channel closed when that refresh ends. Only the starter clears the flight.
func (a *Anchor) startRefresh(now time.Time) chan struct{} {
	a.flightMu.Lock()
	defer a.flightMu.Unlock()
	if a.flight != nil {
		return a.flight
	}
	ch := make(chan struct{})
	a.flight = ch
	a.mu.RLock()
	cold := a.cur == nil
	a.mu.RUnlock()
	t := a.Timeout
	if t <= 0 {
		t = 2 * time.Second
	}
	if cold {
		if t = a.ColdStartTimeout; t <= 0 {
			t = 10 * time.Minute
		}
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), t)
		a.refresh(ctx, now)
		cancel()
		a.flightMu.Lock()
		a.flight = nil
		a.flightMu.Unlock()
		close(ch)
	}()
	return ch
}

// refresh runs only inside the single flight: the monotonicity checks and the
// extension see the state no other refresh can change meanwhile.
func (a *Anchor) refresh(ctx context.Context, now time.Time) {
	c, err := newest(ctx, a.WORM, a.Prefix, a.Pub, a.LedgerID, now, a.MaxSkew)
	a.mu.RLock()
	cur := a.cur
	a.mu.RUnlock()
	switch {
	case err == nil && cur != nil && (c.Counter < cur.Counter || c.Seq < cur.Seq):
		err = fmt.Errorf("%w: WORM returned counter %d seq %d after counter %d seq %d", ErrInvalid, c.Counter, c.Seq, cur.Counter, cur.Seq)
	case err == nil && cur != nil && c.Counter == cur.Counter && (c.Seq != cur.Seq || !bytes.Equal(c.Hash, cur.Hash)):
		err = fmt.Errorf("%w: two different checkpoints with counter %d", ErrInvalid, c.Counter)
	case errors.Is(err, ErrNotFound) && cur != nil:
		err = fmt.Errorf("%w: checkpoints disappeared from WORM", ErrInvalid)
	}
	if err == nil {
		err = a.extend(ctx, c)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case err == nil:
		a.cur, a.read, a.bad, a.lastErr = &c, now, nil, nil
	case errors.Is(err, ErrInvalid) || errors.Is(err, ErrRolledBack) || errors.Is(err, ledger.ErrTampered):
		a.bad = err // integrity: sticky
	case a.cur == nil:
		a.lastErr = err // not ready yet (timeout, unreachable, nothing stored): retried by the next call
	default:
		a.read = now // WORM or ledger unreachable: keep the cache, bounded by MaxAge
	}
}

// extend verifies the ledger entries after the in-memory chain up to c.Seq,
// linked from the in-memory hash (not from any stored value), ending in c.Hash.
func (a *Anchor) extend(ctx context.Context, c Checkpoint) error {
	a.mu.RLock()
	seq, hash := a.seq, a.hash
	a.mu.RUnlock()
	if hash == nil {
		hash = make([]byte, 32)
	}
	if c.Seq < seq {
		return fmt.Errorf("%w: checkpoint seq %d below verified %d", ErrInvalid, c.Seq, seq)
	}
	if c.Seq == seq {
		if !bytes.Equal(c.Hash, hash) {
			return fmt.Errorf("%w: checkpoint at seq %d differs from the verified chain", ErrRolledBack, seq)
		}
		return nil
	}
	var after []byte
	if seq > 0 {
		after = hash
	}
	entries, err := a.Ledger.Since(ctx, seq, after)
	var pe *pgconn.PgError
	switch {
	case errors.Is(err, ledger.ErrGap) || errors.Is(err, ledger.ErrTampered):
		return fmt.Errorf("%w: %v", ErrRolledBack, err)
	case errors.As(err, &pe) && pe.Code == "42501":
		// The ledger answers decisions but refuses the verification read: a
		// deliberate split, treated as an integrity failure, not an outage.
		return fmt.Errorf("%w: ledger refused the chain verification read: %v", ErrInvalid, err)
	case err != nil:
		return fmt.Errorf("ledger unavailable: %w", err)
	}
	n := int(c.Seq - seq)
	if len(entries) < n {
		return fmt.Errorf("%w: ledger head %d < checkpoint seq %d (counter %d)", ErrRolledBack, seq+int64(len(entries)), c.Seq, c.Counter)
	}
	if !bytes.Equal(entries[n-1].Hash, c.Hash) {
		return fmt.Errorf("%w: entry %d differs from the checkpoint (forked ledger)", ErrRolledBack, c.Seq)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.facts == nil {
		a.facts = map[string][]ledger.Fact{}
	}
	for _, e := range entries[:n] {
		a.facts[e.TargetID] = append(a.facts[e.TargetID], ledger.Fact{Seq: e.Seq, TenantID: e.TenantID, Kind: e.Kind, TargetID: e.TargetID, Detail: e.Detail})
	}
	a.seq, a.hash = c.Seq, c.Hash
	return nil
}

// Verify fails closed unless the ledger's authenticated answer for targets
// (head and facts, read AFTER the snapshot was taken) contains the verified
// chain: head ≥ the snapshot seq, and the facts with seq ≤ it are exactly
// the verified entries about those targets (none missing, none extra, none changed).
func (s Snapshot) Verify(head int64, targets []string, facts []ledger.Fact) error {
	if s.a == nil {
		return errors.New("checkpoint: empty snapshot")
	}
	if head < s.Seq {
		return fmt.Errorf("%w: ledger head %d < checkpoint seq %d", ErrRolledBack, head, s.Seq)
	}
	var want []ledger.Fact
	seen := map[string]bool{}
	s.a.mu.RLock()
	for _, t := range targets {
		if seen[t] {
			continue
		}
		seen[t] = true
		for _, f := range s.a.facts[t] {
			if f.Seq <= s.Seq {
				want = append(want, f)
			}
		}
	}
	s.a.mu.RUnlock()
	sort.Slice(want, func(i, j int) bool { return want[i].Seq < want[j].Seq })
	var got []ledger.Fact
	for _, f := range facts {
		if f.Seq <= s.Seq {
			got = append(got, f)
		}
	}
	if len(got) != len(want) {
		return fmt.Errorf("%w: ledger reports %d facts up to seq %d for these targets, the verified chain has %d", ErrRolledBack, len(got), s.Seq, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			return fmt.Errorf("%w: ledger fact at seq %d differs from the verified chain", ErrRolledBack, want[i].Seq)
		}
	}
	return nil
}

// VerifyLedger checks, for reconciliation, that the ledger's entries 1..Seq
// are the verified chain (VerifyPrefix against the in-memory hash) and that
// its head is not behind.
func (s Snapshot) VerifyLedger(ctx context.Context, st ledger.Store, head int64) error {
	if s.a == nil {
		return errors.New("checkpoint: empty snapshot")
	}
	if head < s.Seq {
		return fmt.Errorf("%w: ledger head %d < checkpoint seq %d", ErrRolledBack, head, s.Seq)
	}
	return VerifyPrefix(ctx, st, s.Seq, s.hash)
}

// AnchorStatus is a read-only health view of an Anchor for readiness probes
// and admin consoles. It performs no WORM or ledger access.
type AnchorStatus struct {
	Ready        bool          `json:"ready"` // a verified checkpoint younger than MaxAge, no integrity failure
	Counter      uint64        `json:"counter,omitempty"`
	Seq          int64         `json:"seq,omitempty"`
	CheckpointAt time.Time     `json:"checkpoint_at,omitzero"`
	Age          time.Duration `json:"age_ns,omitempty"`
	Error        string        `json:"error,omitempty"` // integrity failure, staleness or "not verified yet"
}

// Status reports the anchor state as of now. Ready=false means decisions deny.
func (a *Anchor) Status() AnchorStatus {
	now := a.now()
	a.mu.RLock()
	defer a.mu.RUnlock()
	var s AnchorStatus
	if a.cur != nil {
		s.Counter, s.Seq = a.cur.Counter, a.seq
		s.CheckpointAt = time.UnixMicro(a.cur.At).UTC()
		s.Age = now.Sub(s.CheckpointAt)
	}
	switch {
	case a.bad != nil:
		s.Error = a.bad.Error()
	case a.cur == nil && a.lastErr != nil:
		s.Error = a.lastErr.Error()
	case a.cur == nil:
		s.Error = ErrNotFound.Error() + ": no checkpoint verified yet"
	case s.Age > a.MaxAge:
		s.Error = fmt.Sprintf("%v: %s old (max %s)", ErrStale, s.Age.Round(time.Millisecond), a.MaxAge)
	default:
		s.Ready = true
	}
	return s
}
