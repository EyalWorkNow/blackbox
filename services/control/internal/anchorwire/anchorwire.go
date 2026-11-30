// Package anchorwire turns environment configuration into the ROLLBACK anchor
// (ADR-0010) of a running process: a checkpoint.Anchor checked on every
// key-release decision and every reconciliation, and, in the reconciler
// process, the checkpoint.Writer that keeps the newest signed checkpoint fresh.
//
// The anchor is mandatory. The only way to run without it is
// <P>ROLLBACK_ANCHOR=disabled-dev-only, which is accepted only when <P>ENV is
// explicitly dev or test. Any missing or inconsistent setting refuses start-up.
//
// Wired adapters: S3 Object Lock WORM (verified locally against RustFS only)
// and the OpenBao transit or DEV Ed25519 signers. AWS KMS, Cloud KMS and GCS
// adapters exist in package checkpoint but are compile-only and NOT wired:
// configuring them refuses start-up rather than pretending.
package anchorwire

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Disabled is the only accepted value that turns the anchor off.
const Disabled = "disabled-dev-only"

// Role selects which settings a process needs.
type Role int

const (
	Reader Role = iota // decisions only (bbkasdecide serve): WORM read + pinned key
	Writer             // reconciler: reader settings + signer + retention
)

// Config is the validated anchor configuration of one process.
type Config struct {
	Env      string // dev | test | prod (anything other than exactly dev/test)
	Disabled bool   // only ever true in dev/test

	Endpoint, Region, Bucket, Prefix string
	AccessKey, SecretKey             string
	LedgerID                         string
	Pub                              crypto.PublicKey

	MaxAge, MaxSkew, Refresh, Timeout, ColdStart time.Duration

	// Writer role only.
	Signer   string // dev-ed25519 | openbao-transit
	signer   checkpoint.Signer
	Retain   time.Duration
	Interval time.Duration // periodic checkpoint
	Watch    time.Duration // ledger head poll: a checkpoint soon after any append, from any process
	// WriteTimeout bounds one checkpoint write (ledger scan + sign + put).
	WriteTimeout time.Duration
	BaoAddr      string
}

func isDev(env string) bool { return env == "dev" || env == "test" }

// Production bounds (outside dev/test).
const (
	MinRetain    = 30 * 24 * time.Hour
	MaxMaxAge    = 15 * time.Minute
	MaxMaxSkew   = 2 * time.Minute
	MaxColdStart = 30 * time.Minute
)

var (
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cpNameRe = regexp.MustCompile(`^[0-9]{20}$`) // checkpoint object names (checkpoint.nameFor)
)

func or(err, def error) error {
	if err != nil {
		return err
	}
	return def
}

// Load reads <p>ENV, <p>ROLLBACK_ANCHOR, <p>LEDGER_ID and <p>ANCHOR_* (p is
// "BBKD_" or "BLACKBOX_"). It returns an error for every setting that is
// missing, malformed or not allowed in the environment, so the caller refuses
// to start. A disabled anchor is returned as Config{Disabled: true}; the
// caller must log it loudly.
func Load(lookup func(string) (string, bool), p string, role Role) (Config, error) {
	get := func(k string) string { v, _ := lookup(p + k); return strings.TrimSpace(v) }
	// Shared rule for dev-only escape hatches: only exactly "dev" or "test" is
	// development; anything else (unset, prod, staging, typos) is production.
	c := Config{Env: "prod"}
	if e := get("ENV"); isDev(e) {
		c.Env = e
	}
	switch mode := get("ROLLBACK_ANCHOR"); {
	case mode == Disabled && isDev(c.Env):
		return Config{Env: c.Env, Disabled: true}, nil
	case mode == Disabled:
		return Config{}, fmt.Errorf("%sROLLBACK_ANCHOR=%s refused: allowed only when %sENV is dev or test (got %s)", p, Disabled, p, c.Env)
	case mode != "worm":
		return Config{}, fmt.Errorf("%sROLLBACK_ANCHOR must be \"worm\" (or %q in dev/test only)", p, Disabled)
	}
	var errs []error
	req := func(k string) string {
		v := get(k)
		if v == "" {
			errs = append(errs, fmt.Errorf("%s%s is required", p, k))
		}
		return v
	}
	dur := func(k string, def time.Duration) time.Duration {
		v := get(k)
		if v == "" {
			return def
		}
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			errs = append(errs, fmt.Errorf("%s%s must be a positive duration", p, k))
		}
		return d
	}
	c.Endpoint, c.Region = get("ANCHOR_WORM_ENDPOINT"), get("ANCHOR_WORM_REGION")
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	c.Bucket, c.Prefix = req("ANCHOR_WORM_BUCKET"), req("ANCHOR_WORM_PREFIX")
	if f := req("ANCHOR_WORM_CREDENTIALS_FILE"); f != "" {
		var err error
		if c.AccessKey, c.SecretKey, err = readCredentials(f); err != nil {
			errs = append(errs, fmt.Errorf("%sANCHOR_WORM_CREDENTIALS_FILE: %w", p, err))
		}
	}
	c.LedgerID = req("LEDGER_ID")
	if c.LedgerID != "" && !uuidRe.MatchString(c.LedgerID) {
		errs = append(errs, fmt.Errorf("%sLEDGER_ID must be a canonical lowercase UUID", p))
	}
	// The prefix is bound to the (signed) ledger identity: <base>/<ledger id>/.
	if c.Prefix != "" && c.LedgerID != "" && (!strings.HasSuffix(c.Prefix, "/"+c.LedgerID+"/") || len(c.Prefix) == len(c.LedgerID)+2) {
		errs = append(errs, fmt.Errorf("%sANCHOR_WORM_PREFIX must be <base>/<%sLEDGER_ID>/ (got %q)", p, p, c.Prefix))
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		switch {
		case err != nil || u.Host == "":
			errs = append(errs, fmt.Errorf("%sANCHOR_WORM_ENDPOINT is not a URL", p))
		case u.Scheme != "https" && !(isDev(c.Env) && u.Scheme == "http"):
			errs = append(errs, fmt.Errorf("%sANCHOR_WORM_ENDPOINT must be https outside dev/test", p))
		}
	}
	if pk := req("ANCHOR_PUBLIC_KEY"); pk != "" {
		k, err := parsePub(pk)
		if err != nil {
			errs = append(errs, fmt.Errorf("%sANCHOR_PUBLIC_KEY: %w", p, err))
		}
		c.Pub = k
	}
	c.MaxAge = dur("ANCHOR_MAX_AGE", 60*time.Second)
	c.MaxSkew = dur("ANCHOR_MAX_SKEW", 5*time.Second)
	c.Refresh = dur("ANCHOR_REFRESH", time.Second)
	c.Timeout = dur("ANCHOR_TIMEOUT", 2*time.Second)
	c.ColdStart = dur("ANCHOR_COLD_START_TIMEOUT", 10*time.Minute)
	if c.Refresh > c.MaxAge/4 {
		errs = append(errs, fmt.Errorf("%sANCHOR_REFRESH must be <= ANCHOR_MAX_AGE/4", p))
	}
	if !isDev(c.Env) { // production bounds: a lax value silently widens the rollback window
		for _, b := range []struct {
			k        string
			v, limit time.Duration
		}{{"ANCHOR_MAX_AGE", c.MaxAge, MaxMaxAge}, {"ANCHOR_MAX_SKEW", c.MaxSkew, MaxMaxSkew}, {"ANCHOR_COLD_START_TIMEOUT", c.ColdStart, MaxColdStart},
			{"ANCHOR_TIMEOUT", c.Timeout, c.MaxAge / 4}} {
			if b.v > b.limit {
				errs = append(errs, fmt.Errorf("%s%s=%s exceeds the production ceiling %s", p, b.k, b.v, b.limit))
			}
		}
	}
	if role == Writer {
		c.Retain = dur("ANCHOR_RETAIN", 30*24*time.Hour)
		c.Interval = dur("ANCHOR_INTERVAL", 10*time.Second)
		c.Watch = dur("ANCHOR_WATCH", time.Second)
		c.WriteTimeout = dur("ANCHOR_WRITE_TIMEOUT", 30*time.Second)
		if c.Watch > c.Interval {
			errs = append(errs, fmt.Errorf("%sANCHOR_WATCH must be <= ANCHOR_INTERVAL", p))
		}
		// One write runs VerifyPrefix, an O(ledger entries) scan: large ledgers
		// need more than the default, but a write may never outlast the reader's
		// staleness bound (production: half of it).
		if limit := c.MaxAge / 2; !isDev(c.Env) && c.WriteTimeout > limit || c.WriteTimeout >= c.MaxAge {
			errs = append(errs, fmt.Errorf("%sANCHOR_WRITE_TIMEOUT=%s must be below ANCHOR_MAX_AGE (production: <= ANCHOR_MAX_AGE/2)", p, c.WriteTimeout))
		}
		if c.Retain <= c.MaxAge {
			errs = append(errs, fmt.Errorf("%sANCHOR_RETAIN must exceed ANCHOR_MAX_AGE", p))
		}
		if !isDev(c.Env) {
			// Retention must outlive the DB/ledger backups an operator could restore.
			// ANCHOR_RETAIN_MIN can raise the floor (e.g. to the backup retention), never lower it.
			floor := max(dur("ANCHOR_RETAIN_MIN", MinRetain), MinRetain)
			if c.Retain < floor {
				errs = append(errs, fmt.Errorf("%sANCHOR_RETAIN=%s is below the production floor %s", p, c.Retain, floor))
			}
		}
		if c.Interval >= c.MaxAge/2 {
			errs = append(errs, fmt.Errorf("%sANCHOR_INTERVAL must be below ANCHOR_MAX_AGE/2 (one missed checkpoint must not stall decisions)", p))
		}
		c.Signer = req("ANCHOR_SIGNER")
		ref := req("ANCHOR_SIGNER_KEY_REF")
		switch c.Signer {
		case "dev-ed25519":
			if !isDev(c.Env) {
				errs = append(errs, fmt.Errorf("%sANCHOR_SIGNER=dev-ed25519 refused outside dev/test: whoever reads the seed can forge checkpoints", p))
				break
			}
			seed, err := hex.DecodeString(ref)
			d, err2 := checkpoint.NewDevEd25519(seed)
			if err != nil || err2 != nil {
				errs = append(errs, fmt.Errorf("%sANCHOR_SIGNER_KEY_REF must be a 32-byte hex seed for dev-ed25519", p))
			}
			c.signer = d
		case "openbao-transit":
			c.BaoAddr = req("ANCHOR_BAO_ADDR")
			var tok string
			if f := req("ANCHOR_BAO_TOKEN_FILE"); f != "" {
				b, err := readSecretFile(f)
				if tok = strings.TrimSpace(string(b)); err != nil || tok == "" {
					errs = append(errs, fmt.Errorf("%sANCHOR_BAO_TOKEN_FILE: %v", p, or(err, errors.New("empty"))))
				}
			}
			if u, err := url.Parse(c.BaoAddr); c.BaoAddr != "" && (err != nil || u.Host == "" || (u.Scheme != "https" && !(isDev(c.Env) && u.Scheme == "http"))) {
				errs = append(errs, fmt.Errorf("%sANCHOR_BAO_ADDR must be an https URL outside dev/test", p))
			}
			c.signer = checkpoint.BaoTransit{Addr: c.BaoAddr, Token: tok, Key: ref, Mount: get("ANCHOR_BAO_MOUNT"), HTTP: &http.Client{Timeout: 10 * time.Second}}
		case "aws-kms", "gcp-kms":
			errs = append(errs, fmt.Errorf("%sANCHOR_SIGNER=%s is not wired (adapter is compile-only, never run against the cloud)", p, c.Signer))
		case "":
		default:
			errs = append(errs, fmt.Errorf("%sANCHOR_SIGNER must be openbao-transit (or dev-ed25519 in dev/test)", p))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return Config{}, err
	}
	return c, nil
}

// readCredentials reads the WORM credentials from a file that only its owner
// can read (mode 0600 or stricter): two lines "access_key_id=…" and
// "secret_access_key=…". Credentials are never taken from environment values.
func readCredentials(path string) (id, secret string, err error) {
	b, err := readSecretFile(path)
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch strings.TrimSpace(k) {
		case "access_key_id":
			id = strings.TrimSpace(v)
		case "secret_access_key":
			secret = strings.TrimSpace(v)
		}
	}
	if id == "" || secret == "" {
		return "", "", errors.New("needs access_key_id=… and secret_access_key=… lines")
	}
	return id, secret, nil
}

// readSecretFile reads a secret file opened once without following symlinks;
// the opened file must be a regular file owned by this process's user with no
// group/other permission bits.
func readSecretFile(path string) ([]byte, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	case st.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s is readable by group/others (mode %o); chmod 600", path, st.Mode().Perm())
	case !ownedBySelf(st):
		return nil, fmt.Errorf("%s is not owned by this process's user", path)
	}
	return io.ReadAll(io.LimitReader(f, 64<<10))
}

// parsePub accepts a PEM block or the base64 of a DER SubjectPublicKeyInfo
// (Ed25519 or ECDSA P-256), pinned out of band.
func parsePub(v string) (crypto.PublicKey, error) {
	if strings.HasPrefix(v, "-----BEGIN") {
		return checkpoint.ParsePublicKeyPEM([]byte(v))
	}
	der, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, errors.New("must be PEM or base64 DER SubjectPublicKeyInfo")
	}
	return checkpoint.ParsePublicKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// WORM returns the S3 Object Lock store.
func (c Config) WORM() checkpoint.S3 {
	o := s3.Options{Region: c.Region, Credentials: credentials.NewStaticCredentialsProvider(c.AccessKey, c.SecretKey, "")}
	if c.Endpoint != "" {
		o.BaseEndpoint, o.UsePathStyle = aws.String(c.Endpoint), true
	}
	return checkpoint.S3{Client: s3.New(o), Bucket: c.Bucket}
}

// CheckWORM refuses a bucket without Object Lock enabled: put-once retention
// cannot be relied on there. It is called once at start-up.
func (c Config) CheckWORM(ctx context.Context) error {
	w := c.WORM()
	out, err := w.Client.GetObjectLockConfiguration(ctx, &s3.GetObjectLockConfigurationInput{Bucket: &c.Bucket})
	if err != nil {
		return fmt.Errorf("anchor WORM bucket %s: %w", c.Bucket, err)
	}
	if out.ObjectLockConfiguration == nil || out.ObjectLockConfiguration.ObjectLockEnabled != types.ObjectLockEnabledEnabled {
		return fmt.Errorf("anchor WORM bucket %s has no Object Lock", c.Bucket)
	}
	return nil
}

// WaitWORM retries CheckWORM until it succeeds or ctx ends (start-up only). A
// bucket that answers without Object Lock is refused at once.
func (c Config) WaitWORM(ctx context.Context) error {
	for {
		err := c.CheckWORM(ctx)
		if err == nil || strings.Contains(err.Error(), "has no Object Lock") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Second):
		}
	}
}

// Anchor builds the reader. src extends the verified chain (checkpoint.HashChain
// when the process holds no ledger MAC key).
func (c Config) Anchor(src checkpoint.ChainSource) *checkpoint.Anchor {
	return &checkpoint.Anchor{WORM: c.WORM(), Pub: c.Pub, LedgerID: c.LedgerID, Prefix: c.Prefix, Ledger: src,
		MaxAge: c.MaxAge, MaxSkew: c.MaxSkew, Refresh: c.Refresh, Timeout: c.Timeout, ColdStartTimeout: c.ColdStart}
}

// Writer builds the checkpoint writer (never in bootstrap mode).
func (c Config) Writer(st ledger.Store) (*checkpoint.Writer, error) {
	if c.signer == nil {
		return nil, errors.New("anchor: no signer configured (Writer role)")
	}
	return &checkpoint.Writer{WORM: c.WORM(), Signer: c.signer, Pub: c.Pub, Ledger: st, LedgerID: c.LedgerID, Prefix: c.Prefix,
		Retain: c.Retain, ReaderMaxAge: c.MaxAge, WriteTimeout: c.WriteTimeout}, nil
}

// RunWriter writes a checkpoint every Interval and whenever the ledger head
// moves (polled every Watch, so appends from any process are picked up), until
// ctx ends. Failures go to onErr; decisions close by themselves once the
// newest checkpoint is older than MaxAge.
func (c Config) RunWriter(ctx context.Context, w *checkpoint.Writer, pool *pgxpool.Pool, onErr func(error)) {
	go func() {
		t := time.NewTicker(c.Watch)
		defer t.Stop()
		last := int64(-1)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			var h int64
			if err := pool.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM entries`).Scan(&h); err != nil {
				continue // the writer's own run reports the outage
			}
			if h != last {
				last = h
				w.Notify()
			}
		}
	}()
	w.Run(ctx, c.Interval, onErr)
}

// Bootstrap writes the FIRST checkpoint of an empty prefix. One-time human
// action: head is the hex head hash a human inspected ("empty" for an empty
// ledger); any other ledger head is refused.
func (c Config) Bootstrap(ctx context.Context, st ledger.Store, head string) (checkpoint.Checkpoint, error) {
	w, err := c.Writer(st)
	if err != nil {
		return checkpoint.Checkpoint{}, err
	}
	w.Bootstrap = true
	switch head {
	case "":
		return checkpoint.Checkpoint{}, errors.New("anchor bootstrap: the inspected ledger head hash (hex, or \"empty\") is required")
	case "empty":
	default:
		if w.BootstrapHead, err = hex.DecodeString(head); err != nil || len(w.BootstrapHead) != 32 {
			return checkpoint.Checkpoint{}, errors.New("anchor bootstrap: head must be a 32-byte hex hash")
		}
	}
	// Trust on first use: refuse if the target prefix holds anything, or if a
	// checkpoint-named object of THIS ledger exists under any base (a wrong
	// prefix or a moved chain must not start a second, empty chain). Other
	// ledgers' prefixes may share the bucket. Needs bucket-wide
	// ListBucketVersions: run it with a separate bootstrap identity.
	keys, err := c.listKeys(ctx, "")
	if err != nil {
		return checkpoint.Checkpoint{}, fmt.Errorf("anchor bootstrap refused: bucket not listable: %w", err)
	}
	for _, k := range keys {
		dir, leaf := path.Split(k)
		switch {
		case strings.HasPrefix(k, c.Prefix):
			return checkpoint.Checkpoint{}, fmt.Errorf("anchor bootstrap refused: prefix %s is not empty (%s)", c.Prefix, k)
		case (dir == c.LedgerID+"/" || strings.HasSuffix(dir, "/"+c.LedgerID+"/")) && cpNameRe.MatchString(leaf):
			return checkpoint.Checkpoint{}, fmt.Errorf("anchor bootstrap refused: checkpoints of ledger %s exist under another prefix (%s)", c.LedgerID, k)
		}
	}
	return w.Write(ctx)
}

// listKeys lists every object version key under prefix (delete markers included).
func (c Config) listKeys(ctx context.Context, prefix string) ([]string, error) {
	var out []string
	pg := s3.NewListObjectVersionsPaginator(c.WORM().Client, &s3.ListObjectVersionsInput{Bucket: &c.Bucket, Prefix: &prefix})
	for pg.HasMorePages() {
		page, err := pg.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range page.Versions {
			out = append(out, aws.ToString(v.Key))
		}
		for _, m := range page.DeleteMarkers {
			out = append(out, aws.ToString(m.Key))
		}
	}
	return out, nil
}

// CreateDevBucket creates an Object Lock bucket. DEV/TEST ONLY (the dev
// stacks); a production bucket is provisioned by INFRA in a separate account.
func (c Config) CreateDevBucket(ctx context.Context) error {
	if !isDev(c.Env) {
		return errors.New("anchor: bucket creation is a dev/test convenience only")
	}
	w := c.WORM()
	_, err := w.Client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &c.Bucket, ObjectLockEnabledForBucket: aws.Bool(true)})
	var owned *types.BucketAlreadyOwnedByYou
	if errors.As(err, &owned) {
		return nil
	}
	return err
}
