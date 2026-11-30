// Package secretsbroker is the Secrets Broker (ADR-0007,
// docs/security/vault.md). It performs operations that need a secret on
// behalf of an agent and returns only the result: the agent never sees the
// credential, the vault token or the workload identity token.
//
// Per operation the broker:
//  1. checks the caller (from the channel) against its registry,
//  2. asks the Authorizer (the Supervisor Verifier) to verify and consume the
//     agent's capability for exactly this operation and resource,
//  3. presents the same capability to the IdentitySource, which verifies it
//     again, derives the workload from the capability's resource and signs a
//     JWT bound to that capability; the broker exchanges it for a vault token
//     whose templated ACL reaches only that scope,
//  4. uses the secret (dynamic PostgreSQL credentials or an injected bearer),
//  5. revokes the vault token, which revokes the dynamic credential lease.
//
// The broker holds no static vault token and no signing key.
package secretsbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// Authorizer is the broker's capability check, run before any identity is
// requested. nil error means g.Cap authorizes exactly g.Op on g.Resource and
// that use was consumed. The production implementation is the Security
// Supervisor's Verifier (services/control/internal/brokerauth.Authorizer).
// It is not the only check: the IdentitySource verifies the same capability
// again before it signs (VAULT F1).
type Authorizer interface {
	Verify(ctx context.Context, g Grant) error
}

// Operations the broker performs. There is deliberately no operation that
// returns a stored secret.
const (
	OpDBQuery  = "db.query"
	OpHTTPCall = "http.call"
)

// Agent is the broker's server-side registry entry. Tenant and allowed
// targets come from here, never from the request.
type Agent struct {
	Tenant string
	DBs    map[string]bool // database aliases
	HTTP   map[string]bool // HTTP target names
}

// DBTarget is a tenant database reachable with dynamic credentials from the
// OpenBao role "<tenant>.<agent>.<alias>".
type DBTarget struct {
	DSN     string            // without credentials, e.g. postgres://host:5432/db?sslmode=verify-full
	Queries map[string]string // name -> SQL with $n parameters; the only SQL the broker runs
}

// HTTPTarget is a fixed destination whose bearer token lives in
// kv/data/<tenant>/<Secret> (field "token").
type HTTPTarget struct {
	URL    string
	Secret string
}

// Config wires the broker. It contains no vault token.
type Config struct {
	BaoAddr string // must be https:// unless AllowInsecureTransport
	// JWTMountAccessor of the agent mount auth/jwt-agent (not a credential). Terminate checks that
	// each disabled entity really holds the scope's alias on this mount.
	JWTMountAccessor string
	Identity         IdentitySource
	Authz            Authorizer
	Agents           map[string]Agent
	DBs              map[string]DBTarget   // key "<tenant>/<alias>"
	HTTP             map[string]HTTPTarget // key "<tenant>/<name>"; URL must be https:// unless AllowInsecureTransport
	Log              io.Writer
	HTTPClient       *http.Client // for OpenBao; default 10 s timeout; redirects are never followed
	Upstream         *http.Client // for HTTPTarget calls; redirects never followed, no proxy
	// AllowInsecureTransport permits http:// for OpenBao and upstreams and DB
	// DSNs without sslmode=verify-full. Dev/test only.
	AllowInsecureTransport bool
}

// Request is what an agent sends. It names an operation, a registered target
// and (for db.query) a registered query; it cannot carry SQL, URLs, vault
// paths or tenant ids.
type Request struct {
	Op     string   `json:"op"`
	Target string   `json:"target"`
	Query  string   `json:"query,omitempty"`
	Args   []string `json:"args,omitempty"`
	Cap    []byte   `json:"cap"`
}

// Result carries only the outcome of the operation.
type Result struct {
	Rows   [][]string `json:"rows,omitempty"`
	Status int        `json:"status,omitempty"`
	Body   string     `json:"body,omitempty"`
}

// Fixed public denial reasons.
var (
	ErrTerminated   = errors.New("agent unknown or terminated")
	ErrUnknownOp    = errors.New("operation not brokered")
	ErrTarget       = errors.New("target not assigned to agent")
	ErrQuery        = errors.New("query not registered")
	ErrUnauthorized = errors.New("capability does not authorize this operation")
	ErrBackend      = errors.New("backend refused")
)

// Resource is the canonical resource string a capability must authorize:
//
//	<tenant>/<agent>/db/<db alias>/<query>#<args hash>   (db.query)
//	<tenant>/<agent>/kv/<kv secret>/<http target>#<args hash>   (http.call)
//
// The first four segments are exactly the vault scope of w (the OpenBao path
// the workload JWT will reach), so the issuer derives the workload from the
// capability, not from the broker (ParseResource). The hash is length-framed
// over the exact arguments.
func Resource(w Workload, r Request) string {
	h := sha256.New()
	for _, a := range r.Args {
		fmt.Fprintf(h, "%d:%s\x00", len(a), a)
	}
	kind, name, detail := "db", w.DB, r.Query
	if w.KV != "" {
		kind, name, detail = "kv", w.KV, r.Target
	}
	return fmt.Sprintf("%s/%s/%s/%s/%s#%s", w.Tenant, w.Agent, kind, name, detail, hex.EncodeToString(h.Sum(nil)))
}

var (
	detailRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	hashRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// ErrResource is returned for a resource string that is not canonical.
	ErrResource = errors.New("resource is not a canonical broker resource")
)

// ParseResource is the strict inverse of Resource: it returns the agent-op
// workload whose vault scope the resource names and the brokered operation.
// Anything not produced by Resource for a valid workload is refused.
func ParseResource(s string) (Workload, string, error) {
	path, hash, ok := strings.Cut(s, "#")
	seg := strings.Split(path, "/")
	if !ok || !hashRE.MatchString(hash) || len(seg) != 5 || !detailRE.MatchString(seg[4]) {
		return Workload{}, "", ErrResource
	}
	w := Workload{Role: RoleAgentOp, Tenant: seg[0], Agent: seg[1]}
	op := OpDBQuery
	switch seg[2] {
	case "db":
		w.DB = seg[3]
	case "kv":
		w.KV, op = seg[3], OpHTTPCall
	default:
		return Workload{}, "", ErrResource
	}
	if w.Validate() != nil {
		return Workload{}, "", ErrResource
	}
	return w, op, nil
}

// Broker is safe for concurrent use.
type Broker struct {
	cfg Config
	log *slog.Logger

	mu          sync.Mutex
	terminated  map[string]bool
	outstanding map[string]map[string]bool // agent -> vault token accessors not yet revoked
}

// ErrConfig is returned by New for an unsafe or malformed configuration.
var ErrConfig = errors.New("invalid broker configuration")

// New validates cfg and creates a broker.
func New(cfg Config) (*Broker, error) {
	urls := []string{cfg.BaoAddr}
	for _, t := range cfg.HTTP {
		urls = append(urls, t.URL)
	}
	for _, u := range urls {
		if checkURL(u, cfg.AllowInsecureTransport) != nil {
			return nil, ErrConfig
		}
	}
	for _, d := range cfg.DBs {
		if checkDSN(d.DSN, cfg.AllowInsecureTransport) != nil {
			return nil, ErrConfig
		}
		for q := range d.Queries {
			if !detailRE.MatchString(q) { // a query name is a resource segment
				return nil, ErrConfig
			}
		}
	}
	if cfg.Identity == nil || cfg.Authz == nil || cfg.JWTMountAccessor == "" {
		return nil, ErrConfig
	}
	if err := validateRegistry(cfg.Agents, cfg.HTTP); err != nil {
		return nil, ErrConfig
	}
	cfg.HTTPClient = noRedirects(cfg.HTTPClient)
	cfg.Upstream = noRedirects(cfg.Upstream)
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if t, ok := cfg.Upstream.Transport.(*http.Transport); ok {
		tr = t.Clone()
	} else if cfg.Upstream.Transport != nil {
		return nil, ErrConfig
	}
	tr.Proxy = nil // a credential-bearing request never goes through an environment proxy
	cfg.Upstream.Transport = tr
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	return &Broker{cfg: cfg, log: slog.New(slog.NewJSONHandler(cfg.Log, nil)),
		terminated: map[string]bool{}, outstanding: map[string]map[string]bool{}}, nil
}

// noRedirects returns a copy of c (or a 10 s client) that never follows
// redirects: Go would resend X-Vault-Token / Authorization-bearing requests
// to the redirect target.
func noRedirects(c *http.Client) *http.Client {
	out := &http.Client{Timeout: 10 * time.Second}
	if c != nil {
		cp := *c
		out = &cp
	}
	out.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return out
}

// Handler serves one agent's channel. The agent id is fixed per channel (the
// Supervisor creates the channel and the broker learns the peer from it).
func (b *Broker) Handler(channelAgent string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
			return
		}
		res, err := b.Do(r.Context(), channelAgent, req)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	})
}

// Do authorizes and performs one operation for channelAgent.
func (b *Broker) Do(ctx context.Context, channelAgent string, r Request) (Result, error) {
	b.mu.Lock()
	a, ok := b.cfg.Agents[channelAgent]
	dead := b.terminated[channelAgent]
	b.mu.Unlock()
	deny := func(err error) (Result, error) {
		b.log.Info("broker.decision", "decision", "deny", "reason", err.Error(), "agent", channelAgent,
			"tenant", a.Tenant, "op", r.Op, "target", r.Target, "query", r.Query)
		return Result{}, err
	}
	if !ok || dead {
		return deny(ErrTerminated)
	}
	var w Workload
	switch r.Op {
	case OpDBQuery:
		db, ok := b.cfg.DBs[a.Tenant+"/"+r.Target]
		if !a.DBs[r.Target] || !ok {
			return deny(ErrTarget)
		}
		if _, ok := db.Queries[r.Query]; !ok {
			return deny(ErrQuery)
		}
		w = Workload{Role: RoleAgentOp, Tenant: a.Tenant, Agent: channelAgent, DB: r.Target}
	case OpHTTPCall:
		t, ok := b.cfg.HTTP[a.Tenant+"/"+r.Target]
		if !a.HTTP[r.Target] || !ok || r.Query != "" || len(r.Args) != 0 {
			return deny(ErrTarget)
		}
		w = Workload{Role: RoleAgentOp, Tenant: a.Tenant, Agent: channelAgent, KV: t.Secret}
	default:
		return deny(ErrUnknownOp)
	}
	resource := Resource(w, r)
	g := Grant{Cap: r.Cap, Op: r.Op, Resource: resource}
	if b.cfg.Authz == nil || b.cfg.Authz.Verify(ctx, g) != nil {
		return deny(ErrUnauthorized)
	}
	var res Result
	err := b.withToken(ctx, channelAgent, w, g, func(tok string) error {
		var err error
		if r.Op == OpDBQuery {
			res, err = b.dbQuery(ctx, tok, w, b.cfg.DBs[a.Tenant+"/"+r.Target], r)
		} else {
			res, err = b.httpCall(ctx, tok, w, b.cfg.HTTP[a.Tenant+"/"+r.Target])
		}
		return err
	})
	if err != nil {
		return deny(err)
	}
	// Terminated while the operation ran: withhold the result. Side effects
	// already caused at the target (a query ran, an upstream call was made)
	// are not undone.
	b.mu.Lock()
	dead = b.terminated[channelAgent]
	b.mu.Unlock()
	if dead {
		return deny(ErrTerminated)
	}
	b.log.Info("broker.decision", "decision", "allow", "agent", channelAgent, "tenant", a.Tenant,
		"op", r.Op, "target", r.Target, "query", r.Query, "resource_sha256", sha(resource))
	return res, nil
}

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// withToken logs in with a single-scope workload identity, runs fn and then
// revokes the token. Revoking the token revokes every lease it created.
func (b *Broker) withToken(ctx context.Context, agent string, w Workload, g Grant, fn func(tok string) error) error {
	if w.Validate() != nil {
		return ErrBackend
	}
	jwt, err := b.cfg.Identity.Token(ctx, w, g)
	if err != nil {
		return ErrBackend
	}
	tok, acc, err := LoginJWT(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, LoginRole(w), jwt)
	if err != nil {
		return ErrBackend
	}
	// Track before use; refuse if Terminate ran meanwhile (Terminate sets the
	// flag and snapshots accessors under the same lock).
	b.mu.Lock()
	if b.terminated[agent] {
		b.mu.Unlock()
		b.revokeSelf(tok)
		return ErrTerminated
	}
	if b.outstanding[agent] == nil {
		b.outstanding[agent] = map[string]bool{}
	}
	b.outstanding[agent][acc] = true
	b.mu.Unlock()
	defer func() {
		if b.revokeSelf(tok) {
			b.mu.Lock()
			delete(b.outstanding[agent], acc)
			b.mu.Unlock()
		}
	}()
	return fn(tok)
}

func (b *Broker) revokeSelf(tok string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := Call(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, http.MethodPost, tok, "auth/token/revoke-self", nil, nil)
	return err == nil && code == http.StatusNoContent
}

func (b *Broker) dbQuery(ctx context.Context, tok string, w Workload, db DBTarget, r Request) (Result, error) {
	var lease struct {
		Data struct {
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"data"`
	}
	role := w.Tenant + "." + w.Agent + "." + w.DB
	if code, err := Call(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, http.MethodGet, tok, "database/creds/"+role, nil, &lease); err != nil || code != http.StatusOK {
		return Result{}, ErrBackend
	}
	pc, err := pgx.ParseConfig(db.DSN)
	if err != nil {
		return Result{}, ErrBackend
	}
	pc.User, pc.Password = lease.Data.Username, lease.Data.Password
	pc.RuntimeParams["statement_timeout"] = "5000"
	pc.RuntimeParams["default_transaction_read_only"] = "on"
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(qctx, pc)
	if err != nil {
		return Result{}, ErrBackend
	}
	defer conn.Close(context.Background())
	args := make([]any, len(r.Args))
	for i, a := range r.Args {
		args[i] = a
	}
	rows, err := conn.Query(qctx, db.Queries[r.Query], args...)
	if err != nil {
		return Result{}, ErrBackend
	}
	defer rows.Close()
	var out Result
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return Result{}, ErrBackend
		}
		row := make([]string, len(vals))
		for i, v := range vals {
			row[i] = fmt.Sprint(v)
		}
		out.Rows = append(out.Rows, row)
	}
	if rows.Err() != nil {
		return Result{}, ErrBackend
	}
	return out, nil
}

func (b *Broker) httpCall(ctx context.Context, tok string, w Workload, t HTTPTarget) (Result, error) {
	var kv struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if code, err := Call(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, http.MethodGet, tok, "kv/data/"+w.Tenant+"/"+w.KV, nil, &kv); err != nil || code != http.StatusOK {
		return Result{}, ErrBackend
	}
	secret := kv.Data.Data["token"]
	if len(secret) < 8 {
		return Result{}, ErrBackend
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil {
		return Result{}, ErrBackend
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := b.cfg.Upstream.Do(req)
	if err != nil {
		return Result{}, ErrBackend
	}
	defer resp.Body.Close()
	// Read len(secret) bytes past the limit and scrub BEFORE truncating, so a
	// value straddling the limit cannot leak as an unscrubbed prefix.
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit+len(secret))))
	if err != nil {
		return Result{}, ErrBackend
	}
	// The upstream may reflect the credential (error pages, echo endpoints).
	// Exact-value scrubbing only; encodings of the value are not detected.
	out := strings.ReplaceAll(string(body), secret, "[REDACTED]")
	if len(out) > limit {
		out = out[:limit]
	}
	return Result{Status: resp.StatusCode, Body: out}, nil
}

// Outstanding returns accessors of vault tokens issued for agent and not yet
// revoked. Accessors are not credentials.
func (b *Broker) Outstanding(agent string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for a := range b.outstanding[agent] {
		out = append(out, a)
	}
	return out
}

// Terminate stops an agent: (1) broker kill flag, (2) revoke every vault token
// accessor issued for it, (3) revoke-prefix every dynamic DB lease of its
// roles (also leases of tokens the broker no longer knows), (4) disable the
// OpenBao entity of every registry scope of the agent. Entities are
// pre-created by Provision, so this covers scopes that never logged in and
// tokens unknown to this broker replica. It acts as the lease-admin identity,
// which can revoke and set disabled=true but cannot read or use secrets.
// Accessors whose revocation failed stay in Outstanding for a retry.
// A terminated agent id is never reused; a restarted agent gets a new id.
func (b *Broker) Terminate(ctx context.Context, agent string) error {
	b.mu.Lock()
	b.terminated[agent] = true
	a, known := b.cfg.Agents[agent]
	var accs []string
	for acc := range b.outstanding[agent] {
		accs = append(accs, acc)
	}
	b.mu.Unlock()
	b.log.Info("broker.terminate", "agent", agent, "tenant", a.Tenant, "tokens", len(accs))
	if !known {
		return nil
	}
	scopes := registryScopes(map[string]Agent{agent: a}, b.cfg.HTTP)
	for _, w := range scopes {
		if w.Validate() != nil {
			return ErrBadWorkload
		}
	}
	jwt, err := b.cfg.Identity.Token(ctx, Workload{Role: RoleLeaseAdmin}, Grant{})
	if err != nil {
		return err
	}
	tok, _, err := LoginJWT(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, RoleLeaseAdmin, jwt)
	if err != nil {
		return err
	}
	defer b.revokeSelf(tok)
	var errs []error
	post := func(path string, body any, ok ...int) bool {
		code, err := Call(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, http.MethodPost, tok, path, body, nil)
		if err == nil {
			for _, c := range ok {
				if c == code {
					return true
				}
			}
			err = fmt.Errorf("HTTP %d", code)
		}
		errs = append(errs, fmt.Errorf("%s: %w", path, err))
		return false
	}
	var revoked []string
	for _, acc := range accs {
		// 400 = accessor already invalid (revoked or expired).
		if post("auth/token/revoke-accessor", map[string]string{"accessor": acc}, 204, 400) {
			revoked = append(revoked, acc)
		}
	}
	for _, w := range scopes {
		if w.DB != "" {
			post("sys/leases/revoke-prefix/database/creds/"+w.Tenant+"."+w.Agent+"."+w.DB, nil, 204)
		}
		var ent struct {
			Data struct {
				ID      string `json:"id"`
				Aliases []struct {
					Name          string `json:"name"`
					MountAccessor string `json:"mount_accessor"`
				} `json:"aliases"`
			} `json:"data"`
		}
		code, err := Call(ctx, b.cfg.HTTPClient, b.cfg.BaoAddr, http.MethodGet, tok, "identity/entity/name/"+EntityName(w), nil, &ent)
		if err != nil || code != http.StatusOK || ent.Data.ID == "" {
			// Not provisioned: fail loudly rather than leave the scope enabled.
			errs = append(errs, fmt.Errorf("entity %s not found (HTTP %d)", EntityName(w), code))
			continue
		}
		bound := false
		for _, al := range ent.Data.Aliases {
			bound = bound || (al.Name == w.Subject() && al.MountAccessor == b.cfg.JWTMountAccessor)
		}
		if !bound {
			// The scope's alias lives on another (e.g. auto-created) entity:
			// disabling this one would not stop its tokens.
			errs = append(errs, fmt.Errorf("entity %s does not hold alias %s on the jwt mount", EntityName(w), w.Subject()))
			continue
		}
		post("identity/entity/id/"+ent.Data.ID, map[string]any{"disabled": true}, 200, 204)
	}
	b.mu.Lock()
	for _, acc := range revoked {
		delete(b.outstanding[agent], acc)
	}
	b.mu.Unlock()
	return errors.Join(errs...)
}
