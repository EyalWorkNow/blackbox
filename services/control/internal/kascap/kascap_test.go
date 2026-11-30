package kascap

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

const (
	idpIss = "https://idp.test/realms/bb"
	gwURL  = "https://gw.test:18100"
	tenant = "a1a1a1a1-0000-4000-8000-00000000000a"
	asset  = "c3c3c3c3-0000-4000-8000-00000000000c"
	asset2 = "d4d4d4d4-0000-4000-8000-00000000000d"
)

func key(t *testing.T) jwk.Key {
	t.Helper()
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, _ := jwk.FromRaw(p)
	_ = k.Set(jwk.AlgorithmKey, jwa.ES256)
	return k
}

func jkt(k jwk.Key) string {
	p, _ := jwk.PublicKeyOf(k)
	tp, _ := p.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(tp)
}

type fix struct {
	t       *testing.T
	a       *Authority
	idp     jwk.Key
	user    jwk.Key
	nowTime time.Time
}

func newFix(t *testing.T) *fix {
	f := &fix{t: t, idp: key(t), user: key(t), nowTime: time.Now()}
	_ = f.idp.Set(jwk.KeyIDKey, "idp1")
	pub, _ := jwk.PublicKeyOf(f.idp)
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	a, err := New(Config{IdPIssuer: idpIss, IdPAudience: "bb-gateway", Clients: []string{"bb-dev-cli"}, IdPKeys: func(context.Context) (jwk.Set, error) { return set, nil },
		GatewayURL: gwURL, Issuer: "https://control.test:18104", Audience: "bb-kas", TTL: time.Minute, ProofMaxAge: time.Minute, Skew: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	a.now = func() time.Time { return f.nowTime }
	f.a = a
	return f
}

// token signs an IdP-shaped access token with signer.
func (f *fix) token(signer jwk.Key, sub, aud string, exp time.Duration, cnf string) string {
	return f.tokenX(signer, idpIss, "bb-dev-cli", sub, aud, exp, cnf)
}

func (f *fix) tokenX(signer jwk.Key, iss, azp, sub, aud string, exp time.Duration, cnf string) string {
	b := jwt.NewBuilder().Issuer(iss).Audience([]string{aud}).Subject(sub).IssuedAt(f.nowTime).Expiration(f.nowTime.Add(exp)).
		Claim("azp", azp).Claim("preferred_username", sub)
	if cnf != "" {
		b = b.Claim("cnf", map[string]any{"jkt": cnf})
	}
	tok, _ := b.Build()
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.KeyIDKey, "idp1")
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, signer, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(out)
}

func (f *fix) proof(k jwk.Key, htu, at string, iat time.Time, jti string) string {
	return f.proofX(k, proofOpt{typ: "dpop+jwt", htm: "POST", htu: htu, at: at, iat: iat, jti: jti})
}

type proofOpt struct {
	typ, htm, htu, at, jti string
	iat                    time.Time
	privateJWK             bool
}

func (f *fix) proofX(k jwk.Key, o proofOpt) string {
	pub, _ := jwk.PublicKeyOf(k)
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, o.typ)
	if o.privateJWK {
		_ = hdr.Set(jws.JWKKey, k)
	} else {
		_ = hdr.Set(jws.JWKKey, pub)
	}
	b := jwt.NewBuilder().Claim("htm", o.htm).Claim("htu", o.htu).Claim("ath", ath(o.at))
	if o.jti != "" {
		b = b.JwtID(o.jti)
	}
	if !o.iat.IsZero() {
		b = b.IssuedAt(o.iat)
	}
	tok, _ := b.Build()
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, k, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		f.t.Fatal(err)
	}
	return string(out)
}

func capPath(a string) string { return CapabilityPath + "/" + tenant + "/" + a }

func TestVerifyUserAdversarial(t *testing.T) {
	f := newFix(t)
	ctx := context.Background()
	good := f.token(f.idp, "alice", "bb-gateway", 5*time.Minute, jkt(f.user))
	u, err := f.a.VerifyUser(ctx, good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime, "j-ok"), capPath(asset))
	if err != nil || u.Subject != "alice" || u.JKT != jkt(f.user) {
		t.Fatalf("control: genuine proof refused: %v", err)
	}
	// Verification records nothing; only Commit (after the grant decision) does.
	u2, err := f.a.VerifyUser(ctx, good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime, "j-ok"), capPath(asset))
	if err != nil {
		t.Fatalf("an uncommitted (e.g. denied) proof must not be recorded: %v", err)
	}
	if err := f.a.Commit(u); err != nil {
		t.Fatalf("control: commit: %v", err)
	}
	if err := f.a.Commit(u2); err == nil {
		t.Fatal("second commit of the same proof (concurrent replay) accepted")
	}
	attacker := key(t)
	cases := []struct {
		name         string
		token, proof string
		path         string
		want         string
	}{
		{"replayed proof", good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime, "j-ok"), capPath(asset), "jti already used"},
		{"proof for another asset", good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime, "j2"), capPath(asset2), "htu mismatch"},
		{"forged identity (token signed by attacker)", f.token(attacker, "alice", "bb-gateway", 5*time.Minute, jkt(attacker)),
			"", capPath(asset), "token rejected"},
		{"genuine token, proof by attacker key", good, f.proof(attacker, gwURL+capPath(asset), good, f.nowTime, "j3"), capPath(asset), "cnf.jkt"},
		{"expired proof", good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime.Add(-2*time.Minute), "j4"), capPath(asset), "iat outside"},
		{"future proof", good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime.Add(time.Minute), "j5"), capPath(asset), "iat outside"},
		{"expired token", f.token(f.idp, "alice", "bb-gateway", -time.Minute, jkt(f.user)), "", capPath(asset), "token rejected"},
		{"wrong audience", f.token(f.idp, "alice", "other", 5*time.Minute, jkt(f.user)), "", capPath(asset), "token rejected"},
		{"not DPoP-bound", f.token(f.idp, "alice", "bb-gateway", 5*time.Minute, ""), "", capPath(asset), "not DPoP-bound"},
		{"ath for another token", good, f.proof(f.user, gwURL+capPath(asset), "other-token", f.nowTime, "j6"), capPath(asset), "ath mismatch"},
		{"proof for another host", good, f.proof(f.user, "https://evil.test"+capPath(asset), good, f.nowTime, "j7"), capPath(asset), "htu mismatch"},
		{"no proof", good, "-", capPath(asset), "proof"},
		{"typ not dpop+jwt", good, f.proofX(f.user, proofOpt{typ: "JWT", htm: "POST", htu: gwURL + capPath(asset), at: good, iat: f.nowTime, jti: "t1"}), capPath(asset), "typ must be dpop+jwt"},
		{"htm GET", good, f.proofX(f.user, proofOpt{typ: "dpop+jwt", htm: "GET", htu: gwURL + capPath(asset), at: good, iat: f.nowTime, jti: "t2"}), capPath(asset), "htm mismatch"},
		{"empty jti", good, f.proofX(f.user, proofOpt{typ: "dpop+jwt", htm: "POST", htu: gwURL + capPath(asset), at: good, iat: f.nowTime}), capPath(asset), "jti missing"},
		{"private key in jwk header", good, f.proofX(f.user, proofOpt{typ: "dpop+jwt", htm: "POST", htu: gwURL + capPath(asset), at: good, iat: f.nowTime, jti: "t3", privateJWK: true}), capPath(asset), "asymmetric public key"},
		{"no iat", good, f.proofX(f.user, proofOpt{typ: "dpop+jwt", htm: "POST", htu: gwURL + capPath(asset), at: good, jti: "t4"}), capPath(asset), "iat outside"},
		{"token from another issuer (same key)", f.tokenX(f.idp, "https://other.test/realms/bb", "bb-dev-cli", "alice", "bb-gateway", 5*time.Minute, jkt(f.user)), "", capPath(asset), "token rejected"},
		{"client not in azp allow-list", f.tokenX(f.idp, idpIss, "bb-other-client", "alice", "bb-gateway", 5*time.Minute, jkt(f.user)), "", capPath(asset), "not allowed"},
	}
	for _, c := range cases {
		p := c.proof
		if p == "" {
			p = f.proof(f.user, gwURL+c.path, c.token, f.nowTime, "fresh-"+c.name)
			if strings.HasPrefix(c.name, "forged") {
				p = f.proof(attacker, gwURL+c.path, c.token, f.nowTime, "fresh-"+c.name)
			}
		}
		if p == "-" {
			p = ""
		}
		_, err := f.a.VerifyUser(ctx, c.token, p, c.path)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
	}
}

func TestAdmin(t *testing.T) {
	f := newFix(t)
	ctx := context.Background()
	at := f.tokenX(f.idp, idpIss, AdminClient, "svc", "bb-gateway", 5*time.Minute, jkt(f.user))
	if _, err := f.a.VerifyAdmin(ctx, at, f.proof(f.user, gwURL+AdminTokenPath, at, f.nowTime, "a1")); err != nil {
		t.Fatalf("control: admin proof refused: %v", err)
	}
	if _, err := f.a.VerifyUser(ctx, at, f.proof(f.user, gwURL+capPath(asset), at, f.nowTime, "a2"), capPath(asset)); err == nil {
		t.Error("admin service account obtained an end-user capability")
	}
	ut := f.token(f.idp, "alice", "bb-gateway", 5*time.Minute, jkt(f.user))
	if _, err := f.a.VerifyAdmin(ctx, ut, f.proof(f.user, gwURL+AdminTokenPath, ut, f.nowTime, "a3")); err == nil {
		t.Error("end-user client passed the admin check")
	}
	// MintAdmin re-checks client and role itself (defence in depth).
	if _, _, err := f.a.MintAdmin(&User{Subject: "x", JKT: "k", ClientID: "bb-dev-cli", Roles: []string{AdminRole}}); err == nil {
		t.Error("MintAdmin accepted a non-admin client holding the admin role")
	}
	if _, _, err := f.a.MintAdmin(&User{Subject: "x", JKT: "k", ClientID: AdminClient}); err == nil {
		t.Error("MintAdmin accepted the admin client without the admin role")
	}
	if _, _, err := f.a.MintAdmin(&User{Subject: "x", JKT: "k", ClientID: AdminClient, Roles: []string{AdminRole}}); err != nil {
		t.Errorf("control: MintAdmin refused the admin: %v", err)
	}
}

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

func TestConfigRefusesEmptyClient(t *testing.T) {
	for _, c := range [][]string{{""}, {"bb-dev-cli", ""}} {
		if _, err := New(Config{IdPIssuer: idpIss, IdPAudience: "a", Clients: c, IdPKeys: func(context.Context) (jwk.Set, error) { return nil, nil },
			GatewayURL: gwURL, Issuer: "https://c", Audience: "bb-kas", TTL: time.Minute, ProofMaxAge: time.Minute}); err == nil {
			t.Errorf("clients %q accepted", c)
		}
	}
}

func TestVerifyCapability(t *testing.T) {
	f := newFix(t)
	u := &User{Subject: "alice", JKT: jkt(f.user)}
	tok, _, _ := f.a.MintKAS(u, tenant, asset, "confidential")
	c, err := f.a.VerifyCapability(tok)
	if err != nil || c.Subject != "alice" || c.Tenant != tenant || c.Asset != asset {
		t.Fatalf("control: own capability refused: %v %+v", err, c)
	}
	adm, _, _ := f.a.MintAdmin(&User{Subject: "svc", JKT: "k", ClientID: AdminClient, Roles: []string{AdminRole}})
	if _, err := f.a.VerifyCapability(adm); err == nil {
		t.Error("admin token accepted as a capability")
	}
	other := newFix(t)
	foreign, _, _ := other.a.MintKAS(u, tenant, asset, "confidential")
	if _, err := f.a.VerifyCapability(foreign); err == nil {
		t.Error("capability signed by another key accepted")
	}
	// Same signing key, wrong issuer / audience: must be refused (iss and aud are checked).
	for name, mut := range map[string]func(*Config){"issuer": func(c *Config) { c.Issuer = "https://other-issuer" }, "audience": func(c *Config) { c.Audience = "other-aud" }} {
		b := *f.a
		mut(&b.cfg)
		x, _, _ := b.MintKAS(u, tenant, asset, "confidential")
		if _, err := f.a.VerifyCapability(x); err == nil {
			t.Errorf("capability with another %s (same key) accepted", name)
		}
	}
	f.nowTime = f.nowTime.Add(2 * time.Minute)
	if _, err := f.a.VerifyCapability(tok); err == nil {
		t.Error("expired capability accepted")
	}
	if _, _, err := f.a.MintKAS(u, tenant, asset, "top-secret"); err == nil {
		t.Error("unknown classification minted")
	}
}

func TestMintBindsUserKeyAndAsset(t *testing.T) {
	f := newFix(t)
	u := &User{Subject: "alice", JKT: jkt(f.user)}
	tok, jti, err := f.a.MintKAS(u, tenant, asset, "confidential")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse([]byte(tok), jwt.WithKeySet(f.a.pub, jws.WithInferAlgorithmFromKey(true)), jwt.WithValidate(true),
		jwt.WithClock(jwt.ClockFunc(f.a.now)), jwt.WithIssuer("https://control.test:18104"), jwt.WithAudience("bb-kas"))
	if err != nil {
		t.Fatal(err)
	}
	cnf, _ := parsed.Get("cnf")
	ten, _ := parsed.Get("bb_tenant")
	as, _ := parsed.Get("bb_asset")
	cle, _ := parsed.Get("bb_clearance")
	_, hasRoles := parsed.Get("realm_access")
	_, hasUser := parsed.Get("preferred_username")
	if cle != "confidential" || hasRoles || hasUser {
		t.Fatalf("capability clearance=%v roles=%v username=%v; want asset classification, no roles, no username", cle, hasRoles, hasUser)
	}
	if cnf.(map[string]any)["jkt"] != jkt(f.user) || ten != tenant || as != asset || parsed.JwtID() != jti || parsed.Expiration().Sub(parsed.IssuedAt()) != time.Minute {
		t.Fatalf("capability claims wrong: cnf=%v tenant=%v asset=%v", cnf, ten, as)
	}
	if _, _, err := f.a.MintAdmin(u); err == nil {
		t.Fatal("admin token minted for a non-admin user")
	}
}

// The web console's tokens (azp bb-portal, aud bb-control) are accepted for
// device administration ONLY, never for capability (key-release) requests.
func TestDeviceAdminAllowListIsSeparate(t *testing.T) {
	f := newFix(t)
	ctx := context.Background()
	f.a.cfg.AdminClients, f.a.cfg.AdminAudience = []string{"bb-portal"}, "bb-control"
	portal := f.tokenX(f.idp, idpIss, "bb-portal", "erin", "bb-control", 5*time.Minute, jkt(f.user))
	devPath := AdminDevicesPath + "/" + tenant + "/" + asset + "/state/approved"
	if _, err := f.a.VerifyDeviceAdmin(ctx, portal, f.proof(f.user, gwURL+devPath, portal, f.nowTime, "d1"), "POST", devPath); err != nil {
		t.Fatalf("console token refused for device administration: %v", err)
	}
	if _, err := f.a.VerifyUser(ctx, portal, f.proof(f.user, gwURL+capPath(asset), portal, f.nowTime, "c1"), capPath(asset)); err == nil {
		t.Fatal("console token accepted for a capability (key-release) request")
	}
	if _, err := f.a.VerifyUserMethod(ctx, portal, f.proof(f.user, gwURL+capPath(asset), portal, f.nowTime, "c2"), "POST", capPath(asset)); err == nil {
		t.Fatal("console token accepted by VerifyUserMethod")
	}
	// the console CLIENT itself is refused for key release, even with the gateway audience
	portalGW := f.tokenX(f.idp, idpIss, "bb-portal", "erin", "bb-gateway", 5*time.Minute, jkt(f.user))
	if _, err := f.a.VerifyUser(ctx, portalGW, f.proof(f.user, gwURL+capPath(asset), portalGW, f.nowTime, "c3"), capPath(asset)); err == nil {
		t.Fatal("bb-portal token (aud bb-gateway) accepted for a capability (key-release) request")
	}
	// the admin audience is bound to the admin clients: a console token for the gateway, or an end-user client token for bb-control, is refused
	for name, tok := range map[string]string{
		"bb-portal with aud bb-gateway":  f.tokenX(f.idp, idpIss, "bb-portal", "erin", "bb-gateway", 5*time.Minute, jkt(f.user)),
		"bb-dev-cli with aud bb-control": f.tokenX(f.idp, idpIss, "bb-dev-cli", "erin", "bb-control", 5*time.Minute, jkt(f.user)),
	} {
		if _, err := f.a.VerifyDeviceAdmin(ctx, tok, f.proof(f.user, gwURL+devPath, tok, f.nowTime, "d-"+name), "POST", devPath); err == nil {
			t.Errorf("%s accepted for device administration", name)
		}
	}
	// the end-user clients keep working for device administration (admin tool)
	cli := f.token(f.idp, "dave", "bb-gateway", 5*time.Minute, jkt(f.user))
	if _, err := f.a.VerifyDeviceAdmin(ctx, cli, f.proof(f.user, gwURL+devPath, cli, f.nowTime, "d2"), "POST", devPath); err != nil {
		t.Fatalf("admin tool token refused: %v", err)
	}
	// without an admin list, the console token is refused everywhere
	f.a.cfg.AdminClients, f.a.cfg.AdminAudience = nil, ""
	if _, err := f.a.VerifyDeviceAdmin(ctx, portal, f.proof(f.user, gwURL+devPath, portal, f.nowTime, "d3"), "POST", devPath); err == nil {
		t.Fatal("console token accepted without a device-admin allow-list")
	}
}

func TestConfigAdminListNeedsAudience(t *testing.T) {
	set := jwk.NewSet()
	base := Config{IdPIssuer: idpIss, IdPAudience: "bb-gateway", Clients: []string{"bb-dev-cli"}, IdPKeys: func(context.Context) (jwk.Set, error) { return set, nil },
		GatewayURL: gwURL, Issuer: "https://control.test:18104", Audience: "bb-kas", TTL: time.Minute, ProofMaxAge: time.Minute}
	for _, c := range []struct {
		clients []string
		aud     string
	}{{[]string{"bb-portal"}, ""}, {nil, "bb-control"}, {[]string{""}, "bb-control"}} {
		cfg := base
		cfg.AdminClients, cfg.AdminAudience = c.clients, c.aud
		if _, err := New(cfg); err == nil {
			t.Errorf("accepted admin clients %v audience %q", c.clients, c.aud)
		}
	}
}
