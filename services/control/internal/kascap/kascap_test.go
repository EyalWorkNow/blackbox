package kascap

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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
	a, err := New(Config{IdPIssuer: idpIss, IdPAudience: "bb-gateway", IdPKeys: func(context.Context) (jwk.Set, error) { return set, nil },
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
	b := jwt.NewBuilder().Issuer(idpIss).Audience([]string{aud}).Subject(sub).IssuedAt(f.nowTime).Expiration(f.nowTime.Add(exp)).
		Claim("azp", "bb-dev-cli").Claim("preferred_username", sub)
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
	pub, _ := jwk.PublicKeyOf(k)
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "dpop+jwt")
	_ = hdr.Set(jws.JWKKey, pub)
	tok, _ := jwt.NewBuilder().JwtID(jti).IssuedAt(iat).Claim("htm", "POST").Claim("htu", htu).Claim("ath", ath(at)).Build()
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
	attacker := key(t)
	cases := []struct {
		name         string
		token, proof string
		path         string
		want         string
	}{
		{"replayed proof", good, f.proof(f.user, gwURL+capPath(asset), good, f.nowTime, "j-ok"), capPath(asset), "replayed"},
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

func TestMintBindsUserKeyAndAsset(t *testing.T) {
	f := newFix(t)
	u := &User{Subject: "alice", JKT: jkt(f.user)}
	tok, jti, err := f.a.MintKAS(u, tenant, asset)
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
	if cnf.(map[string]any)["jkt"] != jkt(f.user) || ten != tenant || as != asset || parsed.JwtID() != jti || parsed.Expiration().Sub(parsed.IssuedAt()) != time.Minute {
		t.Fatalf("capability claims wrong: cnf=%v tenant=%v asset=%v", cnf, ten, as)
	}
	if _, _, err := f.a.MintAdmin(u); err == nil {
		t.Fatal("admin token minted for a non-admin user")
	}
}
