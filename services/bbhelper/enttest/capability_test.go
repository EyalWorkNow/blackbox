//go:build ent

package enttest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

// capURL is the gateway URL a user's capability request (and its DPoP htu) names.
func capURL(gw, tenant, asset string) string {
	return gw + "/bb/v1/kas-capability/" + tenant + "/" + asset
}

// capResult is the answer to a capability request.
type capResult struct {
	status int
	token  string
	body   string
}

func (c capResult) String() string {
	b := c.body
	if len(b) > 120 {
		b = b[:120] + "..."
	}
	return "HTTP " + http.StatusText(c.status) + " capability=" + map[bool]string{true: "issued", false: "none"}[c.token != ""] + " body=" + b
}

func readCap(resp *http.Response, err error) capResult {
	if err != nil {
		return capResult{status: -1, body: err.Error()}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	var out struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal(b, &out)
	r := capResult{status: resp.StatusCode, body: strings.TrimSpace(string(b))}
	if resp.StatusCode == http.StatusOK {
		r.token, r.body = out.AccessToken, "{access_token:...}"
	}
	return r
}

// gwCapability is the honest client path: the user asks the gateway for a capability with
// its IdP token and a DPoP proof for exactly this tenant and asset.
func gwCapability(t *testing.T, gw, idpTok string, key jwk.Key, tenant, asset string) capResult {
	u := capURL(gw, tenant, asset)
	p, err := dpop.Proof(key, http.MethodPost, u, idpTok)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, u, nil)
	req.Header.Set("Authorization", "DPoP "+idpTok)
	req.Header.Set("DPoP", p)
	return readCap((&http.Client{Timeout: 20 * time.Second}).Do(req))
}

// policyOf returns the (possibly tampered) policy tenant and asset of a container.
func policyOf(t *testing.T, container string) (string, string) {
	d, err := profile.CheckPolicyB64(kaoFrom(t, container).policy)
	if err != nil {
		t.Fatalf("policy of %s: %v", container, err)
	}
	return d.Tenant, d.Asset
}

// gwRewrap: capability for the first container's policy (tenant, asset), then the rewrap via
// the gateway with that capability. A refused capability is reported as the rawResult.
func gwRewrap(t *testing.T, gw, idpTok string, key jwk.Key, containers ...string) rawResult {
	tenant, asset := policyOf(t, containers[0])
	c := gwCapability(t, gw, idpTok, key, tenant, asset)
	if c.token == "" {
		return rawResult{status: c.status, body: "capability refused: " + c.body}
	}
	return rawRewrap(t, gw, c.token, key, containers...)
}

// attacker is a COMPROMISED GATEWAY: it holds the gateway's mTLS client certificate and key
// (so it can call the control plane exactly as the gateway does), it sees every request
// users send through it (IdP tokens, DPoP proofs, SRTs) and it can reach KAS directly (it
// shares KAS's network namespace). It does not hold any user's DPoP private key.
type attacker struct {
	t   *testing.T
	ctl string
	c   *http.Client
	key jwk.Key // the attacker's own key
	kas string
}

func (a *attacker) capability(token, proof, tenant, asset string) capResult {
	b, _ := json.Marshal(map[string]string{"access_token": token, "dpop": proof, "tenant": tenant, "asset": asset})
	return readCap(a.c.Post(a.ctl+"/v1/kas/capability", "application/json", bytes.NewReader(b)))
}

// release tries to turn whatever it obtained into a key: with its own key (it has no other).
func (a *attacker) release(c capResult, box string) rawResult {
	if c.token == "" {
		return rawResult{status: c.status, body: "no capability: " + c.body}
	}
	return rawRewrap(a.t, a.kas, c.token, a.key, box)
}

// forgeIdPToken signs a Keycloak-shaped access token for sub with the attacker's own key.
func forgeIdPToken(t *testing.T, iss, sub string, signer jwk.Key) string {
	tp, _ := dpop.Thumbprint(signer)
	now := time.Now()
	tok, _ := jwt.NewBuilder().Issuer(iss).Audience([]string{"bb-gateway"}).Subject(sub).IssuedAt(now).Expiration(now.Add(5*time.Minute)).
		Claim("azp", "bb-dev-cli").Claim("cnf", map[string]any{"jkt": tp}).Build()
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.KeyIDKey, "forged")
	_ = hdr.Set(jws.TypeKey, "JWT")
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, signer, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// oldProof signs a DPoP proof with key whose iat is age in the past (a captured old proof).
func oldProof(t *testing.T, key jwk.Key, u, tok string, age time.Duration) string {
	pub, _ := jwk.PublicKeyOf(key)
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "dpop+jwt")
	_ = hdr.Set(jws.JWKKey, pub)
	pt, _ := jwt.NewBuilder().JwtID(dpop.NewID()).IssuedAt(time.Now().Add(-age)).Claim("htm", http.MethodPost).Claim("htu", u).Claim("ath", dpop.ATH(tok)).Build()
	out, err := jwt.Sign(pt, jwt.WithKey(jwa.ES256, key, jws.WithProtectedHeaders(hdr)))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// compromisedGateway runs step G while alice holds a grant on asset A (before revocation).
func compromisedGateway(d *demo, a *attacker, gw, idpIss, aliceSub, tenantA, assetA, tenantB, assetB, box string,
	aliceTok string, aliceKey jwk.Key, bobTok string, bobKey jwk.Key, shortTok string, shortKey jwk.Key) {
	t := d.t
	d.step("G", "COMPROMISED GATEWAY (holds the gateway mTLS identity, sees all user traffic, reaches KAS directly; no user private key)")
	uA := capURL(gw, tenantA, assetA)

	// G0: both factors are required at the decision point.
	pA, _ := dpop.Proof(aliceKey, http.MethodPost, uA, aliceTok)
	b, _ := json.Marshal(map[string]string{"access_token": aliceTok, "dpop": pA, "tenant": tenantA, "asset": assetA})
	resp, err := mtlsClient(t, d.must("BB_CA_FILE"), d.must("BB_ADMIN_CERT"), d.must("BB_ADMIN_KEY")).Post(a.ctl+"/v1/kas/capability", "application/json", bytes.NewReader(b))
	c := readCap(resp, err)
	d.check("G0", c.status == 403 && c.token == "", "alice's genuine fresh proof presented with a NON-gateway client cert (bb-ent-admin) -> %s", c)
	_, err = (&http.Client{Timeout: 5 * time.Second}).Post(a.ctl+"/v1/kas/capability", "application/json", bytes.NewReader(b))
	d.check("G0", err != nil, "same proof without any client certificate -> %s", errStr(err))

	// G1: the attacker relays a genuine request; it gets a capability but cannot use it.
	pA, _ = dpop.Proof(aliceKey, http.MethodPost, uA, aliceTok)
	c = a.capability(aliceTok, pA, tenantA, assetA)
	d.check("G1", c.status == 200 && c.token != "", "control: alice's genuine in-flight request relayed by the attacker -> %s", c)
	cl := claims(c.token)
	cnf, _ := cl["cnf"].(map[string]any)
	atp, _ := dpop.Thumbprint(aliceKey)
	d.check("G1", cnf["jkt"] == atp && cl["iss"] == d.must("BB_CAP_ISSUER") && cl["bb_asset"] == assetA, "capability iss=%v sub=alice bb_tenant=%v bb_asset=%v cnf.jkt=alice's key exp-iat=%.0fs", cl["iss"], cl["bb_tenant"], cl["bb_asset"], cl["exp"].(float64)-cl["iat"].(float64))
	_, hasRoles := cl["realm_access"]
	_, hasName := cl["preferred_username"]
	d.check("G1", cl["bb_clearance"] == "confidential" && !hasRoles && !hasName, "capability bb_clearance=%v (the asset's registered classification), roles present=%v, preferred_username present=%v", cl["bb_clearance"], hasRoles, hasName)
	pu := gw + "/policy.attributes.AttributesService/ListAttributes"
	pp, _ := dpop.Proof(aliceKey, http.MethodPost, pu, c.token)
	preq, _ := http.NewRequest(http.MethodPost, pu, strings.NewReader("{}"))
	preq.Header.Set("Content-Type", "application/json")
	preq.Header.Set("Authorization", "DPoP "+c.token)
	preq.Header.Set("DPoP", pp)
	pc := -1
	if presp, err := (&http.Client{Timeout: 10 * time.Second}).Do(preq); err == nil {
		pc = presp.StatusCode
		presp.Body.Close()
	}
	d.check("G1", pc == 403, "alice's capability (her own key) on the gateway policy API (attribute enumeration) -> HTTP %d", pc)
	rr := a.release(c, box)
	d.check("G1", !rr.permit && rr.keyLen == 0 && rr.status == 401, "attacker uses that capability at KAS with its own DPoP key + its own SRT/ephemeral key -> %s", rr)
	g1cap := c.token
	rr = rawRewrap(t, gw, c.token, aliceKey, box)
	d.check("G1", rr.permit && rr.keyLen > 0, "control: the SAME capability used by alice (her key) -> %s", rr)
	again := rr.again(a.kas)
	d.check("G2", !again.permit && again.status == 401, "attacker REPLAYS alice's captured rewrap request straight to KAS (same capability, proof, SRT, Host) -> %s", again)
	say("    note: even an accepted replay would return the key wrapped to alice's ephemeral public key")

	// G2: replay of the capability request.
	c = a.capability(aliceTok, pA, tenantA, assetA)
	d.check("G2", c.status == 401 && c.token == "", "attacker REPLAYS alice's captured capability request (same token + DPoP proof) -> %s", c)

	// G3: no grant.
	pb, _ := dpop.Proof(bobKey, http.MethodPost, uA, bobTok)
	c = a.capability(bobTok, pb, tenantA, assetA)
	d.check("G3", c.status == 403 && c.token == "", "bob's genuine request for asset A (bob has no grant) relayed -> %s", c)
	uB := capURL(gw, tenantB, assetB)
	pB, _ := dpop.Proof(aliceKey, http.MethodPost, uB, aliceTok)
	c = a.capability(aliceTok, pB, tenantB, assetB)
	d.check("G3", c.status == 403 && c.token == "", "alice's genuine request for tenant-B asset B (no membership, no grant) relayed -> %s", c)

	// G4: proof reused for another asset.
	pA, _ = dpop.Proof(aliceKey, http.MethodPost, uA, aliceTok)
	c = a.capability(aliceTok, pA, tenantB, assetB)
	d.check("G4", c.status == 401 && c.token == "" && strings.Contains(c.body, "AUTH_REQUIRED"), "alice's fresh proof for asset A re-targeted to (tenant B, asset B) -> %s", c)

	// G5: forged identity.
	forged := forgeIdPToken(t, idpIss, aliceSub, a.key)
	fp, _ := dpop.Proof(a.key, http.MethodPost, uA, forged)
	c = a.capability(forged, fp, tenantA, assetA)
	rr = a.release(c, box)
	d.check("G5", c.status == 401 && !rr.permit && rr.keyLen == 0, "attacker-signed token claiming sub=alice (iss=Keycloak, cnf=attacker key) -> %s; release attempt -> %s", c, rr)
	fp, _ = dpop.Proof(a.key, http.MethodPost, uA, aliceTok)
	c = a.capability(aliceTok, fp, tenantA, assetA)
	d.check("G5", c.status == 401 && c.token == "", "alice's genuine token + a DPoP proof made with the attacker's key -> %s", c)
	ft := forgeIdPToken(t, d.must("BB_CAP_ISSUER"), aliceSub, a.key)
	rr = rawRewrap(t, a.kas, ft, a.key, box)
	d.check("G5", rr.status == 401 && !rr.permit, "attacker mints its OWN 'capability' (iss=control issuer, own key) straight to KAS -> %s", rr)

	// G6: expired proof / expired token.
	c = a.capability(aliceTok, oldProof(t, aliceKey, uA, aliceTok, 2*time.Minute), tenantA, assetA)
	d.check("G6", c.status == 401 && c.token == "", "alice-signed proof with iat 120 s in the past (captured old proof) -> %s", c)
	sp, _ := dpop.Proof(shortKey, http.MethodPost, uA, shortTok)
	c = a.capability(shortTok, sp, tenantA, assetA)
	d.check("G6", c.status == 401 && c.token == "", "expired IdP token (bb-dev-short, past exp) with a fresh proof by its own key -> %s", c)

	// G7: no gateway-asserted decisions: the re-check needs a capability the control plane signed.
	post := func(path string, v any) (int, string) {
		b, _ := json.Marshal(v)
		resp, err := a.c.Post(a.ctl+path, "application/json", bytes.NewReader(b))
		if err != nil {
			return -1, err.Error()
		}
		defer resp.Body.Close()
		bb, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(bb))
	}
	code, body := post("/v1/kas/decision", map[string]string{"issuer": idpIss, "subject": aliceSub, "tenant": tenantA, "asset": assetA, "action": "view"})
	d.check("G7", code == 404, "attacker asks the former gateway-asserted decision endpoint about alice -> HTTP %d %s", code, body)
	code, body = post("/v1/kas/recheck", map[string]string{"capability": ft})
	d.check("G7", code == 401, "attacker's self-minted 'capability' on the re-check endpoint -> HTTP %d %s", code, body)
	code, body = post("/v1/kas/recheck", map[string]string{"capability": g1cap})
	d.check("G7", code == 200 && strings.Contains(body, `"allow":true`), "RESIDUAL (documented): re-check of a capability it RELAYED for alice -> HTTP %d %s (only users who sent it a proof; no key)", code, body)
}

// compromisedGatewayRevoked runs after alice's grant is revoked.
func compromisedGatewayRevoked(d *demo, a *attacker, gw, tenantA, assetA, aliceTok string, aliceKey jwk.Key) {
	d.step("G8", "compromised gateway after revocation")
	p, _ := dpop.Proof(aliceKey, http.MethodPost, capURL(gw, tenantA, assetA), aliceTok)
	c := a.capability(aliceTok, p, tenantA, assetA)
	d.check("G8", c.status == 403 && c.token == "", "alice's genuine FRESH request relayed after her grant was revoked -> %s", c)
}
