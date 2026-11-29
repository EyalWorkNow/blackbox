//go:build ent

// Package enttest is the Enterprise vertical-slice end-to-end demo (make ent-demo).
// It runs against the REAL stack started by infra/dev/opentdf/up.sh: pinned OpenTDF
// platform v0.31.0 (KAS), Keycloak, PostgreSQL and the BLACKBOX gateway. Nothing is
// mocked; every step prints the observed result. It never skips: a missing stack fails.
package enttest

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"context"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

type demo struct {
	t      *testing.T
	dir    string
	bin    map[string]string
	env    map[string]string
	failed bool
}

func (d *demo) must(k string) string {
	v := os.Getenv(k)
	if v == "" {
		d.t.Fatalf("PRECONDITION FAILED: %s not set; run via make ent-demo (stack must be up)", k)
	}
	return v
}

func say(format string, a ...any) { fmt.Printf(format+"\n", a...) }

func (d *demo) step(id, title string) { say("\n=== STEP %s: %s", id, title) }

func (d *demo) check(id string, ok bool, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if ok {
		say("    PASS [%s] %s", id, msg)
		return
	}
	say("    FAIL [%s] %s", id, msg)
	d.t.Fatalf("STEP %s FAILED: %s", id, msg)
}

func (d *demo) build() {
	d.bin = map[string]string{}
	for _, c := range []string{"bbhelper:.", "bbent-fixture:./cmd/bbent-fixture", "bbent-admin:./cmd/bbent-admin"} {
		name, pkg, _ := strings.Cut(c, ":")
		out := filepath.Join(d.dir, name)
		cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
		cmd.Dir = ".."
		if b, err := cmd.CombinedOutput(); err != nil {
			d.t.Fatalf("build %s: %v\n%s", name, err, b)
		}
		d.bin[name] = out
	}
}

type openRes struct {
	Decision   string `json:"decision"`
	Mime       string `json:"mime"`
	ContentB64 string `json:"content_b64"`
	ReasonCode string `json:"reason_code"`
	Message    string `json:"message"`
}

// helper runs bbhelper with a user's credentials.
func (d *demo) helper(user, pass, client, tokenEndpoint string, args ...string) (string, error) {
	cmd := exec.Command(d.bin["bbhelper"], args...)
	cmd.Env = append(os.Environ(),
		"BB_USERNAME="+user, "BB_PASSWORD="+pass, "BB_CLIENT_ID="+client, "BB_TOKEN_ENDPOINT="+tokenEndpoint,
		"BB_AUDIT_LOG="+filepath.Join(d.dir, "client-audit.jsonl"))
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	if err != nil {
		return so.String(), fmt.Errorf("%v: %s", err, strings.TrimSpace(se.String()))
	}
	return so.String(), nil
}

func (d *demo) open(file, user, pass, client, tokenEndpoint string) openRes {
	out, err := d.helper(user, pass, client, tokenEndpoint, "open", "--file", file)
	if err != nil {
		d.t.Fatalf("bbhelper open: %v", err)
	}
	var r openRes
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		d.t.Fatalf("bbhelper open output not JSON: %q", out)
	}
	return r
}

func (d *demo) admin(args ...string) string {
	cmd := exec.Command(d.bin["bbent-admin"], args...)
	cmd.Env = append(os.Environ(), "BB_AUDIT_LOG="+filepath.Join(d.dir, "admin-audit.jsonl"))
	b, err := cmd.CombinedOutput()
	if err != nil {
		d.t.Fatalf("bbent-admin %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func claims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	return m
}

// readZip returns the entries of a container.
func readZip(t *testing.T, path string) map[string][]byte {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		out[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	return out
}

// rewriteZip writes src to dst with entry name replaced by mutate(content).
func rewriteZip(t *testing.T, src, dst, name string, mutate func([]byte) []byte) {
	b, _ := os.ReadFile(src)
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, _ := f.Open()
		c, _ := io.ReadAll(rc)
		rc.Close()
		if f.Name == name {
			c = mutate(c)
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(c)
	}
	_ = zw.Close()
	if err := os.WriteFile(dst, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mutateManifest(f func(m map[string]any)) func([]byte) []byte {
	return func(b []byte) []byte {
		m := map[string]any{}
		_ = json.Unmarshal(b, &m)
		f(m)
		o, _ := json.Marshal(m)
		return o
	}
}

// rawResult is the outcome of a hand-built rewrap request.
type rawResult struct {
	status  int
	body    string
	permit  bool
	keyLen  int // bytes of the DEK share recovered with our ephemeral private key
	kasCode string
}

// rawRewrap sends a fully valid, hand-built OpenTDF v2 rewrap request (SRT signed by the DPoP
// key, DPoP proof with ath, ephemeral RSA client key) for the container's KAO to target.
func rawRewrap(t *testing.T, target, tok string, key jwk.Key, container string) rawResult {
	ents := readZip(t, container)
	var mf struct {
		EncryptionInformation struct {
			Policy    string            `json:"policy"`
			KeyAccess []json.RawMessage `json:"keyAccess"`
		} `json:"encryptionInformation"`
	}
	if err := json.Unmarshal(ents["0.manifest.json"], &mf); err != nil {
		t.Fatal(err)
	}
	var kao kaspb.KeyAccess
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(mf.EncryptionInformation.KeyAccess[0], &kao); err != nil {
		t.Fatalf("kao: %v", err)
	}
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	ur := &kaspb.UnsignedRewrapRequest{
		ClientPublicKey: pubPEM,
		Requests: []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{{
			Policy:           &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "policy", Body: mf.EncryptionInformation.Policy},
			KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{{KeyAccessObjectId: "kao-0", KeyAccessObject: &kao}},
		}},
	}
	rb, _ := protojson.Marshal(ur)
	now := time.Now()
	st, _ := jwt.NewBuilder().Claim("requestBody", string(rb)).IssuedAt(now).Expiration(now.Add(time.Minute)).Build()
	srt, err := jwt.Sign(st, jwt.WithKey(jwa.ES256, key))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := protojson.Marshal(&kaspb.RewrapRequest{SignedRequestToken: string(srt)})
	url := target + "/kas.AccessService/Rewrap"
	proof, err := dpop.Proof(key, http.MethodPost, url, tok)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return rawResult{status: -1, body: err.Error()}
	}
	defer resp.Body.Close()
	rbody, _ := io.ReadAll(resp.Body)
	r := rawResult{status: resp.StatusCode, body: strings.TrimSpace(string(rbody))}
	if len(r.body) > 160 {
		r.body = r.body[:160] + "..."
	}
	if resp.StatusCode == http.StatusOK {
		var rr kaspb.RewrapResponse
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(rbody, &rr); err == nil {
			for _, pr := range rr.GetResponses() {
				for _, kr := range pr.GetResults() {
					if kr.GetStatus() == "permit" && len(kr.GetKasWrappedKey()) > 0 {
						r.permit = true
						if k, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, kr.GetKasWrappedKey(), nil); err == nil {
							r.keyLen = len(k)
						}
					} else {
						r.kasCode = kr.GetStatus() + ":" + kr.GetError()
					}
				}
			}
		}
	}
	return r
}

func (r rawResult) String() string {
	return fmt.Sprintf("HTTP %d permit=%v dek_share_bytes=%d %s body=%s", r.status, r.permit, r.keyLen, r.kasCode, r.body)
}

func TestEnterpriseDemo(t *testing.T) {
	d := &demo{t: t, dir: t.TempDir()}
	gw, direct := d.must("BB_PLATFORM_URL"), d.must("BB_DIRECT_KAS_URL")
	tokEP, otherEP := d.must("BB_TOKEN_ENDPOINT"), d.must("BB_OTHER_TOKEN_ENDPOINT")
	tenantA, tenantB := d.must("BB_TENANT_A"), d.must("BB_TENANT_B")
	aliceSub := d.must("BB_ALICE_SUB")
	aliceP, bobP, carolP := d.must("BB_ALICE_PASSWORD"), d.must("BB_BOB_PASSWORD"), d.must("BB_CAROL_PASSWORD")
	allow := strings.Split(d.must("BB_KAS_ALLOWLIST"), ",")
	d.build()
	ctx := context.Background()
	aliceKey, _ := dpop.NewKey()
	aliceTok := func() string {
		tk, err := idp.PasswordToken(ctx, tokEP, "bb-dev-cli", "alice", aliceP, aliceKey)
		if err != nil {
			t.Fatalf("alice login: %v", err)
		}
		return tk.AccessToken
	}

	d.step("0", "preflight: real services reachable")
	for _, u := range []string{gw + "/healthz", direct + "/healthz"} {
		resp, err := http.Get(u)
		code := -1
		if err == nil {
			code = resp.StatusCode
			resp.Body.Close()
		}
		d.check("0", code == 200, "GET %s -> %d", u, code)
	}
	say("    note: KAS is deliberately reachable at %s (bypass probe); step 10 proves it is not usable", direct)

	d.step("1", "generate synthetic PDF fixture")
	pdf := filepath.Join(d.dir, "fixture.pdf")
	if b, err := exec.Command(d.bin["bbent-fixture"], "--out", pdf).CombinedOutput(); err != nil {
		t.Fatalf("fixture: %v %s", err, b)
	}
	orig, _ := os.ReadFile(pdf)
	origSum := sum(orig)
	d.check("1", bytes.HasPrefix(orig, []byte("%PDF-1.4")) && bytes.HasSuffix(orig, []byte("%%EOF\n")), "fixture %d bytes, sha256=%s", len(orig), origSum)

	d.step("2-3", "encrypt with OpenTDF Go SDK v0.36.0 into a .blackbox container (profile bbx-tdf3-v1)")
	box := filepath.Join(d.dir, "fixture.pdf.blackbox")
	out, err := d.helper("alice", aliceP, "bb-dev-cli", tokEP, "protect", "--in", pdf, "--out", box, "--tenant", tenantA, "--classification", "confidential")
	d.check("2", err == nil, "bbhelper protect -> %s (err=%v)", strings.TrimSpace(out), err)
	st, _ := os.Stat(box)
	ents := readZip(t, box)
	var mf profile.Manifest
	_ = json.Unmarshal(ents["0.manifest.json"], &mf)
	pol, _ := base64.StdEncoding.DecodeString(mf.EncryptionInformation.Policy)
	say("    container %d bytes, entries=%d, KAO url=%s kid=%s type=%s", st.Size(), len(ents), mf.EncryptionInformation.KeyAccess[0].URL, mf.EncryptionInformation.KeyAccess[0].KID, mf.EncryptionInformation.KeyAccess[0].Type)
	say("    policy=%s", pol)
	d.check("3", !bytes.Contains(ents["0.payload"], []byte("SYN-PDF-0001")), "payload does not contain the plaintext marker")
	f, _ := os.Open(box)
	c, err := profile.ValidateContainer(f, st.Size(), allow)
	f.Close()
	d.check("3", err == nil && c.Tenant == tenantA && c.Classification == "confidential", "profile validator accepts it: tenant=%s classification=%s mime=%s err=%v", c.Tenant, c.Classification, c.MimeType, err)
	f, _ = os.Open(box)
	_, err = profile.ValidateContainer(f, st.Size(), []string{"https://other-kas.invalid"})
	f.Close()
	d.check("3", err != nil, "profile validator rejects the same container when its KAS is not allowlisted: %v", err)

	d.step("4", "authenticate alice via Keycloak (OIDC password grant, DEV ONLY; DPoP-bound)")
	at := aliceTok()
	cl := claims(at)
	cnf, _ := cl["cnf"].(map[string]any)
	d.check("4", cl["sub"] == aliceSub && cnf["jkt"] != nil, "token iss=%v aud=%v azp=%v sub=alice cnf.jkt=%v", cl["iss"], cl["aud"], cl["azp"], cnf["jkt"] != nil)

	d.step("5", "request the key through the BLACKBOX gateway and get it")
	r := d.open(box, "alice", aliceP, "bb-dev-cli", tokEP)
	d.check("5", r.Decision == "allow" && r.ContentB64 != "", "bbhelper open (SDK -> gateway -> KAS rewrap) -> decision=%s mime=%s reason=%s", r.Decision, r.Mime, r.ReasonCode)
	rr := rawRewrap(t, gw, aliceTok(), aliceKey, box)
	d.check("5", rr.permit && rr.keyLen > 0, "control: hand-built rewrap via gateway -> %s", rr)
	rr = rawRewrap(t, direct, aliceTok(), aliceKey, box)
	d.check("5", rr.status == 401 && !rr.permit, "control: SAME request sent directly to KAS while alice IS authorized -> %s", rr)

	d.step("6", "decrypt and compare SHA-256")
	plain, _ := base64.StdEncoding.DecodeString(r.ContentB64)
	d.check("6", sum(plain) == origSum, "decrypted %d bytes sha256=%s (original %s)", len(plain), sum(plain), origSum)

	d.step("E1", "wrong user: bob (authenticated, no grant)")
	r = d.open(box, "bob", bobP, "bb-dev-cli", tokEP)
	d.check("E1", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_DENIED", "bob -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E2", "wrong tenant: carol (granted tenant B only) opens a tenant A file")
	r = d.open(box, "carol", carolP, "bb-dev-cli", tokEP)
	d.check("E2", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_DENIED", "carol -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E3", "foreign audience: alice token from client bb-dev-noaud (no bb-gateway audience)")
	r = d.open(box, "alice", aliceP, "bb-dev-noaud", tokEP)
	d.check("E3", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "AUTH_REQUIRED", "-> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E4", "foreign issuer: alice from realm bb-other (same username/password, correct audience)")
	r = d.open(box, "alice", aliceP, "bb-dev-cli", otherEP)
	d.check("E4", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "AUTH_REQUIRED", "-> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E5", "expired token: bb-dev-short (10 s lifetime), used after 17 s (10 s lifetime + 5 s gateway clock skew + margin)")
	sk, _ := dpop.NewKey()
	stok, err := idp.PasswordToken(ctx, tokEP, "bb-dev-short", "alice", aliceP, sk)
	if err != nil {
		t.Fatalf("short login: %v", err)
	}
	sc := claims(stok.AccessToken)
	life, _ := sc["exp"].(float64)
	iat, _ := sc["iat"].(float64)
	d.check("E5", life-iat > 0 && life-iat <= 10, "short token lifetime exp-iat=%.0fs", life-iat)
	rr = rawRewrap(t, gw, stok.AccessToken, sk, box)
	d.check("E5", rr.permit, "fresh short-lived token via gateway (control) -> %s", rr)
	time.Sleep(17 * time.Second)
	rr = rawRewrap(t, gw, stok.AccessToken, sk, box)
	d.check("E5", rr.status == 401 && !rr.permit, "same token after expiry -> %s", rr)
	d.step("E6", "tampered containers")
	t1 := filepath.Join(d.dir, "tamper-kas-url.blackbox")
	rewriteZip(t, box, t1, "0.manifest.json", mutateManifest(func(m map[string]any) {
		m["encryptionInformation"].(map[string]any)["keyAccess"].([]any)[0].(map[string]any)["url"] = "http://attacker.invalid:18100"
	}))
	r = d.open(t1, "alice", aliceP, "bb-dev-cli", tokEP)
	d.check("E6a", r.Decision == "deny" && r.ReasonCode == "UNSUPPORTED_FORMAT", "KAS URL swapped to a foreign host -> decision=%s reason=%s (rejected before any network call)", r.Decision, r.ReasonCode)
	t2 := filepath.Join(d.dir, "tamper-payload.blackbox")
	rewriteZip(t, box, t2, "0.payload", func(b []byte) []byte { c := bytes.Clone(b); c[len(c)/2] ^= 0x01; return c })
	r = d.open(t2, "alice", aliceP, "bb-dev-cli", tokEP)
	d.check("E6b", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "INVALID_REQUEST", "one payload bit flipped -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	t3 := filepath.Join(d.dir, "tamper-policy.blackbox")
	rewriteZip(t, box, t3, "0.manifest.json", mutateManifest(func(m map[string]any) {
		ei := m["encryptionInformation"].(map[string]any)
		p, _ := base64.StdEncoding.DecodeString(ei["policy"].(string))
		p = bytes.ReplaceAll(p, []byte(tenantA), []byte(tenantB))
		ei["policy"] = base64.StdEncoding.EncodeToString(p)
	}))
	r = d.open(t3, "carol", carolP, "bb-dev-cli", tokEP)
	d.check("E6c", r.Decision == "deny" && r.ContentB64 == "", "policy rewritten to tenant B, opened by carol (tenant B grant; gateway passes) -> KAS policy binding refuses: decision=%s reason=%s", r.Decision, r.ReasonCode)
	t4 := filepath.Join(d.dir, "tamper-truncated.blackbox")
	full, _ := os.ReadFile(box)
	_ = os.WriteFile(t4, full[:len(full)-200], 0o600)
	r = d.open(t4, "alice", aliceP, "bb-dev-cli", tokEP)
	d.check("E6d", r.Decision == "deny" && r.ReasonCode == "UNSUPPORTED_FORMAT", "truncated container -> decision=%s reason=%s", r.Decision, r.ReasonCode)

	d.step("7", "revoke alice's grant on tenant A (BLACKBOX authorization layer)")
	d.check("7", strings.Contains(d.admin("revoke", "--subject", aliceSub, "--tenant", tenantA), `"changed":1`), "bbent-admin revoke -> grant revoked")

	d.step("8-9", "alice requests the key again -> must be denied")
	r = d.open(box, "alice", aliceP, "bb-dev-cli", tokEP)
	d.check("9", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_DENIED", "bbhelper open after revocation -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	rr = rawRewrap(t, gw, aliceTok(), aliceKey, box)
	d.check("9", rr.status == 403 && !rr.permit, "hand-built rewrap via gateway after revocation -> %s", rr)

	d.step("10", "direct KAS access bypassing the gateway cannot release the key")
	rr = rawRewrap(t, direct, aliceTok(), aliceKey, box)
	d.check("10a", rr.status == 401 && !rr.permit, "valid Keycloak token + valid DPoP proof + valid SRT straight to KAS -> %s", rr)
	// 10b: attacker forges a token that claims the gateway as issuer, signed with its own key.
	ak, _ := dpop.NewKey()
	atp, _ := dpop.Thumbprint(ak)
	signer, _ := dpop.NewKey()
	_ = signer.Set(jwk.KeyIDKey, "forged")
	now := time.Now()
	ft, _ := jwt.NewBuilder().Issuer(gw).Audience([]string{"bb-kas"}).Subject(aliceSub).IssuedAt(now).Expiration(now.Add(time.Minute)).
		Claim("cnf", map[string]any{"jkt": atp}).Claim("bb_tenant", tenantA).Claim("bb_clearance", "restricted").
		Claim("realm_access", map[string]any{"roles": []string{"opentdf-standard"}}).Build()
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "at+jwt")
	forged, _ := jwt.Sign(ft, jwt.WithKey(jwa.ES256, signer, jws.WithProtectedHeaders(hdr)))
	rr = rawRewrap(t, direct, string(forged), ak, box)
	d.check("10b", rr.status == 401 && !rr.permit, "forged token claiming iss=gateway (attacker-signed) straight to KAS -> %s", rr)
	rr = rawRewrap(t, gw, string(forged), ak, box)
	d.check("10c", rr.status == 401 && !rr.permit, "same forged token presented to the gateway -> %s", rr)

	say("\nALL STEPS PASSED (0-10, E1-E6). Evidence level claimed: INTEGRATION_TESTED (dev stack, not production).")
}
