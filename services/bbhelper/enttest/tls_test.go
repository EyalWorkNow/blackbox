//go:build ent

package enttest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
)

func mtlsClient(t *testing.T, caFile, cert, key string) *http.Client {
	tc, err := devtls.ClientConfig(caFile, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
}

// rogue builds, at runtime, an attacker CA and a client certificate it signed that claims
// the gateway's identity. Nothing is written to disk.
func rogue(t *testing.T) (*x509.CertPool, tls.Certificate) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rogue CA"}, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "bb-ent-gateway"}, DNSNames: []string{"bb-ent-gateway", "localhost"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, lt, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func errStr(err error) string {
	if err == nil {
		return "<nil>"
	}
	s := err.Error()
	if len(s) > 150 {
		s = s[:150] + "..."
	}
	return s
}

// pgStartup sends a PostgreSQL startup message on conn and returns the server's first reply.
func pgStartup(conn net.Conn) string {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, int32(196608))
	body.WriteString("user\x00postgres\x00database\x00postgres\x00\x00")
	msg := make([]byte, 4, 4+body.Len())
	binary.BigEndian.PutUint32(msg, uint32(4+body.Len()))
	_, _ = conn.Write(append(msg, body.Bytes()...))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 512)
	n, _ := io.ReadAtLeast(conn, b, 1)
	return strings.ToValidUTF8(string(b[:n]), "?")
}

// pgTLS sends SSLRequest and runs a TLS handshake with serverName (dev CA roots).
func pgTLS(addr, serverName string, roots *x509.CertPool) error {
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_, _ = c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f})
	one := make([]byte, 1)
	if _, err := io.ReadFull(c, one); err != nil || one[0] != 'S' {
		return err
	}
	tc := tls.Client(c, &tls.Config{ServerName: serverName, RootCAs: roots, MinVersion: tls.VersionTLS12})
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	return tc.Handshake()
}

func tlsChecks(d *demo, caFile string) {
	t := d.t
	roots, err := devtls.Pool(caFile)
	if err != nil {
		t.Fatal(err)
	}
	d.step("T", "TLS on every hop: plain HTTP/plain PostgreSQL refused, wrong CA / wrong name / missing or foreign client cert fail")
	plain := &http.Client{Timeout: 5 * time.Second}
	host := func(u string) string { p, _ := url.Parse(u); return p.Host }
	gwHost, kcAddr := host(d.must("BB_PLATFORM_URL")), d.must("BB_KC_ADDR")
	for _, hp := range []string{gwHost, host(d.must("BB_DIRECT_KAS_URL")), host(d.must("BB_CONTROL_URL"))} {
		resp, err := plain.Get("http://" + hp + "/healthz")
		body := ""
		code := -1
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			code, body = resp.StatusCode, string(b)
		}
		d.check("T1", code == 400 && strings.Contains(body, "HTTPS server"), "plain http://%s -> HTTP %d %q err=%s", hp, code, strings.TrimSpace(body), errStr(err))
	}
	resp, err := plain.Get("http://" + kcAddr + "/auth/realms/blackbox")
	kcOK := err == nil && resp.StatusCode == 200
	if err == nil {
		resp.Body.Close()
	}
	d.check("T1", !kcOK, "plain http://%s (Keycloak, HTTP disabled) -> no realm served (err=%s)", kcAddr, errStr(err))
	dbAddr := d.must("BB_DB_ADDR")
	c, err := net.DialTimeout("tcp", dbAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	reply := pgStartup(c)
	c.Close()
	d.check("T2", strings.HasPrefix(reply, "E") && strings.Contains(reply, "no encryption"), "PostgreSQL startup without TLS -> server error %q", strings.TrimSpace(reply[min(len(reply), 9):]))

	rp, rcert := rogue(t)
	rc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: rp}}}
	for _, u := range []string{d.must("BB_PLATFORM_URL") + "/healthz", d.must("BB_KC_URL") + "/realms/blackbox", d.must("BB_CONTROL_URL") + "/v1/healthz"} {
		_, err := rc.Get(u)
		d.check("T3", err != nil && strings.Contains(err.Error(), "unknown authority"), "client trusting a different CA -> %s: %s", u, errStr(err))
	}
	conn, err := tls.Dial("tcp", gwHost, &tls.Config{RootCAs: roots, ServerName: "keycloak"})
	if err == nil {
		conn.Close()
	}
	d.check("T4", err != nil && strings.Contains(err.Error(), "not keycloak"), "gateway certificate checked under another name (keycloak) -> %s", errStr(err))
	err = pgTLS(dbAddr, "127.0.0.1", roots)
	d.check("T4", err != nil && strings.Contains(err.Error(), "127.0.0.1"), "PostgreSQL verify-full under a name the cert lacks (127.0.0.1) -> %s", errStr(err))
	err = pgTLS(dbAddr, "db", roots)
	d.check("T4", err == nil, "control: PostgreSQL TLS handshake as 'db' with the dev CA -> err=%s", errStr(err))

	ctl := d.must("BB_CONTROL_URL")
	body := `{"capability":"not-a-capability"}`
	post := func(c *http.Client, path, body string) (int, error) {
		resp, err := c.Post(ctl+path, "application/json", strings.NewReader(body))
		if err != nil {
			return -1, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	code, err := post(&http.Client{Timeout: 5 * time.Second}, "/v1/kas/recheck", body)
	d.check("T5", code == -1 && err != nil, "control plane without a client certificate -> %s", errStr(err))
	// GetClientCertificate presents the rogue cert even though the server asks for dev-CA certs.
	roguec := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &rcert, nil }}}}
	code, err = post(roguec, "/v1/kas/recheck", body)
	d.check("T5", code == -1 && err != nil, "client cert 'bb-ent-gateway' signed by a rogue CA -> %s", errStr(err))
	admin := mtlsClient(t, caFile, d.must("BB_ADMIN_CERT"), d.must("BB_ADMIN_KEY"))
	code, err = post(admin, "/v1/kas/recheck", body)
	d.check("T5", code == 403, "admin client cert on the re-check endpoint -> HTTP %d err=%s", code, errStr(err))
	gwc := mtlsClient(t, caFile, d.must("BB_GATEWAY_CLIENT_CERT"), d.must("BB_GATEWAY_CLIENT_KEY"))
	code, err = post(gwc, "/v1/admin/grants/revoke", `{"tenant":"`+d.must("BB_TENANT_A")+`","grant":"`+d.must("BB_GRANT_ALICE_A")+`"}`)
	d.check("T5", code == 403, "gateway client cert on the revoke endpoint -> HTTP %d err=%s", code, errStr(err))
	code, err = post(gwc, "/v1/kas/recheck", body)
	d.check("T5", code == 401, "gateway client cert on the re-check endpoint WITHOUT a control-signed capability -> HTTP %d err=%s", code, errStr(err))
	old := `{"issuer":"x","subject":"x","tenant":"` + d.must("BB_TENANT_A") + `","asset":"` + d.must("BB_ASSET_A") + `","action":"view"}`
	code, err = post(gwc, "/v1/kas/decision", old)
	d.check("T5", code == 404, "former gateway-asserted decision endpoint /v1/kas/decision -> HTTP %d err=%s", code, errStr(err))
}

func pkceChecks(d *demo, authEP, tokEP, aliceP string) {
	key, _ := dpop.NewKey()
	const redirect = "http://127.0.0.1:18199/callback" // loopback; never followed by the probe
	d.step("P", "PKCE (S256 required) authorization-code login; password grant disabled")
	code, e, _ := exchange(tokEP, url.Values{"grant_type": {"password"}, "client_id": {"bb-dev-cli"}, "username": {"alice"}, "password": {aliceP}}, key)
	d.check("P0", code >= 400 && code < 500, "password grant on bb-dev-cli -> HTTP %d %s", code, e)
	c, idpErr, err := codeFor(authEP, "bb-dev-cli", "alice", aliceP, redirect, nil)
	d.check("P1", c == "" && idpErr != "" && err == nil, "authorization request WITHOUT code_challenge -> refused: %s (err=%v)", idpErr, err)
	c, idpErr, err = codeFor(authEP, "bb-dev-cli", "alice", aliceP, redirect, url.Values{"code_challenge": {"plain-challenge-value-0123456789abcdefghijklmnop"}, "code_challenge_method": {"plain"}})
	d.check("P1", c == "" && idpErr != "" && err == nil, "authorization request with method=plain -> refused: %s (err=%v)", idpErr, err)
	ver := oauth2.GenerateVerifier()
	ch := url.Values{"code_challenge": {oauth2.S256ChallengeFromVerifier(ver)}, "code_challenge_method": {"S256"}}
	base := func(code string) url.Values {
		return url.Values{"grant_type": {"authorization_code"}, "client_id": {"bb-dev-cli"}, "code": {code}, "redirect_uri": {redirect}}
	}
	get := func(id string) string {
		c, idpErr, err := codeFor(authEP, "bb-dev-cli", "alice", aliceP, redirect, ch)
		if c == "" {
			d.check(id, false, "could not obtain a code: %s %v", idpErr, err)
		}
		return c
	}
	f := base(get("P2"))
	f.Set("code_verifier", oauth2.GenerateVerifier())
	code, e, tok := exchange(tokEP, f, key)
	d.check("P2", code == 400 && tok == "", "code + WRONG verifier -> HTTP %d %s", code, e)
	code, e, tok = exchange(tokEP, base(get("P3")), key)
	d.check("P3", code == 400 && tok == "", "code + NO verifier -> HTTP %d %s", code, e)
	f = base(get("P4"))
	f.Set("code_verifier", ver)
	code, e, tok = exchange(tokEP, f, key)
	d.check("P4", code == 200 && tok != "", "control: code + correct verifier -> HTTP %d token=%v %s", code, tok != "", e)
	code, e, tok = exchange(tokEP, f, key)
	d.check("P5", code == 400 && tok == "", "same code REPLAYED with the correct verifier -> HTTP %d %s", code, e)
}
