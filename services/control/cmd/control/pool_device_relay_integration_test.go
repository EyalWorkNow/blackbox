//go:build integration

// Device approval from the web console: control relays POST
// /v1/devices/{id}/state/{state} to the device authority over mTLS (client
// bb-ent-admin), forwarding the administrator's DPoP-bound token and the
// browser's proof for the GATEWAY htu unchanged. The device authority here is a
// stand-in that records what it receives (bbkasdecide's own verification of
// token + proof + administrator is tested in cmd/bbkasdecide).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

func testCert(t *testing.T, cn string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, isCA bool) (*x509.Certificate, *ecdsa.PrivateKey, tls.Certificate) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, DNSNames: []string{cn},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: isCA,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(cn); ip != nil {
		tpl.IPAddresses, tpl.DNSNames = []net.IP{ip}, nil
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
		ca, caKey = tpl, k
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, k, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: c}
}

func TestPoolDeviceStateRelay(t *testing.T) {
	e := setupE2E(t)
	ctx := t.Context()
	acme, _ := e.provision(t, "acme", "acme-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	dev, _, err := e.svc.Life.EnrollDevice(ctx, acme, analyst, []byte(`{"crv":"P-256","kty":"EC","x":"`+mustRand(16)+`","y":"`+mustRand(16)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	// the device authority stand-in: requires the admin client certificate
	ca, caKey, _ := testCert(t, "test CA", nil, nil, true)
	_, _, srvCert := testCert(t, "127.0.0.1", ca, caKey, false)
	_, _, cliCert := testCert(t, "bb-ent-admin", ca, caKey, false)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	var mu sync.Mutex
	var got struct{ path, token, proof, client string }
	status := http.StatusOK
	var onCall func() // runs inside the stand-in before it answers
	kd := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hook := onCall
		mu.Unlock()
		if hook != nil {
			hook()
		}
		var in struct {
			AccessToken string `json:"access_token"`
			DPoP        string `json:"dpop"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		got.path, got.token, got.proof = r.URL.Path, in.AccessToken, in.DPoP
		got.client = r.TLS.PeerCertificates[0].Subject.CommonName
		st := status
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = io.WriteString(w, `{"result":"approved"}`)
	}))
	kd.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS12}
	kd.StartTLS()
	defer kd.Close()
	gw := "https://gateway.test"
	path := "/v1/devices/" + dev + "/state/approved"

	// not configured: the console says so
	e.want(t, e.do(t, "acme-admin+mfa", "GET", "/v1/devices", nil), 200, "")
	if r := e.do(t, "acme-admin+mfa", "GET", "/v1/devices", nil); r.body["admin_htu"] != nil {
		t.Fatalf("admin_htu without a relay: %v", r.body["admin_htu"])
	}
	e.want(t, e.do(t, "acme-admin+mfa", "POST", path, map[string]any{"gateway_proof": "x.y.z"}), 503, "DEPENDENCY_UNAVAILABLE")

	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cliCert}, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
	e.svc.DeviceAdmin = &pool.DeviceAdmin{URL: kd.URL, HTUBase: gw, Client: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
	if r := e.do(t, "acme-admin+mfa", "GET", "/v1/devices", nil); r.body["admin_htu"] != gw+"/bb/v1/admin/devices/"+acme {
		t.Fatalf("admin_htu %v", r.body["admin_htu"])
	}
	// a bearer (unbound) session cannot be relayed: the device authority needs the sender-constrained token
	e.want(t, e.do(t, "acme-admin+mfa", "POST", path, map[string]any{"gateway_proof": "x.y.z"}), 401, "AUTH_REQUIRED")

	e.svc.DPoP = &pool.DPoP{PublicURL: e.srv.URL, Replay: kascap.NewReplay(), MaxAge: time.Minute, Skew: 5 * time.Second}
	defer func() { e.svc.DPoP = nil }()
	key := dpopKey(t)
	mint := func(user string, amr []string) string {
		return e.local.mint(t, e.local.key, user, map[string]any{"typ": "DPoP", "cnf": map[string]any{"jkt": jktOf(key)}, "amr": amr})
	}
	send := func(tok, p, gwProof string) (int, string) {
		b, _ := json.Marshal(map[string]any{"gateway_proof": gwProof})
		req, _ := http.NewRequest("POST", e.srv.URL+p, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "DPoP "+tok)
		req.Header.Set("DPoP", dpopProof(t, key, "POST", e.srv.URL+p, tok))
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(out)
	}
	admin := mint("acme-admin", []string{"pwd", "otp"})
	gwProof := dpopProof(t, key, "POST", gw+"/bb/v1/admin/devices/"+acme+"/"+dev+"/state/approved", admin)
	if st, b := send(admin, path, gwProof); st != 200 || !strings.Contains(b, `"result":"approved"`) {
		t.Fatalf("relay: %d %s", st, b)
	}
	if got.path != "/v1/admin/devices/"+acme+"/"+dev+"/state/approved" || got.token != admin || got.proof != gwProof || got.client != "bb-ent-admin" {
		t.Fatalf("relayed %+v", got)
	}
	// the browser's proof names the gateway htu (what the device authority verifies)
	payload, _ := base64.RawURLEncoding.DecodeString(strings.Split(got.proof, ".")[1])
	if !strings.Contains(string(payload), `"htu":"`+gw+`/bb/v1/admin/devices/`+acme+`/`+dev+`/state/approved"`) {
		t.Fatalf("gateway proof %s", payload)
	}
	// device authority answers map to the API's codes
	for st, want := range map[int]int{http.StatusForbidden: 403, http.StatusUnauthorized: 401, http.StatusNotFound: 404, http.StatusBadGateway: 503} {
		mu.Lock()
		status = st
		mu.Unlock()
		if got, b := send(admin, path, gwProof); got != want {
			t.Errorf("device authority %d -> %d %s", st, got, b)
		}
	}
	// the outcome is audited after the call (allow, and deny with the code)
	var allow, deny int
	for _, ev := range e.outboxEvents(t, acme) {
		if ev["action"] == "device.state_change" {
			if ev["decision"] == "allow" {
				allow++
			} else if ev["reason_code"] == "ACCESS_DENIED" {
				deny++
			}
		}
	}
	if allow != 1 || deny < 1 {
		t.Fatalf("relay audit events: allow %d, deny %d", allow, deny)
	}
	mu.Lock()
	status = http.StatusOK
	mu.Unlock()
	// the client disconnects while the device authority applies the change: control still records it
	reqCtx, cancel := context.WithCancel(ctx)
	mu.Lock()
	onCall = func() { cancel(); time.Sleep(300 * time.Millisecond) }
	mu.Unlock()
	{
		b, _ := json.Marshal(map[string]any{"gateway_proof": gwProof})
		req, _ := http.NewRequestWithContext(reqCtx, "POST", e.srv.URL+path, strings.NewReader(string(b)))
		req.Header.Set("Authorization", "DPoP "+admin)
		req.Header.Set("DPoP", dpopProof(t, key, "POST", e.srv.URL+path, admin))
		req.Header.Set("Content-Type", "application/json")
		if res, err := http.DefaultClient.Do(req); err == nil {
			res.Body.Close()
			t.Fatal("request not cancelled")
		}
	}
	mu.Lock()
	onCall = nil
	mu.Unlock()
	countAllow := func() (n int) {
		for _, ev := range e.outboxEvents(t, acme) {
			if ev["action"] == "device.state_change" && ev["decision"] == "allow" {
				n++
			}
		}
		return
	}
	deadline := time.Now().Add(5 * time.Second)
	for countAllow() != 2 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	if n := countAllow(); n != 2 {
		t.Fatalf("change applied by the device authority after the client left: %d allow events, want 2", n)
	}
	// members cannot; no MFA -> step-up; unknown state -> 400
	if st, _ := send(mint("acme-analyst", []string{"pwd", "otp"}), path, gwProof); st != 403 {
		t.Errorf("member relay: %d", st)
	}
	if st, _ := send(mint("acme-admin", []string{"pwd"}), path, gwProof); st != 401 {
		t.Errorf("relay without MFA: %d", st)
	}
	if st, _ := send(admin, "/v1/devices/"+dev+"/state/unkilled", gwProof); st != 400 {
		t.Errorf("unknown state: %d", st)
	}
}

// relayOnce: one successful device approval through the relay (stand-in
// device authority over mTLS, DPoP session), for the every-route audit check
// of the E2E run; restores the service's DPoP and relay settings.
func relayOnce(t *testing.T, e *e2e, tenant, member string) {
	t.Helper()
	ctx := t.Context()
	dev, _, err := e.svc.Life.EnrollDevice(ctx, tenant, member, []byte(`{"crv":"P-256","kty":"EC","x":"`+mustRand(16)+`","y":"`+mustRand(16)+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey, _ := testCert(t, "test CA", nil, nil, true)
	_, _, srvCert := testCert(t, "127.0.0.1", ca, caKey, false)
	_, _, cliCert := testCert(t, "bb-ent-admin", ca, caKey, false)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	kd := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"result":"approved"}`)
	}))
	kd.TLS = &tls.Config{Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, MinVersion: tls.VersionTLS12}
	kd.StartTLS()
	defer kd.Close()
	oldDA, oldDP := e.svc.DeviceAdmin, e.svc.DPoP
	defer func() { e.svc.DeviceAdmin, e.svc.DPoP = oldDA, oldDP }()
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cliCert}, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}}
	e.svc.DeviceAdmin = &pool.DeviceAdmin{URL: kd.URL, HTUBase: "https://gateway.test", Client: &http.Client{Transport: tr, Timeout: 10 * time.Second}}
	e.svc.DPoP = &pool.DPoP{PublicURL: e.srv.URL, Replay: kascap.NewReplay(), MaxAge: time.Minute, Skew: 5 * time.Second}
	key := dpopKey(t)
	tok := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"typ": "DPoP", "cnf": map[string]any{"jkt": jktOf(key)}, "amr": []string{"pwd", "otp"}})
	path := "/v1/devices/" + dev + "/state/approved"
	b, _ := json.Marshal(map[string]any{"gateway_proof": dpopProof(t, key, "POST", "https://gateway.test/bb/v1/admin/devices/"+tenant+"/"+dev+"/state/approved", tok)})
	req, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(string(b)))
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", dpopProof(t, key, "POST", e.srv.URL+path, tok))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(pool.TenantHeader, tenant)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("device relay: %d", res.StatusCode)
	}
}
