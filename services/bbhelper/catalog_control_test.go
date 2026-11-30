//go:build poolcatalog

// Driven by services/control/cmd/control TestPoolDesktopCatalogAgainstControl: it starts the
// REAL control API (TLS, DPoP required, PostgreSQL, ledger) with an owner, an auditor and a
// guest, and runs this test with BB_IT_* set. It runs the helper's real catalog() as each
// user and prints the result; the control test compares it with the server's own answers.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"golang.org/x/oauth2"
)

func TestCatalogAgainstControl(t *testing.T) {
	get := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s not set: run TestPoolDesktopCatalogAgainstControl in services/control", k)
		}
		return v
	}
	caPEM, err := os.ReadFile(get("BB_IT_CA"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	var users map[string]struct{ Key, Token string }
	if err := json.Unmarshal([]byte(get("BB_IT_USERS")), &users); err != nil {
		t.Fatal(err)
	}
	for name, u := range users {
		key, err := jwk.ParseKey([]byte(u.Key))
		if err != nil {
			t.Fatal(err)
		}
		s := &userSession{key: key, tok: &oauth2.Token{AccessToken: u.Token}, reused: true}
		a := s.client(get("BB_IT_CONTROL"))
		a.hc.Transport = tr
		if resp, err := a.do(context.Background(), http.MethodGet, a.base+"/v1/me", "", nil, ""); err != nil {
			fmt.Printf("TRANSPORT %s %v\n", name, err)
		} else {
			resp.Body.Close()
		}
		ts, code := catalog(context.Background(), a)
		b, _ := json.Marshal(map[string]any{"code": code, "tenants": ts})
		fmt.Printf("CATALOG %s %s\n", name, strings.TrimSpace(string(b)))
	}
}
