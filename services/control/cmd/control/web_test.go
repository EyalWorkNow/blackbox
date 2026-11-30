package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebAppServesOnlyBuildOutputWithCSP(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "<!doctype html><title>pool</title>", "assets/app-1a2b.js": "console.log(1)",
		"secret.txt": "not served", "assets/x.map": "not served"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	web, err := newWebApp(dir, "http://127.0.0.1:1/realms/blackbox", "bb-portal")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(Routes(quiet, web.Register))
	defer srv.Close()
	get := func(p string) (*http.Response, string) {
		res, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(b)
	}
	res, body := get("/")
	csp := res.Header.Get("Content-Security-Policy")
	if res.StatusCode != 200 || !strings.Contains(body, "<title>pool</title>") || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("index: %d %s", res.StatusCode, body)
	}
	for _, want := range []string{"default-src 'none'", "script-src 'self';", "connect-src 'self' http://127.0.0.1:1;", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe") || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("X-Frame-Options") != "DENY" {
		t.Errorf("weak headers: %v", res.Header)
	}
	if res, body := get("/assets/app-1a2b.js"); res.StatusCode != 200 || body != "console.log(1)" || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("asset: %d %q", res.StatusCode, body)
	}
	if res, body := get("/web-config.json"); res.StatusCode != 200 || body != `{"client_id":"bb-portal","issuer":"http://127.0.0.1:1/realms/blackbox"}` {
		t.Errorf("config: %d %s", res.StatusCode, body)
	}
	for _, p := range []string{"/secret.txt", "/index.html", "/assets/x.map", "/assets/..%2fsecret.txt", "/assets/../secret.txt", "/assets/", "/rooms"} {
		if res, body := get(p); res.StatusCode != 404 || !strings.Contains(body, "NOT_FOUND") {
			t.Errorf("%s: %d %s", p, res.StatusCode, body)
		}
	}
	if _, err := newWebApp(t.TempDir(), "http://127.0.0.1:1/r", "c"); err == nil {
		t.Error("a directory without index.html was accepted")
	}
}
