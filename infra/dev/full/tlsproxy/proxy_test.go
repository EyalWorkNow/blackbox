package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// TestProxyOverwritesForwardedFor: a client-supplied X-Forwarded-For (or other X-Forwarded-*) never
// reaches the upstream; X-Forwarded-For is exactly the peer address and Host is kept.
func TestProxyOverwritesForwardedFor(t *testing.T) {
	var got http.Header
	var host string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, host = r.Header.Clone(), r.Host }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	front := httptest.NewServer(proxy(u))
	defer front.Close()
	req, _ := http.NewRequest("GET", front.URL+"/x", nil)
	req.Host = "localhost:19030"
	req.Header.Add("X-Forwarded-For", "203.0.113.7")
	req.Header.Add("X-Forwarded-For", "198.51.100.1")
	req.Header.Set("X-Forwarded-Host", "evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if xff := got.Values("X-Forwarded-For"); len(xff) != 1 || xff[0] != "127.0.0.1" {
		t.Fatalf("upstream X-Forwarded-For = %q, want only the peer 127.0.0.1", xff)
	}
	if got.Get("X-Forwarded-Host") != "" || host != "localhost:19030" {
		t.Fatalf("X-Forwarded-Host=%q Host=%q", got.Get("X-Forwarded-Host"), host)
	}
}
