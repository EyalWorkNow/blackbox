package main

import (
	"context"
	"testing"
)

func TestGuards(t *testing.T) {
	for _, c := range []struct {
		env, addr string
		ok        bool
	}{{"dev", "127.0.0.1:19003", true}, {"test", "[::1]:5432", true}, {"prod", "127.0.0.1:5432", false}, {"", "127.0.0.1:5432", false},
		{"dev", "db.example.test:5432", false}, {"dev", "10.0.0.5:5432", false}, {"dev", "localhost:19003", true}, {"dev", "localhost", false}, {"dev", "localhost.example.test:5432", false}, {"dev", "127.0.0.2:5432", true}} {
		if err := devLoopback(c.env, c.addr); (err == nil) != c.ok {
			t.Errorf("devLoopback(%q, %q) = %v", c.env, c.addr, err)
		}
	}
	v := &seedVerifier{iss: "https://idp.test", people: map[string]*person{"acme-owner": {user: "acme-owner", sub: "s1"}}, secret: "s3cr3t"}
	if p, err := v.Verify(context.Background(), "seed:acme-owner:s3cr3t"); err != nil || p.Subject != "s1" {
		t.Fatalf("own token refused: %v", err)
	}
	for _, bad := range []string{"seed:acme-owner", "seed:acme-owner:", "seed:acme-owner:wrong", "seed:nobody:s3cr3t", "acme-owner:s3cr3t", ""} {
		if _, err := v.Verify(context.Background(), bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
