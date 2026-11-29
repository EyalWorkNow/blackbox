package dpop

import (
	"strings"
	"testing"
	"time"
)

func TestProofRoundTripAndNegatives(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	jkt, _ := Thumbprint(k)
	const u = "http://localhost:18100/kas.AccessService/Rewrap"
	p, err := Proof(k, "POST", u, "tok")
	if err != nil {
		t.Fatal(err)
	}
	r := NewReplay()
	if _, err := Verify(p, "POST", "http://LOCALHOST:18100/kas.AccessService/Rewrap", "tok", jkt, "sub", time.Minute, r); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}
	if _, err := Verify(p, "POST", u, "tok", jkt, "sub", time.Minute, r); err == nil || !strings.Contains(err.Error(), "jti already used") {
		t.Fatalf("replay not detected: %v", err)
	}
	other, _ := NewKey()
	otherJKT, _ := Thumbprint(other)
	cases := map[string]func() error{
		"wrong method": func() error {
			p, _ := Proof(k, "GET", u, "tok")
			_, e := Verify(p, "POST", u, "tok", jkt, "sub", time.Minute, NewReplay())
			return e
		},
		"wrong url": func() error {
			p, _ := Proof(k, "POST", u+"x", "tok")
			_, e := Verify(p, "POST", u, "tok", jkt, "sub", time.Minute, NewReplay())
			return e
		},
		"wrong ath": func() error {
			p, _ := Proof(k, "POST", u, "other")
			_, e := Verify(p, "POST", u, "tok", jkt, "sub", time.Minute, NewReplay())
			return e
		},
		"wrong key": func() error {
			p, _ := Proof(k, "POST", u, "tok")
			_, e := Verify(p, "POST", u, "tok", otherJKT, "sub", time.Minute, NewReplay())
			return e
		},
		"empty": func() error { _, e := Verify("", "POST", u, "tok", jkt, "sub", time.Minute, NewReplay()); return e },
		"garbage": func() error {
			_, e := Verify("a.b.c", "POST", u, "tok", jkt, "sub", time.Minute, NewReplay())
			return e
		},
		"tampered sig": func() error {
			p, _ := Proof(k, "POST", u, "tok")
			_, e := Verify(p[:len(p)-4]+"AAAA", "POST", u, "tok", jkt, "sub", time.Minute, NewReplay())
			return e
		},
	}
	for name, f := range cases {
		if f() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
