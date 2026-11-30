package main

import (
	"strings"
	"testing"
)

func TestLoginLineCarriesOnlyAValidNonce(t *testing.T) {
	n := strings.Repeat("ab", 16)
	if got := loginLine(n, "https://idp/auth?x"); got != "BB_LOGIN_URL "+n+" https://idp/auth?x" {
		t.Fatalf("framed: %q", got)
	}
	for _, bad := range []string{"", "short", strings.Repeat("AB", 16), n + "0", "zz" + n[2:]} {
		if got := loginLine(bad, "https://idp/auth?x"); got != "BB_LOGIN_URL https://idp/auth?x" {
			t.Fatalf("nonce %q echoed: %q", bad, got)
		}
	}
}
