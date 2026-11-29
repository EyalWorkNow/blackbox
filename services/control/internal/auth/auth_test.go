package auth

import (
	"context"
	"net/http/httptest"
	"testing"
)

func TestBearerToken(t *testing.T) {
	for h, want := range map[string]string{
		"Bearer abc": "abc", "bearer abc": "abc", "Bearer  abc ": "abc",
		"": "", "Bearer ": "", "Basic abc": "", "Bearerabc": "", "abc": "",
	} {
		r := httptest.NewRequest("GET", "/?access_token=q", nil)
		r.Header.Set("Authorization", h)
		if got := BearerToken(r); got != want {
			t.Errorf("%q: got %q want %q", h, got, want)
		}
	}
}

func TestNewVerifierRequiresConfig(t *testing.T) {
	for _, c := range []Config{{}, {Issuer: "https://x"}, {Issuer: "https://x", Audience: "a"}} {
		if _, err := NewVerifier(context.Background(), c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}
