package auth

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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

func TestStepUp(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	s := StepUp{AMR: []string{"otp", "hwk"}, ACR: []string{"gold"}, MaxAge: 15 * time.Minute}
	fresh := now.Add(-time.Minute)
	for name, c := range map[string]struct {
		p    Principal
		want bool
	}{
		"otp":                  {Principal{AMR: []string{"pwd", "otp"}, AuthTime: fresh}, true},
		"acr":                  {Principal{ACR: "gold", AuthTime: fresh}, true},
		"password only":        {Principal{AMR: []string{"pwd"}, ACR: "1", AuthTime: fresh}, false},
		"no amr":               {Principal{AuthTime: fresh}, false},
		"no auth_time":         {Principal{AMR: []string{"otp"}}, false},
		"stale":                {Principal{AMR: []string{"otp"}, AuthTime: now.Add(-16 * time.Minute)}, false},
		"future":               {Principal{AMR: []string{"otp"}, AuthTime: now.Add(2 * time.Minute)}, false},
		"case is significant":  {Principal{AMR: []string{"OTP"}, AuthTime: fresh}, false},
		"empty value no match": {Principal{AMR: []string{""}, ACR: "", AuthTime: fresh}, false},
	} {
		if got := s.Satisfied(c.p, now); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
	for _, bad := range []StepUp{{}, {AMR: []string{"otp"}}, {AMR: []string{"otp"}, MaxAge: 48 * time.Hour}} {
		if bad.Valid() == nil || bad.Satisfied(Principal{AMR: []string{"otp"}, AuthTime: now}, now) {
			t.Errorf("%+v must be invalid and never satisfied", bad)
		}
	}
	if c := s.Challenge(); !strings.Contains(c, `error="insufficient_user_authentication"`) || !strings.Contains(c, "max_age=900") {
		t.Errorf("challenge %q", c)
	}
}
