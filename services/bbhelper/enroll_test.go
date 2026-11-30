package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
)

const tn = "a1a1a1a1-0000-4000-8000-00000000000a"

// The device key travels without a token: a fresh login must reuse it (the enrolled key).
func TestDeviceKeyWithoutTokenIsKept(t *testing.T) {
	key, _ := dpop.NewKey()
	raw, _ := json.Marshal(key)
	in, _ := json.Marshal(map[string]any{"dpop_jwk": json.RawMessage(raw)})
	k, tok, ok := readSession(bytes.NewReader(in), time.Now())
	if ok || tok != nil || k == nil {
		t.Fatalf("key-only input: ok=%v tok=%v key=%v", ok, tok, k != nil)
	}
	a, _ := dpop.Thumbprint(key)
	b, _ := dpop.Thumbprint(k)
	if a != b {
		t.Fatal("device key changed")
	}
	pub, _ := jwk.PublicKeyOf(key)
	pubRaw, _ := json.Marshal(pub)
	in, _ = json.Marshal(map[string]any{"dpop_jwk": json.RawMessage(pubRaw)})
	if k, _, _ := readSession(bytes.NewReader(in), time.Now()); k != nil {
		t.Fatal("public-only key accepted as device key")
	}
}

func TestDenyReasonAndTransport(t *testing.T) {
	for in, want := range map[string]string{
		"DEVICE_REVOKED": errs.DeviceRevoked, "DEVICE_UNAPPROVED": errs.DeviceUnapproved, "DEVICE_NOT_ENROLLED": errs.DeviceNotEnrolled,
		"ACCESS_REVOKED": errs.AccessRevoked, "POLICY_EXPIRED": errs.PolicyExpired, "": errs.AccessDenied, "<script>": errs.AccessDenied, "INTERNAL": errs.AccessDenied,
	} {
		if got := denyReason(in); got != want {
			t.Errorf("denyReason(%q) = %s", in, got)
		}
	}
	// http.Client.Do reports transport failures as *url.Error.
	ue := func(msg string) error { return &url.Error{Op: "Post", URL: "https://x", Err: errors.New(msg)} }
	if transportCode(ue("dial tcp 127.0.0.1:1: connect: connection refused")) != errs.Offline {
		t.Error("connection refused is OFFLINE")
	}
	if transportCode(ue("tls: failed to verify certificate: x509: unknown authority")) != errs.DependencyUnavailable {
		t.Error("certificate failure must not be reported as offline")
	}
	if transportCode(errors.New("unsupported DPoP key algorithm")) != errs.Internal {
		t.Error("a local failure (no request sent) must not be reported as offline")
	}
}

func TestLabelIsBounded(t *testing.T) {
	key, _ := dpop.NewKey()
	mk := func(claims map[string]any) *oauth2.Token {
		b := jwt.NewBuilder()
		for k, v := range claims {
			b = b.Claim(k, v)
		}
		tk, _ := b.Build()
		payload, _ := json.Marshal(tk)
		return &oauth2.Token{AccessToken: "e30." + b64url(payload) + ".sig"}
	}
	l := labelFor(key, mk(map[string]any{"sub": "s-1", "preferred_username": "alice"}))
	tp, _ := dpop.Thumbprint(key)
	if l.User != "alice" || l.Device != tp[:16] {
		t.Fatalf("label %+v", l)
	}
	if l := labelFor(key, mk(map[string]any{"sub": "s-1", "preferred_username": "<b>x</b>"})); l.User != "s-1" {
		t.Errorf("unsafe username not replaced: %+v", l)
	}
	if l := labelFor(key, mk(map[string]any{"sub": strings.Repeat("a", 100)})); l.User != "" {
		t.Errorf("oversized label kept: %+v", l)
	}
}

func TestPostEnrollSendsTheProofKey(t *testing.T) {
	key, _ := dpop.NewKey()
	want, _ := dpop.Thumbprint(key)
	var got struct {
		path, jkt, auth string
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			PublicJWK json.RawMessage `json:"public_jwk"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		k, err := jwk.ParseKey(in.PublicJWK)
		if err == nil {
			got.jkt, _ = dpop.Thumbprint(k)
		}
		if bytes.Contains(in.PublicJWK, []byte(`"d"`)) {
			got.jkt = "PRIVATE KEY SENT"
		}
		got.path, got.auth = r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewEncoder(w).Encode(map[string]string{"device_id": "d4d4d4d4-0000-4000-8000-00000000000d", "state": "pending"})
	}))
	tok := &oauth2.Token{AccessToken: "at"}
	id, st, code := postEnroll(context.Background(), srv.URL, tn, key, tok)
	if code != "" || st != "pending" || id == "" || got.jkt != want || got.path != "/bb/v1/device-enroll/"+tn || got.auth != "DPoP at" {
		t.Fatalf("enroll: id=%s st=%s code=%s got=%+v", id, st, code, got)
	}
	srv.Close()
	if _, _, code := postEnroll(context.Background(), srv.URL, tn, key, tok); code != errs.Offline {
		t.Errorf("server gone: %s", code)
	}
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
