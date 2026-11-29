package vaultproto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"
)

// Unit tests: capability checks that must deny BEFORE any backend call. The
// backend address is unroutable, so reaching it would surface as ErrBackend.
func TestCapabilityDeniedBeforeBackend(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	var logs bytes.Buffer
	b := NewBroker("http://127.0.0.1:1", pub, &logs)
	b.Register("agent-1", AgentBinding{Tenant: "t-a", Namespace: "tenant-a", RoleID: "role-id-unit-xxxxxxxx", SecretID: "secret-id-unit-xxxxxxxx", Targets: map[string]bool{"agent-sign": true}})
	b.SetPolicyVersion("t-a", 7)
	in := []byte("payload")
	good := Capability{Version: 1, Tenant: "t-a", Agent: "agent-1", Session: "s1", Task: "k1", Action: "transit.sign", Target: "agent-sign",
		ParamsSHA256: ParamsHash("transit.sign", "agent-sign", in), PolicyVersion: 7, Nonce: "n1", NotAfter: time.Now().Add(time.Minute).Unix(), MaxUses: 1}
	mut := func(f func(*Capability)) Capability { c := good; f(&c); return c }

	cases := []struct {
		name    string
		sc      SignedCapability
		channel string
		input   []byte
		want    error
	}{
		{"forged signer", Sign(otherPriv, good), "agent-1", in, ErrBadSignature},
		{"tampered after signing", func() SignedCapability { s := Sign(priv, good); s.Capability.Target = "other"; return s }(), "agent-1", in, ErrBadSignature},
		{"presented on another agent's channel", Sign(priv, good), "agent-2", in, ErrWrongAgent},
		{"cross-tenant", Sign(priv, mut(func(c *Capability) { c.Tenant = "t-b" })), "agent-1", in, ErrWrongTenant},
		{"raw read action", Sign(priv, mut(func(c *Capability) { c.Action = "kv.read" })), "agent-1", in, ErrUnknownAction},
		{"export action", Sign(priv, mut(func(c *Capability) { c.Action = "transit.export" })), "agent-1", in, ErrUnknownAction},
		{"unassigned target", Sign(priv, mut(func(c *Capability) { c.Target = "root-ca" })), "agent-1", in, ErrTargetDenied},
		{"params changed after approval", Sign(priv, good), "agent-1", []byte("payload2"), ErrParams},
		{"stale policy version", Sign(priv, mut(func(c *Capability) { c.PolicyVersion = 6 })), "agent-1", in, ErrPolicyVersion},
		{"expired", Sign(priv, mut(func(c *Capability) { c.NotAfter = time.Now().Add(-time.Second).Unix() })), "agent-1", in, ErrExpired},
		{"zero uses", Sign(priv, mut(func(c *Capability) { c.MaxUses = 0 })), "agent-1", in, ErrReplay},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := b.Do(context.Background(), tc.channel, Request{Cap: tc.sc, Input: tc.input})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	b.MarkRevoked("agent-1")
	if _, err := b.Do(context.Background(), "agent-1", Request{Cap: Sign(priv, good), Input: in}); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked agent: got %v", err)
	}
	for _, v := range []string{"secret-id-unit-xxxxxxxx", "role-id-unit-xxxxxxxx"} {
		if strings.Contains(logs.String(), v) {
			t.Fatalf("log contains registered secret %q", v)
		}
	}
}

func TestRedactTokenShapes(t *testing.T) {
	tok := "s." + strings.Repeat("A1b2", 6) + ".nsid1"
	for in, want := range map[string]string{
		"tok=" + tok + " end":                        "tok=[REDACTED-TOKEN] end",
		"hvs." + strings.Repeat("x", 24):             "[REDACTED-TOKEN]",
		"status.ok s.short":                          "status.ok s.short",
		"class." + strings.Repeat("y", 30) + " kept": "class." + strings.Repeat("y", 30) + " kept",
	} {
		if got := RedactTokenShapes(in); got != want {
			t.Errorf("RedactTokenShapes(%q) = %q, want %q", in, got, want)
		}
	}
}
