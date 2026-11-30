//go:build unix

package brokerauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	sb "github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

// The issuer socket accepts only the configured broker uid, and the broker
// accepts only the configured issuer uid as the server.
func TestIssuerSocketPeerCheck(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	dir, err := os.MkdirTemp("/tmp", "bbid")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	me := os.Getuid()
	_, opsKey, _ := ed25519.GenerateKey(rand.Reader)
	f.issuer.Ops = &sb.JWTIssuer{Key: opsKey, Issuer: "i", Audience: "openbao", TTL: time.Minute}
	la := sb.Workload{Role: sb.RoleLeaseAdmin} // needs no capability: shows whether the connection is served
	serve := func(path string, brokerUID int) func() {
		l, err := Socket{Path: path, BrokerUID: brokerUID, GID: -1, AllowSameUID: true}.Listen()
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o660 {
			t.Errorf("socket mode %v, want 0660", fi.Mode().Perm())
		}
		srv := &http.Server{Handler: Server(f.issuer)}
		go func() { _ = srv.Serve(l) }()
		return func() { _ = srv.Close() }
	}
	for _, tc := range []struct {
		name                 string
		brokerUID, issuerUID int
		want                 bool
	}{
		{"server expects another broker uid", me + 1, me, false},
		{"client expects another issuer uid", me, me + 1, false},
		{"both match", me, me, true},
	} {
		path := filepath.Join(dir, fmt.Sprintf("s-%d-%d", tc.brokerUID, tc.issuerUID))
		stop := serve(path, tc.brokerUID)
		_, err := sb.SocketIdentity{Path: path, IssuerUID: tc.issuerUID, Timeout: 2 * time.Second}.Token(ctx, la, sb.Grant{})
		if (err == nil) != tc.want {
			t.Errorf("%s: err=%v", tc.name, err)
		}
		stop()
	}
	if _, err := (sb.SocketIdentity{Path: filepath.Join(dir, "x")}).Token(ctx, la, sb.Grant{}); err == nil {
		t.Error("client without a configured issuer uid connected")
	}
	// Agent-op through the socket: same binding as in process.
	path := filepath.Join(dir, "agent")
	stop := serve(path, me)
	res := sb.Resource(w1, q)
	g := sb.Grant{Cap: f.cap(t, "agent-1", res), Op: sb.OpDBQuery, Resource: res}
	if err := f.authz.Verify(ctx, g); err != nil {
		t.Fatal(err)
	}
	cli := sb.SocketIdentity{Path: path, IssuerUID: me}
	if _, err := cli.Token(ctx, w2, g); err == nil {
		t.Error("confused deputy over the socket")
	}
	if _, err := cli.Token(ctx, w1, g); err != nil {
		t.Errorf("own scope over the socket: %v", err)
	}
	// A live socket is never replaced; a stale socket of ours is.
	if _, err := (Socket{Path: path, BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err == nil {
		t.Error("socket path of a live issuer replaced")
	}
	stop()
	if l, err := (Socket{Path: path, BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err != nil {
		t.Errorf("stale socket not replaced: %v", err)
	} else {
		_ = l.Close()
	}
	// A regular file at the path is never removed.
	plain := filepath.Join(dir, "plain")
	_ = os.WriteFile(plain, []byte("x"), 0o600)
	if _, err := (Socket{Path: plain, BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err == nil {
		t.Error("regular file at the socket path replaced")
	}
	// The socket directory must not be accessible to others.
	open, _ := os.MkdirTemp("/tmp", "bbidopen")
	defer os.RemoveAll(open)
	_ = os.Chmod(open, 0o755)
	if _, err := (Socket{Path: filepath.Join(open, "s"), BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err == nil {
		t.Error("socket in a world-accessible directory")
	}
}

func TestCheckBrokerUID(t *testing.T) {
	for _, tc := range []struct {
		broker, issuer int
		allow, ok      bool
	}{{0, 1000, false, false}, {0, 1000, true, false}, {1000, 1000, false, false}, {1000, 1000, true, true}, {1001, 1000, false, true}} {
		if err := CheckBrokerUID(tc.broker, tc.issuer, tc.allow); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if _, err := (Socket{Path: "/tmp/never", BrokerUID: os.Getuid(), GID: -1}).Listen(); err == nil {
		t.Error("same uid accepted without AllowSameUID")
	}
}

func TestLoadPrivateKeyRefusesLoosePermissions(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	path := filepath.Join(t.TempDir(), "agent.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Error("group-readable key accepted")
	}
	_ = os.Chmod(path, 0o600)
	got, err := LoadPrivateKey(path)
	if err != nil || !got.Equal(k) {
		t.Fatalf("0600 key: %v", err)
	}
}
