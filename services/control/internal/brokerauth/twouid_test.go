//go:build twouid && linux

// Two-uid deployment test (make brokerauth-two-uid-it): runs as root in a
// throwaway Linux container, creates an issuer user, a broker user in the
// socket group and an outsider, and re-executes this test binary as each of
// them. It shows the documented deployment works across OS users and that the
// OS (not only our code) keeps the outsider and the broker away from what they
// must not reach.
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
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	sb "github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

const (
	twoDir  = "/run/bbid"
	twoSock = "/run/bbid/issuer.sock"
	twoKey  = "/run/bbid/agent.pem"
)

func ids(t *testing.T, name string) (uid, gid int) {
	u, err := user.Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(u.Gid)
	return uid, gid
}

func sh(t *testing.T, args ...string) {
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v %s", args, err, out)
	}
}

// as re-executes this binary in helper mode as the given user.
func as(t *testing.T, name, role string, groups []uint32, extra ...string) *exec.Cmd {
	uid, gid := ids(t, name)
	cmd := exec.Command(os.Args[0], "-test.run", "^TestTwoUIDHelper$", "-test.v")
	cmd.Env = append([]string{"BB_TWOUID_ROLE=" + role, "HOME=/tmp"}, extra...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
	return cmd
}

func TestTwoUID(t *testing.T) {
	if os.Getuid() != 0 {
		t.Fatal("run as root in a throwaway container (make brokerauth-two-uid-it)")
	}
	sh(t, "groupadd", "bbsock")
	for _, u := range []string{"bbissuer", "bbbroker", "bboutsider"} {
		sh(t, "useradd", "--no-create-home", u)
	}
	issUID, issGID := ids(t, "bbissuer")
	brkUID, _ := ids(t, "bbbroker")
	grp, _ := user.LookupGroup("bbsock")
	sockGID, _ := strconv.Atoi(grp.Gid)
	// Deployment layout: dir owned by the issuer, group bbsock, no access for others.
	if err := os.MkdirAll(twoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	sh(t, "chown", fmt.Sprintf("%d:%d", issUID, sockGID), twoDir)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := os.WriteFile(twoKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	sh(t, "chown", fmt.Sprintf("%d:%d", issUID, issGID), twoKey)

	env := []string{"BB_TWOUID_BROKER=" + strconv.Itoa(brkUID), "BB_TWOUID_ISSUER=" + strconv.Itoa(issUID), "BB_TWOUID_GID=" + strconv.Itoa(sockGID)}
	// The issuer is a member of the socket group (it sets the socket's group).
	srv := as(t, "bbissuer", "issuer", []uint32{uint32(sockGID)}, env...)
	var srvOut strings.Builder
	srv.Stdout, srv.Stderr = &srvOut, &srvOut
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(twoSock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	fi, err := os.Stat(twoSock)
	if err != nil {
		t.Fatalf("issuer did not listen: %s", srvOut.String())
	}
	st := fi.Sys().(*syscall.Stat_t)
	t.Logf("socket %s mode %v uid %d gid %d", twoSock, fi.Mode().Perm(), st.Uid, st.Gid)
	if fi.Mode().Perm() != 0o660 || int(st.Uid) != issUID || int(st.Gid) != sockGID {
		t.Fatalf("socket ownership/mode wrong")
	}
	for _, tc := range []struct {
		name, user, role string
		groups           []uint32
		want             string
	}{
		{"broker (in group) gets a JWT and cannot read the key", "bbbroker", "broker", []uint32{uint32(sockGID)}, "OK jwt; key: permission denied"},
		{"broker expecting another issuer uid refuses the server", "bbbroker", "broker-wrong-issuer", []uint32{uint32(sockGID)}, "REFUSED"},
		{"outsider (not in group) cannot connect", "bboutsider", "broker", nil, "REFUSED"},
		{"outsider in the group is refused by the peer-uid check", "bboutsider", "broker", []uint32{uint32(sockGID)}, "REFUSED"},
	} {
		cmd := as(t, tc.user, tc.role, tc.groups, env...)
		out, _ := cmd.CombinedOutput()
		line := ""
		for _, l := range strings.Split(string(out), "\n") {
			if strings.HasPrefix(l, "RESULT ") {
				line = strings.TrimPrefix(l, "RESULT ")
			}
		}
		t.Logf("%s: %s", tc.name, line)
		if !strings.HasPrefix(line, tc.want) {
			t.Errorf("%s: got %q, want prefix %q\n%s", tc.name, line, tc.want, out)
		}
	}
}

// TestTwoUIDHelper runs only when re-executed by TestTwoUID.
func TestTwoUIDHelper(t *testing.T) {
	role := os.Getenv("BB_TWOUID_ROLE")
	if role == "" {
		t.Skip("helper: only runs inside TestTwoUID")
	}
	brk, _ := strconv.Atoi(os.Getenv("BB_TWOUID_BROKER"))
	iss, _ := strconv.Atoi(os.Getenv("BB_TWOUID_ISSUER"))
	gid, _ := strconv.Atoi(os.Getenv("BB_TWOUID_GID"))
	switch role {
	case "issuer":
		key, err := LoadPrivateKey(twoKey)
		if err != nil {
			t.Fatal(err)
		}
		_, agentKey, _ := ed25519.GenerateKey(rand.Reader)
		i := &Issuer{AgentKey: agentKey, TTL: time.Minute, Ops: &sb.JWTIssuer{Key: key, Issuer: "i", Audience: "openbao", TTL: time.Minute}}
		l, err := Socket{Path: twoSock, BrokerUID: brk, GID: gid}.Listen()
		if err != nil {
			t.Fatal(err)
		}
		_ = http.Serve(l, Server(i))
	case "broker", "broker-wrong-issuer":
		if role == "broker-wrong-issuer" {
			iss++
		}
		_, err := sb.SocketIdentity{Path: twoSock, IssuerUID: iss, Timeout: 3 * time.Second}.Token(context.Background(), sb.Workload{Role: sb.RoleLeaseAdmin}, sb.Grant{})
		if err != nil {
			fmt.Printf("RESULT REFUSED %v\n", err)
			return
		}
		_, kerr := os.ReadFile(twoKey)
		_, derr := os.ReadDir(filepath.Dir(twoKey))
		fmt.Printf("RESULT OK jwt; key: %v; dir list: %v\n", strings.TrimPrefix(fmt.Sprint(kerr), "open "+twoKey+": "), derr)
	}
}
