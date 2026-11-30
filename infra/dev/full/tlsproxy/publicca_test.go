//go:build !windows

// The demo (make demo-up, bash + openssl) runs on macOS and Linux only.

package main

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func readCert(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatalf("%s: no PEM", p)
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestPublicCAIsNameConstrained: the CA `make demo-up` may ask a person to trust (public-ca.sh)
// can only vouch for localhost, 127.0.0.1 and ::1; a certificate it signs for any other name must
// fail Go's x509 verification, so trusting it cannot be abused to intercept other sites.
func TestPublicCAIsNameConstrained(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is required (the demo uses it to create the CA)")
	}
	dir := filepath.Join(t.TempDir(), "ca")
	run := func(args ...string) {
		t.Helper()
		if b, err := exec.Command("bash", append([]string{"../public-ca.sh", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("public-ca.sh %v: %v %s", args, err, b)
		}
	}
	run("leaf", "web")
	ca := readCert(t, filepath.Join(dir, "ca.pem"))
	if !ca.PermittedDNSDomainsCritical || len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != "localhost" ||
		len(ca.ExcludedDNSDomains) != 0 || len(ca.PermittedEmailAddresses) != 0 || len(ca.PermittedURIDomains) != 0 {
		t.Fatalf("CA DNS constraints: critical=%v permitted=%v", ca.PermittedDNSDomainsCritical, ca.PermittedDNSDomains)
	}
	var ips []string
	for _, n := range ca.PermittedIPRanges {
		ips = append(ips, n.String())
	}
	if len(ips) != 2 || ips[0] != "127.0.0.1/32" || ips[1] != "::1/128" {
		t.Fatalf("CA IP constraints: %v", ips)
	}
	if st, err := os.Stat(filepath.Join(dir, "ca-key.pem")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("CA key mode: %v %v", st.Mode(), err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := readCert(t, filepath.Join(dir, "web.pem"))
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatalf("leaf for %s refused: %v", name, err)
		}
	}
	// A certificate for another site, signed with the same CA key (the attacker holds the key).
	key := filepath.Join(dir, "ca-key.pem")
	for _, san := range []string{"DNS:example.com", "IP:10.0.0.1", "DNS:localhost.example.com"} {
		ext := filepath.Join(dir, "evil.ext")
		_ = os.WriteFile(ext, []byte("basicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nsubjectAltName="+san+"\n"), 0o600)
		for _, c := range [][]string{
			{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", filepath.Join(dir, "evil-key.pem")},
			{"req", "-new", "-key", filepath.Join(dir, "evil-key.pem"), "-subj", "/CN=evil", "-out", filepath.Join(dir, "evil.csr")},
			{"x509", "-req", "-in", filepath.Join(dir, "evil.csr"), "-CA", filepath.Join(dir, "ca.pem"), "-CAkey", key, "-CAcreateserial",
				"-days", "1", "-extfile", ext, "-out", filepath.Join(dir, "evil.pem")},
		} {
			if b, err := exec.Command("openssl", c...).CombinedOutput(); err != nil {
				t.Fatalf("openssl %v: %v %s", c, err, b)
			}
		}
		evil := readCert(t, filepath.Join(dir, "evil.pem"))
		opts := x509.VerifyOptions{Roots: roots}
		if ip := net.ParseIP(san[3:]); ip != nil {
			opts.DNSName = ip.String()
		} else {
			opts.DNSName = san[4:]
		}
		_, err := evil.Verify(opts)
		var ce x509.CertificateInvalidError
		if !errors.As(err, &ce) || ce.Reason != x509.CANotAuthorizedForThisName {
			t.Fatalf("certificate for %s signed by the demo CA: err=%v, want a name-constraint violation", san, err)
		}
	}
}
