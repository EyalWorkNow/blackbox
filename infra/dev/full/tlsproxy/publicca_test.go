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

// TestPublicCAIsNameConstrained: the CA `make demo-up` may ask a person to trust (public-ca.sh) can
// only vouch for TLS servers named localhost, 127.0.0.1 or ::1. Even with its key (normally deleted
// right after the leaf is issued), a certificate it signs for another name, for e-mail
// (rfc822 SAN / emailProtection) or for code signing must fail Go's x509 verification.
func TestPublicCAIsNameConstrained(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("openssl is required (the demo uses it to create the CA)")
	}
	script := func(dir string, keep bool) string {
		t.Helper()
		cmd := exec.Command("bash", "../public-ca.sh", dir)
		cmd.Env = append(os.Environ(), "PUBLIC_CA_KEEP_KEY=0")
		if keep {
			cmd.Env = append(cmd.Env, "PUBLIC_CA_KEEP_KEY=1")
		}
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("public-ca.sh: %v %s", err, b)
		}
		return string(b)
	}
	// Production mode: the CA key is gone, the leaf key is 0600, a second run keeps the same CA.
	prod := filepath.Join(t.TempDir(), "ca")
	if out := script(prod, false); out != "renewed\n" {
		t.Fatalf("first run printed %q", out)
	}
	if _, err := os.Stat(filepath.Join(prod, "ca-key.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CA private key still on disk after the leaf was issued: %v", err)
	}
	if st, err := os.Stat(filepath.Join(prod, "leaf-key.pem")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("leaf key mode: %v %v", st, err)
	}
	first := readCert(t, filepath.Join(prod, "ca.pem"))
	if out := script(prod, false); out != "" || !readCert(t, filepath.Join(prod, "ca.pem")).Equal(first) {
		t.Fatalf("second run (valid CA) must keep it, printed %q", out)
	}
	_ = os.Remove(filepath.Join(prod, "leaf.pem")) // incomplete set: CA and leaf are re-created together
	if out := script(prod, false); out != "renewed\n" || readCert(t, filepath.Join(prod, "ca.pem")).Equal(first) {
		t.Fatalf("missing leaf must re-create CA + leaf, printed %q", out)
	}

	dir := filepath.Join(t.TempDir(), "ca")
	script(dir, true)
	ca := readCert(t, filepath.Join(dir, "ca.pem"))
	if !ca.PermittedDNSDomainsCritical || len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != "localhost" ||
		len(ca.ExcludedDNSDomains) != 0 || len(ca.PermittedURIDomains) != 0 {
		t.Fatalf("CA DNS constraints: critical=%v permitted=%v", ca.PermittedDNSDomainsCritical, ca.PermittedDNSDomains)
	}
	if len(ca.PermittedEmailAddresses) != 1 || ca.PermittedEmailAddresses[0] != ".invalid" {
		t.Fatalf("CA e-mail constraints: %v", ca.PermittedEmailAddresses)
	}
	if len(ca.ExtKeyUsage) != 1 || ca.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(ca.UnknownExtKeyUsage) != 0 {
		t.Fatalf("CA extended key usage: %v %v", ca.ExtKeyUsage, ca.UnknownExtKeyUsage)
	}
	var ips []string
	for _, n := range ca.PermittedIPRanges {
		ips = append(ips, n.String())
	}
	if len(ips) != 2 || ips[0] != "127.0.0.1/32" || ips[1] != "::1/128" {
		t.Fatalf("CA IP constraints: %v", ips)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := readCert(t, filepath.Join(dir, "leaf.pem"))
	for _, name := range []string{"localhost", "127.0.0.1", "::1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
			t.Fatalf("leaf for %s refused: %v", name, err)
		}
	}
	// Certificates signed with the same CA key (the attacker holds the key).
	sign := func(eku, san string) *x509.Certificate {
		t.Helper()
		ext := filepath.Join(dir, "evil.ext")
		_ = os.WriteFile(ext, []byte("basicConstraints=critical,CA:FALSE\nextendedKeyUsage="+eku+"\nsubjectAltName="+san+"\n"), 0o600)
		for _, c := range [][]string{
			{"genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", filepath.Join(dir, "evil-key.pem")},
			{"req", "-new", "-key", filepath.Join(dir, "evil-key.pem"), "-subj", "/CN=evil", "-out", filepath.Join(dir, "evil.csr")},
			{"x509", "-req", "-in", filepath.Join(dir, "evil.csr"), "-CA", filepath.Join(dir, "ca.pem"), "-CAkey", filepath.Join(dir, "ca-key.pem"),
				"-CAcreateserial", "-days", "1", "-extfile", ext, "-out", filepath.Join(dir, "evil.pem")},
		} {
			if b, err := exec.Command("openssl", c...).CombinedOutput(); err != nil {
				t.Fatalf("openssl %v: %v %s", c, err, b)
			}
		}
		return readCert(t, filepath.Join(dir, "evil.pem"))
	}
	for _, san := range []string{"DNS:example.com", "IP:10.0.0.1", "DNS:localhost.example.com"} {
		opts := x509.VerifyOptions{Roots: roots}
		if ip := net.ParseIP(san[3:]); ip != nil {
			opts.DNSName = ip.String()
		} else {
			opts.DNSName = san[4:]
		}
		_, err := sign("serverAuth", san).Verify(opts)
		var ce x509.CertificateInvalidError
		if !errors.As(err, &ce) || ce.Reason != x509.CANotAuthorizedForThisName {
			t.Fatalf("certificate for %s signed by the demo CA: err=%v, want a name-constraint violation", san, err)
		}
	}
	// An e-mail address outside ".invalid" violates the e-mail name constraint (checked with any
	// usage accepted, so the name constraint alone must refuse it).
	_, err := sign("emailProtection", "email:someone@example.com").Verify(x509.VerifyOptions{Roots: roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	var ce x509.CertificateInvalidError
	if !errors.As(err, &ce) || ce.Reason != x509.CANotAuthorizedForThisName {
		t.Fatalf("rfc822 SAN signed by the demo CA: err=%v, want a name-constraint violation", err)
	}
	// Non-TLS usages, even for an allowed name: the CA's own EKU (serverAuth) does not nest them.
	for _, u := range []struct {
		eku string
		ku  x509.ExtKeyUsage
	}{{"emailProtection", x509.ExtKeyUsageEmailProtection}, {"codeSigning", x509.ExtKeyUsageCodeSigning}} {
		_, err := sign(u.eku, "DNS:localhost").Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{u.ku}})
		var ce x509.CertificateInvalidError
		if !errors.As(err, &ce) || ce.Reason != x509.IncompatibleUsage {
			t.Fatalf("%s certificate signed by the demo CA: err=%v, want incompatible usage", u.eku, err)
		}
	}
}
