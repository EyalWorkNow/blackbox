package main

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"io"
	"os"
)

// cmdCACheck vets the CA bundle chosen in the viewer's settings screen. It must be exactly
// one self-signed CA certificate (PEM, nothing else) that is NOT trusted by the operating
// system: a private deployment CA. A bundle of public roots would let any public website
// impersonate the backend, so it is refused. Prints {"ok":true,"sha256","subject"} or
// {"ok":false,"reason"}; exit 0 for both.
//
//	bbhelper ca-check --file <ca.pem>
func cmdCACheck(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("ca-check", flag.ContinueOnError)
	file := fs.String("file", "", "PEM file")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil || *file == "" {
		return usageError{"--file is required"}
	}
	res := checkCA(*file, func(c *x509.Certificate) bool {
		_, err := c.Verify(x509.VerifyOptions{}) // nil Roots: the system trust store
		return err == nil
	})
	return json.NewEncoder(stdout).Encode(res)
}

type caResult struct {
	OK      bool   `json:"ok"`
	Reason  string `json:"reason,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
	Subject string `json:"subject,omitempty"`
	cert    *x509.Certificate
}

func checkCA(path string, systemTrusted func(*x509.Certificate) bool) caResult {
	no := func(r string) caResult { return caResult{Reason: r} }
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 64<<10 {
		return no("not a readable file of at most 64 KiB")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return no("not readable")
	}
	var blocks []*pem.Block
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		blocks = append(blocks, blk)
	}
	if len(blocks) != 1 || blocks[0].Type != "CERTIFICATE" {
		return no("must contain exactly one certificate (a bundle is refused)")
	}
	c, err := x509.ParseCertificate(blocks[0].Bytes)
	if err != nil {
		return no("not a valid certificate")
	}
	if !c.IsCA || !c.BasicConstraintsValid || c.CheckSignatureFrom(c) != nil {
		return no("not a self-signed CA certificate")
	}
	if systemTrusted(c) {
		return no("a publicly trusted root is not accepted; use your deployment's private CA")
	}
	sum := sha256.Sum256(c.Raw)
	return caResult{OK: true, SHA256: hex.EncodeToString(sum[:]), Subject: c.Subject.String(), cert: c}
}
