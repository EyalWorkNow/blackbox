package brokerauth

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// LoadPrivateKey reads a PKCS#8 PEM Ed25519 private key and refuses a file
// that is group- or world-accessible or not a regular file.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("brokerauth: key file %s must be a regular file with mode 0600 or stricter", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("brokerauth: key file is not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("brokerauth: key is not Ed25519")
	}
	return ek, nil
}

// LoadTenants reads {"<broker tenant>": {"id": "<uuid>", "issuer_key_pem": "<PEM>"}}.
func LoadTenants(path string) (Tenants, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]struct {
		ID  string `json:"id"`
		Key string `json:"issuer_key_pem"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	ts := Tenants{}
	for name, t := range raw {
		blk, _ := pem.Decode([]byte(t.Key))
		if blk == nil {
			return nil, fmt.Errorf("brokerauth: tenant %s: no PEM key", name)
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		pub, ok := k.(ed25519.PublicKey)
		if err != nil || !ok {
			return nil, fmt.Errorf("brokerauth: tenant %s: not an Ed25519 public key", name)
		}
		ts[name] = Tenant{ID: t.ID, IssuerKey: pub}
	}
	return ts, nil
}
