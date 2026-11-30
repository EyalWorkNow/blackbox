// Package devtls sets up TLS trust for the Enterprise slice. Every hop is TLS; the only
// trust anchor is the dev CA generated at runtime by infra/dev/opentdf/up.sh (never
// committed). System roots are NOT trusted, so a certificate from any other CA fails.
package devtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"os"
)

// Pool loads the CA bundle at path.
func Pool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, errors.New("CA file required (BB_CA_FILE)")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("CA file contains no certificates")
	}
	return p, nil
}

// ClientConfig trusts only the CA at caFile; with certFile/keyFile it also presents a
// client certificate (mTLS).
func ClientConfig(caFile, certFile, keyFile string) (*tls.Config, error) {
	p, err := Pool(caFile)
	if err != nil {
		return nil, err
	}
	c := &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS12}
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		c.Certificates = []tls.Certificate{cert}
	}
	return c, nil
}

// InstallDefault makes http.DefaultTransport trust only the dev CA. The OpenTDF SDK,
// the JWKS cache and the reverse proxy all use the default transport.
func InstallDefault(caFile string) error {
	p, err := Pool(caFile)
	if err != nil {
		return err
	}
	return InstallPool(p)
}

// InstallPool makes http.DefaultTransport trust only the roots in p.
func InstallPool(p *x509.CertPool) error {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return errors.New("unexpected default transport")
	}
	t.TLSClientConfig = &tls.Config{RootCAs: p, MinVersion: tls.VersionTLS12}
	return nil
}

// RequireHTTPS refuses any URL that is not https://host.
func RequireHTTPS(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New(name + " must be an https:// URL")
	}
	return nil
}
