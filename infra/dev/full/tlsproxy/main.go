// Command tlsproxy is a DEV-ONLY TLS front for the control API in `make demo-up`: the desktop
// app accepts only https endpoints pinned to a CA, and the control API listens in plain HTTP on
// loopback. It terminates TLS with a certificate from the demo's name-constrained CA
// (public-ca.sh) and forwards to one fixed loopback upstream: plain HTTP, or HTTPS verified
// against -upstream-ca for the name localhost (Keycloak, the key gateway). The Host header is
// kept, so the upstream sees the public origin. X-Forwarded-For is REPLACED by the real peer
// address (a client cannot inject one). Not a production component.
//
//	tlsproxy -listen 127.0.0.1:19030 -cert c.pem -key k.pem -upstream http://127.0.0.1:19032
//	tlsproxy -listen 127.0.0.1:19080 -cert c.pem -key k.pem -upstream https://127.0.0.1:19082 -upstream-ca internal-ca.pem
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"
)

func main() {
	listen := flag.String("listen", "", "loopback address to serve TLS on")
	cert := flag.String("cert", "", "server certificate (PEM)")
	key := flag.String("key", "", "server key (PEM)")
	upstream := flag.String("upstream", "", "loopback upstream URL (http, or https with -upstream-ca)")
	upCA := flag.String("upstream-ca", "", "CA (PEM) that verifies an https upstream as localhost")
	flag.Parse()
	if err := run(*listen, *cert, *key, *upstream, *upCA); err != nil {
		fmt.Fprintln(os.Stderr, "tlsproxy:", err)
		os.Exit(1)
	}
}

func loopback(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func run(listen, cert, key, upstream, upCA string) error {
	u, err := url.Parse(upstream)
	if err != nil || !loopback(u.Host) || !loopback(listen) || (u.Scheme != "http" && u.Scheme != "https") || (u.Scheme == "https") != (upCA != "") {
		return errors.New("-listen and -upstream must be loopback IP:port; an https upstream needs -upstream-ca, http must not have one")
	}
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	rp := proxy(u)
	if upCA != "" {
		b, err := os.ReadFile(upCA)
		if err != nil {
			return err
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(b) {
			return errors.New("-upstream-ca has no certificate")
		}
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
		rp.Transport = tr
	}
	rp.ErrorLog = log.New(os.Stderr, "tlsproxy: ", 0)
	srv := &http.Server{Addr: listen, Handler: rp, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS12}}
	return srv.ListenAndServeTLS("", "")
}

// proxy forwards to u keeping the Host header. Rewrite (unlike Director) starts from an outbound
// request with every incoming X-Forwarded-* header removed; only X-Forwarded-For is set, to the peer.
func proxy(u *url.URL) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(u)
		r.Out.Host = r.In.Host
		if ip, _, err := net.SplitHostPort(r.In.RemoteAddr); err == nil {
			r.Out.Header.Set("X-Forwarded-For", ip)
		}
	}}
}
