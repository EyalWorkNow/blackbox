// Command tlsproxy is a DEV-ONLY TLS front for the control API in `make demo-up`: the desktop
// app accepts only https endpoints pinned to a CA, and the control API listens in plain HTTP on
// loopback. It terminates TLS with a certificate from the stack's dev CA and forwards to one
// fixed loopback upstream. Not a production component.
//
//	tlsproxy -listen 127.0.0.1:19030 -cert c.pem -key k.pem -upstream http://127.0.0.1:19032
package main

import (
	"crypto/tls"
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
	upstream := flag.String("upstream", "", "plain-HTTP loopback upstream URL")
	flag.Parse()
	if err := run(*listen, *cert, *key, *upstream); err != nil {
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

func run(listen, cert, key, upstream string) error {
	u, err := url.Parse(upstream)
	if err != nil || u.Scheme != "http" || !loopback(u.Host) || !loopback(listen) {
		return errors.New("-listen and -upstream must be loopback IP:port (upstream http://)")
	}
	kp, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.ErrorLog = log.New(os.Stderr, "tlsproxy: ", 0)
	srv := &http.Server{Addr: listen, Handler: rp, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS12}}
	return srv.ListenAndServeTLS("", "")
}
