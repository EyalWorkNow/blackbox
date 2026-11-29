// bbfwd is the trusted relay between the sandbox and the Network broker. It runs in its own
// container (not the agent's), listens on a Unix socket in a volume the agent mounts
// read-only, and relays each connection to one fixed broker address after writing the
// session preamble. The agent cannot change the target or see the token.
//
//	BB_SESSION=<token> bbfwd -listen /run/bb/proxy.sock -target host:port
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"github.com/EyalWorkNow/blackbox/services/sandbox"
)

func main() {
	listen := flag.String("listen", sandbox.BrokerSock, "unix socket to serve")
	target := flag.String("target", "", "broker TCP address")
	flag.Parse()
	token := os.Getenv("BB_SESSION")
	if *target == "" || token == "" {
		log.Fatal("bbfwd: -target and BB_SESSION are required")
	}
	_ = os.Remove(*listen)
	ln, err := net.Listen("unix", *listen)
	if err != nil {
		log.Fatal(err)
	}
	// The agent runs as a different uid; it may connect but the directory is read-only to it.
	if err := os.Chmod(*listen, 0o666); err != nil {
		log.Fatal(err)
	}
	fmt.Println("bbfwd ready")
	sem := make(chan struct{}, 32)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		sem <- struct{}{}
		go func() {
			defer func() { <-sem }()
			relay(c, *target, token)
		}()
	}
}

func relay(c net.Conn, target, token string) {
	defer c.Close()
	u, err := net.DialTimeout("tcp", target, 5*time.Second)
	if err != nil {
		return
	}
	defer u.Close()
	if _, err := io.WriteString(u, sandbox.SessionPreamble(token)); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(u, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, u); done <- struct{}{} }()
	<-done
}
