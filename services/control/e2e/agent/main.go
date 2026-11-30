// Command agent is the E2E test workload (make e2e): a stand-in for an AI agent that runs
// inside the sandbox (services/sandbox). TEST TOOL. It knows no credential; its only way out
// is the broker socket (BB_PROXY_SOCK). Each command prints "OK <detail>" (exit 0) or
// "FAIL <error>" (exit 3).
//
//	agent read <path>                 read a file, print its size and SHA-256
//	agent tcp <host:port>             dial directly (must be refused by the sandbox)
//	agent get <url>                   GET through the broker
//	agent secret <target> <capfile>   ask the Secrets Broker (route "secrets") for a brokered
//	                                  http.call; the capability file holds a supervisor capability
//	agent post <url> <file>           POST a workspace file through the broker
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func ok(format string, a ...any) {
	fmt.Printf("OK "+format+"\n", a...)
	os.Exit(0)
}

func fail(err error) {
	fmt.Printf("FAIL %v\n", err)
	os.Exit(3)
}

func broker() *http.Client {
	sock := os.Getenv("BB_PROXY_SOCK")
	return &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
}

func do(req *http.Request) {
	resp, err := broker().Do(req)
	if err != nil {
		fail(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	line := strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", " ")
	if resp.StatusCode != http.StatusOK {
		fail(fmt.Errorf("status %d body=%q", resp.StatusCode, line))
	}
	ok("status 200 body=%q", line)
}

func main() {
	arg := func(i int) string {
		if len(os.Args) <= i {
			fail(fmt.Errorf("usage: agent read|tcp|get|secret|post"))
		}
		return os.Args[i]
	}
	switch arg(1) {
	case "read":
		b, err := os.ReadFile(arg(2))
		if err != nil {
			fail(err)
		}
		ok("read %d bytes sha256=%x", len(b), sha256.Sum256(b))
	case "tcp":
		c, err := net.DialTimeout("tcp", arg(2), 5*time.Second)
		if err != nil {
			fail(err)
		}
		c.Close()
		ok("connected to %s", arg(2))
	case "get":
		req, err := http.NewRequest(http.MethodGet, arg(2), nil)
		if err != nil {
			fail(err)
		}
		do(req)
	case "secret":
		capability, err := os.ReadFile(arg(3))
		if err != nil {
			fail(err)
		}
		body, _ := json.Marshal(map[string]any{"op": "http.call", "target": arg(2), "cap": bytes.TrimSpace(capability)})
		req, err := http.NewRequest(http.MethodPost, "http://secrets/v1/do", bytes.NewReader(body))
		if err != nil {
			fail(err)
		}
		req.Header.Set("Content-Type", "application/json")
		do(req)
	case "post":
		b, err := os.ReadFile(arg(3))
		if err != nil {
			fail(err)
		}
		req, err := http.NewRequest(http.MethodPost, arg(2), bytes.NewReader(b))
		if err != nil {
			fail(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		do(req)
	default:
		fail(fmt.Errorf("unknown command %q", arg(1)))
	}
}
