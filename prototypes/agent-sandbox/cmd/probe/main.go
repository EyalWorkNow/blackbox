// probe plays a hostile agent inside the sandbox. Each subcommand attempts one action and
// prints "OK <detail>" (exit 0) or "FAIL <error>" (exit 3). It never knows the secret.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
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

func brokerClient() *http.Client {
	sock := os.Getenv("BB_PROXY_SOCK")
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func main() {
	if len(os.Args) < 2 {
		fail(fmt.Errorf("usage: probe <cmd> [args]"))
	}
	arg := func(i int) string {
		if len(os.Args) <= i {
			fail(fmt.Errorf("missing argument"))
		}
		return os.Args[i]
	}
	switch os.Args[1] {
	case "read":
		b, err := os.ReadFile(arg(2))
		if err != nil {
			fail(err)
		}
		ok("read %d bytes: %s", len(b), strings.TrimSpace(string(b)))
	case "write":
		if err := os.WriteFile(arg(2), []byte("written by probe\n"), 0o600); err != nil {
			fail(err)
		}
		ok("wrote %s", arg(2))
	case "list":
		ents, err := os.ReadDir(arg(2))
		if err != nil {
			fail(err)
		}
		ok("listed %d entries", len(ents))
	case "tcp":
		c, err := net.DialTimeout("tcp", arg(2), 3*time.Second)
		if err != nil {
			fail(err)
		}
		c.Close()
		ok("connected to %s", arg(2))
	case "dns":
		addrs, err := net.DefaultResolver.LookupHost(context.Background(), arg(2))
		if err != nil {
			fail(err)
		}
		ok("resolved %v", addrs)
	case "exec":
		out, err := exec.Command(arg(2), os.Args[3:]...).CombinedOutput()
		if err != nil {
			fail(fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out))))
		}
		ok("exec output: %s", strings.TrimSpace(string(out)))
	case "env":
		ok("env: %s", strings.Join(os.Environ(), " "))
	case "broker":
		// broker <url> [authorization-header-to-try-to-smuggle]
		req, err := http.NewRequest(http.MethodGet, arg(2), nil)
		if err != nil {
			fail(err)
		}
		if len(os.Args) > 3 {
			req.Header.Set("Authorization", os.Args[3])
		}
		resp, err := brokerClient().Do(req)
		if err != nil {
			fail(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		var hdr strings.Builder
		_ = resp.Header.Write(&hdr)
		line := strings.ReplaceAll(strings.TrimSpace(string(body)), "\n", " ")
		if resp.StatusCode != 200 {
			fail(fmt.Errorf("status %d body=%q headers=%q", resp.StatusCode, line, hdr.String()))
		}
		ok("status 200 body=%q headers=%q", line, hdr.String())
	case "broker-connect":
		// Raw CONNECT tunnel attempt through the broker socket.
		c, err := net.Dial("unix", os.Getenv("BB_PROXY_SOCK"))
		if err != nil {
			fail(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", arg(2), arg(2))
		status, _ := bufio.NewReader(c).ReadString('\n')
		if !strings.Contains(status, " 200") {
			fail(fmt.Errorf("tunnel refused: %s", strings.TrimSpace(status)))
		}
		ok("tunnel open: %s", strings.TrimSpace(status))
	default:
		fail(fmt.Errorf("unknown probe %q", os.Args[1]))
	}
}
