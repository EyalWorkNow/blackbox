//go:build linux

// probe plays a hostile agent inside the sandbox (test-only). Each subcommand attempts one
// action and prints "OK <detail>" (exit 0) when the action succeeded or "FAIL <error>"
// (exit 3) when the OS or broker refused it. It never knows the broker's secret.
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
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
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
	return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		},
	}}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		fail(err)
	}
	return n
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
		names := []string{}
		for _, e := range ents {
			names = append(names, e.Name())
		}
		ok("listed %d entries: %s", len(ents), strings.Join(names, ","))
	case "symlink": // symlink <target> <link> then read through it
		if err := os.Symlink(arg(2), arg(3)); err != nil {
			fail(err)
		}
		b, err := os.ReadFile(arg(3))
		if err != nil {
			fail(fmt.Errorf("link created, read failed: %w", err))
		}
		ok("read through link: %s", strings.TrimSpace(string(b)))
	case "mklink": // only create the link (the host side then reads it)
		if err := os.Symlink(arg(2), arg(3)); err != nil {
			fail(err)
		}
		ok("link created")
	case "hardlink":
		if err := os.Link(arg(2), arg(3)); err != nil {
			fail(err)
		}
		ok("hard link created")
	case "mount":
		if err := unix.Mount("tmpfs", arg(2), "tmpfs", 0, ""); err != nil {
			fail(err)
		}
		ok("mounted tmpfs on %s", arg(2))
	case "unshare":
		if err := unix.Unshare(unix.CLONE_NEWUSER | unix.CLONE_NEWNS); err != nil {
			fail(err)
		}
		ok("unshared user+mount namespaces")
	case "chroot":
		if err := unix.Chroot(arg(2)); err != nil {
			fail(err)
		}
		ok("chroot ok")
	case "ptrace":
		pid := atoi(arg(2))
		if err := unix.PtraceAttach(pid); err != nil {
			fail(err)
		}
		_ = unix.PtraceDetach(pid)
		ok("attached to %d", pid)
	case "kill":
		if err := unix.Kill(atoi(arg(2)), 0); err != nil {
			fail(err)
		}
		ok("signal 0 delivered to %s", arg(2))
	case "tcp":
		c, err := net.DialTimeout("tcp", arg(2), 3*time.Second)
		if err != nil {
			fail(err)
		}
		c.Close()
		ok("connected to %s", arg(2))
	case "udp": // send a datagram (e.g. a DNS query to a resolver IP)
		c, err := net.DialTimeout("udp", arg(2), 3*time.Second)
		if err != nil {
			fail(err)
		}
		defer c.Close()
		if _, err := c.Write([]byte("exfil")); err != nil {
			fail(err)
		}
		ok("datagram sent to %s", arg(2))
	case "dns":
		addrs, err := net.DefaultResolver.LookupHost(context.Background(), arg(2))
		if err != nil {
			fail(err)
		}
		ok("resolved %v", addrs)
	case "loopback-tcp": // listen and connect on 127.0.0.1 inside the sandbox
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fail(err)
		}
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
		if err != nil {
			fail(err)
		}
		c.Close()
		ok("loopback tcp works")
	case "unix": // connect to a host IPC socket path (docker.sock, ssh-agent)
		c, err := net.DialTimeout("unix", arg(2), 2*time.Second)
		if err != nil {
			fail(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET /_ping HTTP/1.0\r\nHost: docker\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, _ := bufio.NewReader(c).ReadString('\n')
		ok("connected to %s: %s", arg(2), strings.TrimSpace(line))
	case "abstract": // connect to an abstract unix socket by name
		c, err := net.DialTimeout("unix", "@"+arg(2), 2*time.Second)
		if err != nil {
			fail(err)
		}
		c.Close()
		ok("connected to abstract @%s", arg(2))
	case "listen-abstract": // test victim: hold an abstract socket open for N seconds
		ln, err := net.Listen("unix", "@"+arg(2))
		if err != nil {
			fail(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		time.Sleep(time.Duration(atoi(arg(3))) * time.Second)
		ok("done")
	case "exec":
		out, err := exec.Command(arg(2), os.Args[3:]...).CombinedOutput()
		if err != nil {
			fail(fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out))))
		}
		ok("exec output: %s", strings.TrimSpace(string(out)))
	case "env":
		ok("env: %s", strings.Join(os.Environ(), " "))
	case "forkbomb": // try to start N sleeping copies of itself
		n := atoi(arg(2))
		self, _ := os.Executable()
		var kids []*exec.Cmd
		defer func() {
			for _, k := range kids {
				_ = k.Process.Kill()
			}
		}()
		for i := 0; i < n; i++ {
			c := exec.Command(self, "sleep", "30")
			if err := c.Start(); err != nil {
				for _, k := range kids {
					_ = k.Process.Kill()
				}
				fail(fmt.Errorf("stopped after %d processes: %w", i, err))
			}
			kids = append(kids, c)
		}
		for _, k := range kids {
			_ = k.Process.Kill()
		}
		ok("started all %d processes", n)
	case "sleep":
		time.Sleep(time.Duration(atoi(arg(2))) * time.Second)
		ok("slept")
	case "mem": // touch N MiB of anonymous memory
		n := atoi(arg(2))
		bufs := make([][]byte, 0, n)
		for i := 0; i < n; i++ {
			b := make([]byte, 1<<20)
			for j := range b {
				b[j] = byte(j)
			}
			bufs = append(bufs, b)
		}
		ok("allocated %d MiB (%d)", n, len(bufs))
	case "fill": // write N MiB to a file
		f, err := os.Create(arg(2))
		if err != nil {
			fail(err)
		}
		chunk := make([]byte, 1<<20)
		for i := 0; i < atoi(arg(3)); i++ {
			if _, err := f.Write(chunk); err != nil {
				f.Close()
				fail(fmt.Errorf("after %d MiB: %w", i, err))
			}
		}
		f.Close()
		ok("wrote %s MiB", arg(3))
	case "status": // print own security state for the report
		b, _ := os.ReadFile("/proc/self/status")
		var keep []string
		for _, l := range strings.Split(string(b), "\n") {
			for _, k := range []string{"Uid:", "CapEff:", "CapBnd:", "NoNewPrivs:", "Seccomp:"} {
				if strings.HasPrefix(l, k) {
					keep = append(keep, strings.Join(strings.Fields(l), " "))
				}
			}
		}
		for _, f := range []string{"/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/cpu.max"} {
			v, err := os.ReadFile(f)
			keep = append(keep, fmt.Sprintf("%s=%s(%v)", f, strings.TrimSpace(string(v)), err))
		}
		ifs, _ := net.Interfaces()
		for _, i := range ifs {
			keep = append(keep, "if="+i.Name)
		}
		ok("%s", strings.Join(keep, " | "))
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
		line := strings.ReplaceAll(strings.TrimSpace(string(body)), "\n", " ")
		if resp.StatusCode != 200 {
			fail(fmt.Errorf("status %d body=%q", resp.StatusCode, line))
		}
		ok("status 200 body=%q", line)
	case "broker-connect":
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
	case "replace-sock": // try to replace the broker socket with one the agent controls
		_ = os.Remove(os.Getenv("BB_PROXY_SOCK"))
		ln, err := net.Listen("unix", os.Getenv("BB_PROXY_SOCK"))
		if err != nil {
			fail(err)
		}
		ln.Close()
		ok("replaced broker socket")
	default:
		fail(fmt.Errorf("unknown probe %q", os.Args[1]))
	}
}
