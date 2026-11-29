//go:build linux

// bbinit is the trusted first process inside the sandbox container. It is mounted read-only
// by the launcher, applies a Landlock ruleset (filesystem, TCP, abstract-socket and signal
// scoping) and then execs the agent. The agent never runs before the ruleset is in force.
//
//	bbinit [--ro PATH]... [--rw PATH]... -- AGENT [ARGS...]
package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"

	"github.com/EyalWorkNow/blackbox/services/sandbox/landlock"
)

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "bbinit: "+format+"\n", a...)
	os.Exit(125)
}

func main() {
	var rules []landlock.Rule
	args := os.Args[1:]
	for len(args) > 0 && args[0] != "--" {
		if len(args) < 2 || args[0] != "--ro" && args[0] != "--rw" {
			die("usage: bbinit [--ro P]... [--rw P]... -- agent [args]")
		}
		rules = append(rules, landlock.Rule{Path: args[1], Write: args[0] == "--rw"})
		args = args[2:]
	}
	if len(args) < 2 {
		die("missing agent command")
	}
	argv := args[1:]
	runtime.LockOSThread() // Landlock and no_new_privs apply to this thread; exec from it.
	rep, err := landlock.RestrictSelf(rules)
	if err != nil {
		die("refusing to start the agent: %v", err)
	}
	if os.Getenv("BBINIT_REPORT") == "1" {
		fmt.Fprintf(os.Stderr, "bbinit: landlock abi=%d fs=%t tcp=%t scoped=%t\n", rep.ABI, rep.FS, rep.TCP, rep.Scoped)
	}
	env := os.Environ()
	if err := syscall.Exec(argv[0], argv, env); err != nil {
		die("exec %s: %v", argv[0], err)
	}
}
