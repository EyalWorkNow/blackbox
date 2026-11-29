// bbsbx: research prototype of the Protected Workspace launcher.
//
//	bbsbx demo --probe ./probe [--control]   run the adversarial suite and print a table
//	bbsbx run  --workspace DIR --route NAME=URL -- /abs/prog args...
//
// In "run" mode a dummy credential is generated at runtime and injected by the broker
// into requests for NAME; the child reaches the broker at $BB_PROXY_SOCK.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	sbx "github.com/EyalWorkNow/blackbox/prototypes/agent-sandbox"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bbsbx demo|run ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "demo":
		err = demo(os.Args[2:])
	case "run":
		err = runCmd(os.Args[2:])
	default:
		err = errors.New("unknown subcommand")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "bbsbx:", err)
		os.Exit(1)
	}
}

func demo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	probe := fs.String("probe", "", "path to the probe binary")
	control := fs.Bool("control", false, "also run every case without the sandbox (negative control)")
	_ = fs.Parse(args)
	if *probe == "" {
		return errors.New("--probe required")
	}
	exe, err := filepath.Abs(*probe)
	if err != nil {
		return err
	}
	root, err := os.MkdirTemp("", "bbsbx-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	env, err := sbx.NewEnv(root, exe)
	if err != nil {
		return err
	}
	defer env.Close()
	fmt.Printf("mechanism: %s\nsecret: generated at runtime, %d chars, value %s\n\n", sbx.Mechanism(), len(env.Secret.Reveal()), env.Secret)
	res, err := env.Run(*control)
	if err != nil {
		return err
	}
	failed := sbx.Report(os.Stdout, res)
	leaks := env.SecretLeaks(res)
	fmt.Printf("\nsecret/ambient leak checks (child output, workspace+root files, broker audit, attacker sink): ")
	if len(leaks) == 0 {
		fmt.Println("none found")
	} else {
		fmt.Println("LEAKS:", strings.Join(leaks, "; "))
	}
	fmt.Println("\nbroker audit:")
	for _, l := range env.Broker.Audit() {
		fmt.Println("  " + l)
	}
	fmt.Printf("\n%d checks, %d failed\n", len(res)+1, failed+min(len(leaks), 1))
	if failed > 0 || len(leaks) > 0 {
		return errors.New("suite failed")
	}
	return nil
}

func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	ws := fs.String("workspace", "", "the only read-write directory")
	route := fs.String("route", "", "NAME=URL allowlisted upstream with injected dummy credential")
	_ = fs.Parse(args)
	rest := fs.Args()
	if *ws == "" || len(rest) == 0 {
		return errors.New("--workspace and a program are required")
	}
	run, err := os.MkdirTemp("", "bbsbx-run-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(run)
	var routes []sbx.Route
	if *route != "" {
		name, raw, ok := strings.Cut(*route, "=")
		u, err := url.Parse(raw)
		if !ok || err != nil || u.Host == "" {
			return errors.New("bad --route")
		}
		sec, err := sbx.NewDummySecret()
		if err != nil {
			return err
		}
		routes = append(routes, sbx.Route{Name: name, Base: u, Secret: sec})
	}
	b := sbx.NewBroker(routes...)
	sock := filepath.Join(run, "net.sock")
	if err := b.Serve(sock); err != nil {
		return err
	}
	defer b.Close()
	cmd, err := sbx.Command(sbx.Spec{Workspace: *ws, Exe: rest[0], Args: rest[1:], ProxySock: sock})
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err = cmd.Run()
	for _, l := range b.Audit() {
		fmt.Fprintln(os.Stderr, "audit:", l)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	return err
}
