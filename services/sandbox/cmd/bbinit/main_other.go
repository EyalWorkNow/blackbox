//go:build !linux

// bbinit runs only inside the Linux sandbox; see main_linux.go.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "bbinit: Linux-only (it runs inside the sandbox container)")
	os.Exit(125)
}
