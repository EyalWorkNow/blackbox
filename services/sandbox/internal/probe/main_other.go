//go:build !linux

// probe is a Linux-only test helper; see main_linux.go.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println("FAIL probe is Linux-only")
	os.Exit(3)
}
