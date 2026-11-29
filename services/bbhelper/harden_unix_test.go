//go:build unix

package main

import (
	"syscall"
	"testing"
)

// Runs in its own test process: hardenProcess lowers the hard limit irreversibly.
func TestHardenProcessDisablesCoreDumps(t *testing.T) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		t.Fatal(err)
	}
	// Start from the most permissive allowed state so the test proves hardenProcess
	// changed something (macOS defaults to a soft limit of 0 already).
	lim.Cur = lim.Max
	_ = syscall.Setrlimit(syscall.RLIMIT_CORE, &lim)
	if err := hardenProcess(); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Cur != 0 || lim.Max != 0 {
		t.Fatalf("RLIMIT_CORE = %d/%d, want 0/0", lim.Cur, lim.Max)
	}
}
