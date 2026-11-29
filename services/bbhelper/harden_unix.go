//go:build unix

package main

import "syscall"

// hardenProcess keeps plaintext and session keys out of core dumps: RLIMIT_CORE = 0
// (soft and hard, so a child cannot raise it again). On Linux it also clears the
// dumpable flag, which additionally blocks same-user ptrace under the default Yama
// policy. Best effort: a privileged debugger or a kernel-level dump is not prevented.
func hardenProcess() error {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		return err
	}
	return setNotDumpable()
}
