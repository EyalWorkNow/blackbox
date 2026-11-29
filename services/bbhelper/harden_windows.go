//go:build windows

package main

// hardenProcess: Windows has no per-process core-dump limit. Windows Error Reporting is
// excluded for the viewer executable (apps/desktop persistence.rs); for bbhelper see
// docs/security/desktop-plaintext-leakage.md (open finding).
func hardenProcess() error { return nil }
