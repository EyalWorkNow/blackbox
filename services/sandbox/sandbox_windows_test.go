//go:build windows

package sandbox

import (
	"context"
	"strings"
	"testing"
)

// There is no Windows backend: Run must refuse instead of running with POSIX-only checks.
func TestRunRefusesOnWindows(t *testing.T) {
	d := &Docker{Prefix: "bb-g-win", InitBinary: `C:\x\bbinit`, RelayBinary: `C:\x\bbfwd`, BrokerTarget: "127.0.0.1:1"}
	_, err := d.Run(context.Background(), Policy{Workspace: `C:\w`, Limits: DefaultLimits()}, Workload{Argv: []string{"/a"}}, "tok")
	if err == nil || !strings.Contains(err.Error(), "no Windows launcher backend") {
		t.Fatalf("Run on Windows: %v", err)
	}
}
