//go:build !linux && !darwin

package secretsbroker

import (
	"errors"
	"net"
)

// PeerUID returns the kernel-reported uid of the process at the other end of c.
func PeerUID(*net.UnixConn) (int, error) {
	return -1, errors.New("secretsbroker: peer credentials not supported on this platform")
}
