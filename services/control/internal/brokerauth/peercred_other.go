//go:build !linux && !darwin

package brokerauth

import (
	"errors"
	"net"
)

func peerUID(*net.UnixConn) (int, error) {
	return -1, errors.New("brokerauth: peer credentials not supported on this platform")
}
