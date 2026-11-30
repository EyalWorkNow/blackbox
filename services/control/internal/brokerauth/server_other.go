//go:build !unix

package brokerauth

import (
	"errors"
	"net"
)

// Listen is not supported on this platform: the issuer is a Linux/macOS
// service whose socket protection relies on Unix file permissions and peer
// credentials.
func (s Socket) Listen() (net.Listener, error) {
	return nil, errors.New("brokerauth: the issuer socket is unsupported on this platform (Unix only)")
}
