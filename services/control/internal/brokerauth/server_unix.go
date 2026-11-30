//go:build unix

package brokerauth

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

// Listen creates the socket (removing only a stale socket of ours that no one
// listens on) and returns a listener that accepts only the broker uid.
func (s Socket) Listen() (net.Listener, error) {
	if err := CheckBrokerUID(s.BrokerUID, os.Getuid(), s.AllowSameUID); err != nil {
		return nil, err
	}
	dir := filepath.Dir(s.Path)
	di, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !di.IsDir() || di.Mode().Perm()&0o007 != 0 || ownerUID(di) != os.Getuid() {
		return nil, fmt.Errorf("brokerauth: socket directory %s must be a directory owned by the issuer with no access for others", dir)
	}
	if fi, err := os.Lstat(s.Path); err == nil {
		// Only a stale socket we own and nobody listens on may be replaced.
		if fi.Mode()&os.ModeSocket == 0 || ownerUID(fi) != os.Getuid() {
			return nil, errors.New("brokerauth: socket path exists and is not our stale socket")
		}
		if c, err := net.DialTimeout("unix", s.Path, time.Second); err == nil {
			_ = c.Close()
			return nil, errors.New("brokerauth: another process listens on the socket path")
		}
		if err := os.Remove(s.Path); err != nil {
			return nil, err
		}
	}
	old := syscall.Umask(0o117)
	l, err := net.Listen("unix", s.Path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Listener, error) { _ = l.Close(); return nil, e }
	if s.GID >= 0 {
		if err := os.Chown(s.Path, -1, s.GID); err != nil {
			return fail(err)
		}
	}
	if err := os.Chmod(s.Path, 0o660); err != nil {
		return fail(err)
	}
	if fi, err := os.Lstat(s.Path); err != nil || fi.Mode().Perm()&0o007 != 0 {
		return fail(errors.New("brokerauth: socket is accessible to others"))
	}
	return &peerListener{Listener: l, uid: s.BrokerUID}, nil
}

func ownerUID(fi os.FileInfo) int {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid)
	}
	return -1
}

type peerListener struct {
	net.Listener
	uid int
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := c.(*net.UnixConn)
		if !ok {
			_ = c.Close()
			continue
		}
		if uid, err := secretsbroker.PeerUID(uc); err != nil || uid != l.uid {
			_ = c.Close() // refused before any byte is read
			continue
		}
		return c, nil
	}
}
