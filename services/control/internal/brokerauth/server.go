package brokerauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

// Server exposes an Issuer to the broker process (secretsbroker.SocketIdentity)
// at POST /v1/token. Serve it only on a listener from ListenUnix.
func Server(i *Issuer) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req secretsbroker.TokenRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bad request"})
			return
		}
		jwt, err := i.Token(r.Context(), req.Workload, req.Grant)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "denied"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"jwt": jwt})
	})
	return mux
}

// ErrPeer is returned for a connection whose peer uid is not the broker's.
var ErrPeer = errors.New("brokerauth: peer is not the configured broker uid")

// Socket is the issuer's listening socket. Deployment: the issuer runs as its
// own OS user; the broker runs as another user that is a member of group GID.
// The directory holding Path must be owned by the issuer and not accessible
// to others (mode & 0o007 == 0); the socket is created 0660 with group GID,
// so only the issuer and members of GID can connect, and every connection is
// then checked for the broker's uid (SO_PEERCRED / LOCAL_PEERCRED).
type Socket struct {
	Path      string
	BrokerUID int
	GID       int // group shared with the broker (the issuer must be a member too); -1 keeps the issuer's primary group
	// AllowSameUID permits BrokerUID == the issuer's uid. Dev/test only: it
	// removes the OS boundary that keeps the agent key from the broker.
	AllowSameUID bool
}

// CheckBrokerUID refuses root and, unless allowSame, the issuer's own uid.
func CheckBrokerUID(brokerUID, issuerUID int, allowSame bool) error {
	switch {
	case brokerUID <= 0:
		return errors.New("brokerauth: broker uid must be a non-root uid")
	case brokerUID == issuerUID && !allowSame:
		return errors.New("brokerauth: broker must run as a different uid than the issuer")
	}
	return nil
}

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
