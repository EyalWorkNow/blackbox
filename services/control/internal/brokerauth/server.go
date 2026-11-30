package brokerauth

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"syscall"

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

// ListenUnix listens on a fresh Unix socket (mode 0600 before any connect)
// and accepts only connections whose kernel-reported peer uid is brokerUID
// (SO_PEERCRED on Linux, LOCAL_PEERCRED on macOS; other systems refuse all).
func ListenUnix(path string, brokerUID int) (net.Listener, error) {
	if _, err := os.Lstat(path); err == nil {
		return nil, errors.New("brokerauth: socket path exists")
	}
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	return &peerListener{Listener: l, uid: brokerUID}, nil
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
		if uid, err := peerUID(uc); err != nil || uid != l.uid {
			_ = c.Close() // refused before any byte is read
			continue
		}
		return c, nil
	}
}
