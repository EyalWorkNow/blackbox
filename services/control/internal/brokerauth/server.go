package brokerauth

import (
	"encoding/json"
	"errors"
	"net/http"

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
