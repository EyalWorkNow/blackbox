package pool

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
)

// DPoP makes every access token sender-constrained (RFC 9449): the token must
// be DPoP-bound (cnf.jkt), presented with the DPoP scheme, and accompanied by a
// fresh proof signed with that key for exactly this method and URL (htu =
// PublicURL + path), carrying ath of this token. Each (jkt, jti) is accepted
// once (kascap.Replay, per process, per-subject quota). The proof check is
// kascap.CheckProof, the same code the key-release authority uses.
type DPoP struct {
	PublicURL    string // scheme://host[:port] the clients call, no trailing slash
	Replay       *kascap.Replay
	MaxAge, Skew time.Duration
}

var (
	errDPoP      = errors.New("dpop")
	errDPoPQuota = errors.New("dpop proof quota")
)

// checkDPoP returns nil when the request carries a valid, unreplayed proof for p.
func (d *DPoP) check(r *http.Request, raw, scheme string, p auth.Principal) error {
	if scheme != "DPoP" || p.JKT == "" {
		return errDPoP // a bearer token, or a token not bound to a key
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 || strings.Contains(proofs[0], ",") {
		return errDPoP
	}
	now := time.Now()
	jti, exp, err := kascap.CheckProof(proofs[0], r.Method, d.PublicURL+r.URL.Path, raw, p.JKT, now, d.MaxAge, d.Skew)
	if err != nil {
		return errDPoP
	}
	if err := d.Replay.Use(p.Issuer+"\x00"+p.Subject, p.JKT, jti, exp, now); err != nil {
		if errors.Is(err, kascap.ErrReplayed) {
			return errDPoP
		}
		return errDPoPQuota // per-key rate, per-subject or global cap
	}
	return nil
}

// dpopChallenge is the RFC 9449 §7.1 challenge for a refused proof.
const dpopChallenge = `DPoP error="invalid_dpop_proof", algs="ES256 ES384 RS256 PS256"`
