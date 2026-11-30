package checkpoint

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// DevEd25519 is a file/memory key. DEV AND TESTS ONLY: whoever can read the
// seed can forge checkpoints, so it gives no protection against the DB/ledger
// operators. Production uses a KMS signer (OpenBao transit, AWS KMS, Cloud KMS).
type DevEd25519 struct{ key ed25519.PrivateKey }

func NewDevEd25519(seed []byte) (DevEd25519, error) {
	if len(seed) != ed25519.SeedSize {
		return DevEd25519{}, errors.New("checkpoint: Ed25519 seed must be 32 bytes")
	}
	return DevEd25519{ed25519.NewKeyFromSeed(seed)}, nil
}

func (d DevEd25519) Public() ed25519.PublicKey { return d.key.Public().(ed25519.PublicKey) }

func (d DevEd25519) Sign(_ context.Context, msg []byte) ([]byte, error) {
	return ed25519.Sign(d.key, msg), nil
}

// BaoTransit signs with an OpenBao (2.7.x, MPL-2.0) transit key of type
// ecdsa-p256 or ed25519 created with exportable=false. The control plane's
// token must carry only "update" on transit/sign/<Key>. Local integration
// tests run OpenBao in dev mode, where the root token can still mark the key
// exportable: that is a local simulation, not operator separation.
type BaoTransit struct {
	Addr, Token, Key string
	Mount            string // default "transit"
	HTTP             *http.Client
}

func (b BaoTransit) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	req, _ := json.Marshal(map[string]string{"input": base64.StdEncoding.EncodeToString(msg)})
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(b.Addr, "/")+"/v1/"+or(b.Mount, "transit")+"/sign/"+url.PathEscape(b.Key), bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	r.Header.Set("X-Vault-Token", b.Token)
	r.Header.Set("Content-Type", "application/json")
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	c := b.HTTP
	if c == nil {
		c = http.DefaultClient
	}
	if err := send(c, r, &out); err != nil {
		return nil, err
	}
	// "vault:v<N>:<base64>" (OpenBao keeps the vault: prefix for compatibility)
	parts := strings.Split(out.Data.Signature, ":")
	if len(parts) != 3 || !strings.HasPrefix(parts[1], "v") {
		return nil, errors.New("checkpoint: unexpected transit signature format")
	}
	return base64.StdEncoding.DecodeString(parts[2])
}
