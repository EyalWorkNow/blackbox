package checkpoint

// UNTESTED against real cloud: these adapters are compile-tested only; no AWS
// or Google account was used. Before relying
// on them: run the integration suite against a real bucket/key in a separate
// account (docs/ops/rollback-anchor.md §4).

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// AWSKMS signs with an asymmetric AWS KMS key (KeySpec ECC_NIST_P256, usage
// SIGN_VERIFY). The private key never leaves KMS. UNTESTED.
type AWSKMS struct {
	Client *kms.Client
	KeyID  string
}

func (k AWSKMS) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	out, err := k.Client.Sign(ctx, &kms.SignInput{KeyId: aws.String(k.KeyID), Message: msg,
		MessageType: kmstypes.MessageTypeRaw, SigningAlgorithm: kmstypes.SigningAlgorithmSpecEcdsaSha256})
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

// GCPKMS signs with a Cloud KMS asymmetric key version (EC_SIGN_P256_SHA256)
// through the REST API. HTTP must add Google OAuth credentials (e.g. an
// oauth2 transport); no Google SDK is linked. UNTESTED.
type GCPKMS struct {
	HTTP       *http.Client
	KeyVersion string // projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/N
	Endpoint   string // default https://cloudkms.googleapis.com
}

func (k GCPKMS) Sign(ctx context.Context, msg []byte) ([]byte, error) {
	d := sha256.Sum256(msg)
	req, _ := json.Marshal(map[string]any{"digest": map[string]string{"sha256": base64.StdEncoding.EncodeToString(d[:])}})
	var out struct {
		Signature []byte `json:"signature"`
	}
	if err := doJSON(ctx, k.HTTP, http.MethodPost, or(k.Endpoint, "https://cloudkms.googleapis.com")+"/v1/"+k.KeyVersion+":asymmetricSign",
		"application/json", bytes.NewReader(req), &out); err != nil {
		return nil, err
	}
	return out.Signature, nil
}

// GCS is WORM on Google Cloud Storage with per-object retention in Locked
// mode (bucket created with object retention enabled; a locked bucket
// retention policy is an alternative). Put-once via ifGenerationMatch=0.
// HTTP must add Google OAuth credentials. UNTESTED.
type GCS struct {
	HTTP     *http.Client
	Bucket   string
	Endpoint string // default https://storage.googleapis.com
}

func (g GCS) ep() string { return or(g.Endpoint, "https://storage.googleapis.com") }

func (g GCS) PutOnce(ctx context.Context, name string, body []byte, retainUntil time.Time) error {
	meta, _ := json.Marshal(map[string]any{"name": name, "contentType": "application/json",
		"retention": map[string]string{"mode": "Locked", "retainUntilTime": retainUntil.UTC().Format(time.RFC3339)}})
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, part := range []struct {
		ct   string
		data []byte
	}{{"application/json; charset=UTF-8", meta}, {"application/json", body}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {part.ct}})
		if err != nil {
			return err
		}
		if _, err := w.Write(part.data); err != nil {
			return err
		}
	}
	if err := mw.Close(); err != nil {
		return err
	}
	var out struct {
		Retention struct {
			Mode  string    `json:"mode"`
			Until time.Time `json:"retainUntilTime"`
		} `json:"retention"`
	}
	err := doJSON(ctx, g.HTTP, http.MethodPost, g.ep()+"/upload/storage/v1/b/"+url.PathEscape(g.Bucket)+"/o?uploadType=multipart&ifGenerationMatch=0",
		"multipart/related; boundary="+mw.Boundary(), &buf, &out)
	var he httpError
	if errors.As(err, &he) && he.code == http.StatusPreconditionFailed {
		return fmt.Errorf("%w: %s", ErrExists, name)
	}
	if err != nil {
		return err
	}
	if out.Retention.Mode != "Locked" || out.Retention.Until.Before(retainUntil.Add(-time.Second)) {
		return fmt.Errorf("worm: %s stored without Locked retention until %s", name, retainUntil.UTC())
	}
	return nil
}

func (g GCS) First(ctx context.Context, prefix string) (string, []byte, error) {
	var list struct {
		Items []struct {
			Name       string `json:"name"`
			Generation string `json:"generation"`
		} `json:"items"`
	}
	q := url.Values{"prefix": {prefix}, "maxResults": {"2"}, "versions": {"true"}}
	if err := doJSON(ctx, g.HTTP, http.MethodGet, g.ep()+"/storage/v1/b/"+url.PathEscape(g.Bucket)+"/o?"+q.Encode(), "", nil, &list); err != nil {
		return "", nil, err
	}
	if len(list.Items) == 0 {
		return "", nil, ErrNotFound
	}
	it := list.Items[0]
	if len(list.Items) > 1 && list.Items[1].Name == it.Name {
		return "", nil, fmt.Errorf("%w: several generations of %s", ErrInvalid, it.Name)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.ep()+"/storage/v1/b/"+url.PathEscape(g.Bucket)+"/o/"+url.PathEscape(it.Name)+
		"?alt=media&generation="+url.QueryEscape(it.Generation), nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, httpError{resp.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return it.Name, body, err
}

type httpError struct{ code int }

func (e httpError) Error() string { return fmt.Sprintf("http status %d", e.code) }

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// doJSON sends one request and decodes a JSON 2xx answer into out.
func doJSON(ctx context.Context, c *http.Client, method, u, ct string, body io.Reader, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	return send(c, req, out)
}

func send(c *http.Client, req *http.Request, out any) error {
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return httpError{resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}
