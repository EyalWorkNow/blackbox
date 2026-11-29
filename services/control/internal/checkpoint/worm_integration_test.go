//go:build integration

package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func s3Client(t *testing.T) *s3.Client {
	t.Helper()
	ep, ak, sk := os.Getenv("BLACKBOX_TEST_S3_ENDPOINT"), os.Getenv("BLACKBOX_TEST_S3_ACCESS_KEY"), os.Getenv("BLACKBOX_TEST_S3_SECRET_KEY")
	if ep == "" || ak == "" || sk == "" {
		t.Fatal("BLACKBOX_TEST_S3_ENDPOINT/_ACCESS_KEY/_SECRET_KEY not set (real object storage required; never skipped silently)")
	}
	return s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(ak, sk, "")})
}

// NewLockedBucket creates a bucket with Object Lock enabled (local RustFS).
func newLockedBucket(t *testing.T, c *s3.Client, lock bool) S3 {
	t.Helper()
	b := "bb-worm-" + randHex(6)
	if _, err := c.CreateBucket(context.Background(), &s3.CreateBucketInput{Bucket: &b, ObjectLockEnabledForBucket: aws.Bool(lock)}); err != nil {
		t.Fatal(err)
	}
	return S3{Client: c, Bucket: b}
}

// RustFS 1.0.6 Object Lock in COMPLIANCE mode, exercised with the same
// credentials that wrote the objects (the strongest local identity). This is
// a LOCAL SIMULATION: whoever runs the container can delete its volume.
func TestS3ObjectLockWORM(t *testing.T) {
	ctx := context.Background()
	c := s3Client(t)
	w := newLockedBucket(t, c, true)
	until := time.Now().Add(time.Hour)
	name := "cp/" + randHex(4)
	if err := w.PutOnce(ctx, name, []byte(`{"v":1}`), until); err != nil {
		t.Fatal(err)
	}
	if err := w.PutOnce(ctx, name, []byte(`{"v":2}`), until); !errors.Is(err, ErrExists) {
		t.Fatalf("second put of the same name: %v", err)
	}
	vs, err := c.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &w.Bucket, Prefix: &name})
	if err != nil || len(vs.Versions) != 1 {
		t.Fatalf("versions: %v %v", vs, err)
	}
	vid := vs.Versions[0].VersionId

	t.Run("deletion and retention shortening refused", func(t *testing.T) {
		_, err := c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &w.Bucket, Key: &name, VersionId: vid})
		t.Logf("delete version: %v", err)
		if err == nil {
			t.Fatal("COMPLIANCE-locked version deleted")
		}
		if _, err := c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &w.Bucket, Key: &name, VersionId: vid, BypassGovernanceRetention: aws.Bool(true)}); err == nil {
			t.Fatal("bypass-governance delete succeeded on COMPLIANCE")
		}
		soon := time.Now().Add(time.Minute)
		for _, m := range []types.ObjectLockRetentionMode{types.ObjectLockRetentionModeCompliance, types.ObjectLockRetentionModeGovernance} {
			if _, err := c.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{Bucket: &w.Bucket, Key: &name, VersionId: vid, BypassGovernanceRetention: aws.Bool(true),
				Retention: &types.ObjectLockRetention{Mode: m, RetainUntilDate: &soon}}); err == nil {
				t.Fatalf("retention shortened (%s)", m)
			}
		}
		if _, err := c.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: &w.Bucket,
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusSuspended}}); err == nil {
			t.Fatal("versioning suspended on a locked bucket")
		}
	})

	t.Run("a delete marker cannot hide the newest checkpoint", func(t *testing.T) {
		if _, err := c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &w.Bucket, Key: &name}); err != nil {
			t.Fatal(err) // allowed by S3: only adds a marker
		}
		if _, err := c.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &w.Bucket, Key: &name}); err == nil {
			t.Fatal("setup: marker should hide the object from plain reads")
		}
		got, body, err := w.First(ctx, "cp/")
		if err != nil || got != name || !bytes.Equal(body, []byte(`{"v":1}`)) {
			t.Fatalf("First = %q %q %v", got, body, err)
		}
	})

	t.Run("a bucket without Object Lock is refused", func(t *testing.T) {
		plain := newLockedBucket(t, c, false)
		if _, err := c.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: &plain.Bucket,
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled}}); err != nil {
			t.Fatal(err)
		}
		err := plain.PutOnce(ctx, "cp/x", []byte("{}"), until)
		t.Logf("unlocked bucket: %v", err)
		if err == nil {
			t.Fatal("PutOnce accepted a bucket without Object Lock")
		}
	})

	t.Run("checkpoints round-trip through the anchor", func(t *testing.T) {
		seed := make([]byte, 32)
		_, _ = rand.Read(seed)
		dev, _ := NewDevEd25519(seed)
		cp := Checkpoint{LedgerID: lid, Counter: 3, Seq: 0, Hash: make([]byte, 32), At: time.Now().UnixMicro()}
		cp.Sig, _ = dev.Sign(ctx, cp.signed())
		b, _ := json.Marshal(cp)
		if err := w.PutOnce(ctx, nameFor("ok/", 3), b, until); err != nil {
			t.Fatal(err)
		}
		a := &Anchor{WORM: w, Pub: dev.Public(), LedgerID: lid, Prefix: "ok/", Ledger: &fakeLedger{}, MaxAge: time.Minute, MaxSkew: time.Second, Refresh: time.Second}
		if got, err := a.Latest(ctx); err != nil || got.Counter != 3 {
			t.Fatalf("%+v %v", got, err)
		}
	})
}

// OpenBao 2.7.3 transit: a non-exportable ECDSA P-256 key; the signing token
// can sign and nothing else. Dev mode: the root token itself is all-powerful.
func TestBaoTransitSigner(t *testing.T) {
	ctx := context.Background()
	addr, root := os.Getenv("BLACKBOX_TEST_BAO_ADDR"), os.Getenv("BLACKBOX_TEST_BAO_TOKEN")
	if addr == "" || root == "" {
		t.Fatal("BLACKBOX_TEST_BAO_ADDR/_TOKEN not set (real OpenBao required; never skipped silently)")
	}
	call := func(tok, method, path, body string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, method, addr+"/v1/"+path, strings.NewReader(body))
		req.Header.Set("X-Vault-Token", tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	mount := "transit-" + randHex(4)
	if code, out := call(root, "POST", "sys/mounts/"+mount, `{"type":"transit"}`); code/100 != 2 {
		t.Fatalf("mount: %d %v", code, out)
	}
	if code, out := call(root, "POST", mount+"/keys/checkpoint", `{"type":"ecdsa-p256","exportable":false}`); code/100 != 2 {
		t.Fatalf("key: %d %v", code, out)
	}
	_, k := call(root, "GET", mount+"/keys/checkpoint", "")
	pemKey := k["data"].(map[string]any)["keys"].(map[string]any)["1"].(map[string]any)["public_key"].(string)
	pub, err := ParsePublicKeyPEM([]byte(pemKey)) // pinned out of band in production
	if err != nil {
		t.Fatal(err)
	}
	policy := `path "` + mount + `/sign/checkpoint" { capabilities = ["update"] }`
	pj, _ := json.Marshal(map[string]string{"policy": policy})
	if code, out := call(root, "PUT", "sys/policies/acl/cp-signer-"+mount, string(pj)); code/100 != 2 {
		t.Fatalf("policy: %d %v", code, out)
	}
	_, tk := call(root, "POST", "auth/token/create", `{"policies":["cp-signer-`+mount+`"],"no_default_policy":true,"ttl":"10m"}`)
	signerTok := tk["auth"].(map[string]any)["client_token"].(string)

	s := BaoTransit{Addr: addr, Token: signerTok, Key: "checkpoint", Mount: mount}
	msg := []byte("blackbox.ledger.checkpoint.v1|test")
	sig, err := s.Sign(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(pub, msg, sig) {
		t.Fatal("transit signature does not verify with the pinned public key")
	}
	if Verify(pub, append(msg, 'x'), sig) {
		t.Fatal("signature verifies over a different message")
	}
	for _, p := range []string{mount + "/export/signing-key/checkpoint", mount + "/keys/checkpoint"} {
		if code, _ := call(signerTok, "GET", p, ""); code != http.StatusForbidden {
			t.Errorf("signer token GET %s: %d, want 403", p, code)
		}
	}
	if code, _ := call(signerTok, "POST", mount+"/keys/checkpoint/config", `{"exportable":true}`); code != http.StatusForbidden {
		t.Errorf("signer token could reconfigure the key: %d", code)
	}
	if code, out := call(root, "GET", mount+"/export/signing-key/checkpoint", ""); code/100 == 2 {
		t.Errorf("non-exportable key exported: %v", out)
	}
	t.Log("transit ecdsa-p256 signature verified with pinned key; signer token cannot read/export/reconfigure the key")
}
