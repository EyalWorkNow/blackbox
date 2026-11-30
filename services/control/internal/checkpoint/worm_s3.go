package checkpoint

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

// S3 is WORM on S3 Object Lock in COMPLIANCE mode. The bucket must have been
// created with Object Lock enabled (which forces versioning on).
//
// Tested against RustFS 1.0.6 locally (local simulation only). AWS S3 speaks
// the same API but is UNTESTED here: no account was used. In production the
// bucket lives in an account the DB/ledger operators cannot administer, and
// their credentials (if any) carry no s3:Delete*/s3:PutObjectRetention/
// s3:BypassGovernanceRetention/s3:PutBucket* rights.
type S3 struct {
	Client *s3.Client
	Bucket string
}

// PutOnce writes with If-None-Match: * and COMPLIANCE retention, then reads
// the lock back: a store that silently ignores the lock headers is refused.
func (s S3) PutOnce(ctx context.Context, name string, body []byte, retainUntil time.Time) error {
	retainUntil = retainUntil.UTC().Truncate(time.Second).Add(time.Second)
	out, err := s.Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &s.Bucket, Key: &name, Body: bytes.NewReader(body), IfNoneMatch: aws.String("*"),
		ContentType: aws.String("application/json"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		ObjectLockMode: types.ObjectLockModeCompliance, ObjectLockRetainUntilDate: &retainUntil,
	})
	var ae smithy.APIError
	if errors.As(err, &ae) && ae.ErrorCode() == "PreconditionFailed" {
		return fmt.Errorf("%w: %s", ErrExists, name)
	}
	if err != nil {
		return err
	}
	h, err := s.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.Bucket, Key: &name, VersionId: out.VersionId})
	if err != nil {
		return err
	}
	if h.ObjectLockMode != types.ObjectLockModeCompliance || h.ObjectLockRetainUntilDate == nil || h.ObjectLockRetainUntilDate.Before(retainUntil.Add(-time.Second)) {
		return fmt.Errorf("worm: %s stored without COMPLIANCE retention (mode %q) — bucket has no Object Lock", name, h.ObjectLockMode)
	}
	return nil
}

// First lists object VERSIONS, so a delete marker cannot hide a checkpoint.
// More than one version under the newest name is refused (fail closed).
func (s S3) First(ctx context.Context, prefix string) (string, []byte, error) {
	p := s3.NewListObjectVersionsPaginator(s.Client, &s3.ListObjectVersionsInput{Bucket: &s.Bucket, Prefix: &prefix, MaxKeys: aws.Int32(8)})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return "", nil, err
		}
		if len(page.Versions) == 0 {
			continue
		}
		v := page.Versions[0]
		name := aws.ToString(v.Key)
		for _, o := range page.Versions[1:] {
			if aws.ToString(o.Key) == name {
				return "", nil, fmt.Errorf("%w: several versions of %s", ErrInvalid, name)
			}
		}
		g, err := s.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &s.Bucket, Key: v.Key, VersionId: v.VersionId})
		if err != nil {
			return "", nil, err
		}
		defer g.Body.Close()
		body, err := io.ReadAll(io.LimitReader(g.Body, 64<<10))
		return name, body, err
	}
	return "", nil, ErrNotFound
}
