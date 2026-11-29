// Package storage is the object-store side of the lifecycle (DATA-04).
package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

// S3 deletes objects from one bucket. Works on versioned and unversioned
// buckets: on a versioned bucket a plain DeleteObject only adds a delete
// marker and the data stays recoverable, so every version and every delete
// marker of the key is removed explicitly.
type S3 struct {
	Client *s3.Client
	Bucket string
}

// DeleteAllVersions removes every stored version of key. Absent key = success.
// ponytail: one key per call; batch DeleteObjects when purge volume needs it.
func (s S3) DeleteAllVersions(ctx context.Context, key string) error {
	listed := false
	p := s3.NewListObjectVersionsPaginator(s.Client, &s3.ListObjectVersionsInput{Bucket: &s.Bucket, Prefix: &key})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return err
		}
		var ids []types.ObjectIdentifier
		for _, v := range page.Versions {
			if aws.ToString(v.Key) == key {
				ids = append(ids, types.ObjectIdentifier{Key: v.Key, VersionId: v.VersionId})
			}
		}
		for _, m := range page.DeleteMarkers {
			if aws.ToString(m.Key) == key {
				ids = append(ids, types.ObjectIdentifier{Key: m.Key, VersionId: m.VersionId})
			}
		}
		listed = listed || len(ids) > 0
		for _, id := range ids {
			if _, err := s.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.Bucket, Key: id.Key, VersionId: id.VersionId}); err != nil {
				return err
			}
		}
	}
	if !listed { // store that does not list unversioned objects as versions: plain delete (idempotent)
		if _, err := s.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.Bucket, Key: &key}); err != nil {
			return err
		}
	}
	return s.verifyGone(ctx, key)
}

func (s S3) verifyGone(ctx context.Context, key string) error {
	out, err := s.Client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &s.Bucket, Prefix: &key})
	if err != nil {
		return err
	}
	for _, v := range out.Versions {
		if aws.ToString(v.Key) == key {
			return fmt.Errorf("object %s: version %s still stored after delete", key, aws.ToString(v.VersionId))
		}
	}
	_, err = s.Client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &s.Bucket, Key: &key})
	var nf *types.NotFound
	if err == nil {
		return fmt.Errorf("object %s still readable after delete", key)
	}
	if errors.As(err, &nf) {
		return nil
	}
	return err
}
