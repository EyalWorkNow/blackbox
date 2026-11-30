// Package storage is the object-store side of the lifecycle (DATA-04).
package storage

import (
	"context"
	"errors"
	"fmt"
	"io"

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

// DeleteAllVersions removes every stored version and delete marker of key
// (unversioned objects are listed as version "null"). Absent key = success.
// Never issues a version-less DELETE, which would add a delete marker.
// ponytail: one key per call; batch DeleteObjects when purge volume needs it.
// Multipart uploads are aborted by STORAGE-01's upload lifecycle, not here.
func (s S3) DeleteAllVersions(ctx context.Context, key string) error {
	ids, err := s.versions(ctx, key)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.Client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &s.Bucket, Key: id.Key, VersionId: id.VersionId}); err != nil {
			return err
		}
	}
	left, err := s.versions(ctx, key)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("object %s: %d versions/markers still stored after delete", key, len(left))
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

// versions lists every version and delete marker whose key is exactly key (all pages).
func (s S3) versions(ctx context.Context, key string) (ids []types.ObjectIdentifier, err error) {
	p := s3.NewListObjectVersionsPaginator(s.Client, &s3.ListObjectVersionsInput{Bucket: &s.Bucket, Prefix: &key})
	for p.HasMorePages() {
		page, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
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
	}
	return ids, nil
}

// Objects stores and serves opaque objects (protected-upload ciphertext) in one
// bucket. Keys are chosen by the caller (tenant-namespaced).
type Objects struct {
	Client *s3.Client
	Bucket string
}

// Put stores size bytes from body under key (overwrites an unpublished upload).
func (o Objects) Put(ctx context.Context, key string, body io.Reader, size int64, contentType string) error {
	_, err := o.Client.PutObject(ctx, &s3.PutObjectInput{Bucket: &o.Bucket, Key: &key, Body: body, ContentLength: aws.Int64(size),
		ContentType: aws.String(contentType)})
	return err
}

// Get opens the object for reading; the caller closes it.
func (o Objects) Get(ctx context.Context, key string) (io.ReadCloser, int64, error) {
	out, err := o.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &o.Bucket, Key: &key})
	if err != nil {
		return nil, 0, err
	}
	return out.Body, aws.ToInt64(out.ContentLength), nil
}

// Delete removes every version of key (absent key = success).
func (o Objects) Delete(ctx context.Context, key string) error {
	return S3{Client: o.Client, Bucket: o.Bucket}.DeleteAllVersions(ctx, key)
}
