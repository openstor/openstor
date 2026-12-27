// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func newFSObjectLockFixture(t *testing.T) (*FSObjects, string) {
	t.Helper()
	disk := t.TempDir()
	obj := initFSObjects(disk, t)
	fs := obj.(*FSObjects)
	const bucket = "lock-precondition"
	if err := fs.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.PutObject(context.Background(), bucket, "object", mustGetPutObjReader(t, strings.NewReader("original-body"), int64(len("original-body")), "", ""), types.ObjectOptions{
		UserDefined: map[string]string{"content-type": "text/plain"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.PutObjectMetadata(context.Background(), bucket, "object", types.ObjectOptions{
		UserDefined: map[string]string{
			"x-amz-object-lock-mode":              string(lock.RetCompliance),
			"x-amz-object-lock-retain-until-date": time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second).Format(time.RFC3339),
		},
	}); err != nil {
		t.Fatal(err)
	}
	return fs, bucket
}

func fsProtectedPrecondition(entered chan struct{}, release <-chan struct{}) types.MutationPreconditionFn {
	var once sync.Once
	return func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
		if entered != nil {
			once.Do(func() { close(entered) })
		}
		if release != nil {
			<-release
		}
		current, err := get(ctx, bucket, object, types.ObjectOptions{NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended})
		if err != nil {
			return err
		}
		if lock.GetObjectRetentionMeta(current.UserDefined).Mode == lock.RetCompliance {
			return lock.ErrObjectLocked
		}
		return nil
	}
}

func assertFSProtectedObject(t *testing.T, fs *FSObjects, bucket, key string) {
	t.Helper()
	gr, err := fs.GetObjectNInfo(context.Background(), bucket, key, nil, nil, types.NoLock, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "original-body" {
		t.Fatalf("protected body = %q, want original-body", body)
	}
	info, err := fs.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if lock.GetObjectRetentionMeta(info.UserDefined).Mode != lock.RetCompliance {
		t.Fatalf("compliance metadata lost: %#v", info.UserDefined)
	}
}

func TestFSPutObjectMutationPreconditionRunsUnderLock(t *testing.T) {
	fs, bucket := newFSObjectLockFixture(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := fs.PutObject(context.Background(), bucket, "object", mustGetPutObjReader(t, strings.NewReader("overwrite-body"), int64(len("overwrite-body")), "", ""), types.ObjectOptions{
			MutationPrecondition: fsProtectedPrecondition(entered, release),
		})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("put precondition did not run")
	}
	// The metadata transaction lock must be held while the precondition runs.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, metaErr := fs.PutObjectMetadata(ctx, bucket, "object", types.ObjectOptions{UserDefined: map[string]string{"x-amz-meta-concurrent": "blocked"}})
	cancel()
	if metaErr == nil {
		t.Fatal("metadata update acquired object lock while put precondition was running")
	}
	close(release)
	if err := <-done; !errors.Is(err, lock.ErrObjectLocked) {
		t.Fatalf("put precondition error = %v, want ErrObjectLocked", err)
	}
	assertFSProtectedObject(t, fs, bucket, "object")
}

func TestFSDeleteMutationPreconditionUnderLockAndBulk(t *testing.T) {
	fs, bucket := newFSObjectLockFixture(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := fs.DeleteObject(context.Background(), bucket, "object", types.ObjectOptions{
			MutationPrecondition: fsProtectedPrecondition(entered, release),
		})
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("delete precondition did not run")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	_, metaErr := fs.PutObjectMetadata(ctx, bucket, "object", types.ObjectOptions{UserDefined: map[string]string{"x-amz-meta-concurrent": "blocked"}})
	cancel()
	if metaErr == nil {
		t.Fatal("metadata update acquired object lock while delete precondition was running")
	}
	close(release)
	if err := <-done; !errors.Is(err, lock.ErrObjectLocked) {
		t.Fatalf("delete precondition error = %v, want ErrObjectLocked", err)
	}
	assertFSProtectedObject(t, fs, bucket, "object")

	if _, err := fs.PutObject(context.Background(), bucket, "other", mustGetPutObjReader(t, strings.NewReader("other-body"), int64(len("other-body")), "", ""), types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	_, errs := fs.DeleteObjects(context.Background(), bucket, []types.ObjectToDelete{{ObjectName: "object"}, {ObjectName: "other"}}, types.ObjectOptions{
		MutationPrecondition: fsProtectedPrecondition(nil, nil),
	})
	if len(errs) != 2 || !errors.Is(errs[0], lock.ErrObjectLocked) || errs[1] != nil {
		t.Fatalf("bulk delete precondition errors = %v, want [ErrObjectLocked nil]", errs)
	}
	assertFSProtectedObject(t, fs, bucket, "object")
	if _, err := fs.GetObjectInfo(context.Background(), bucket, "other", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
		t.Fatalf("unprotected bulk entry remains: %v", err)
	}
}

func TestFSCopyCompleteAndMetadataMutationPreconditions(t *testing.T) {
	fs, bucket := newFSObjectLockFixture(t)
	ctx := context.Background()
	sourceReader := mustGetPutObjReader(t, strings.NewReader("source-body"), int64(len("source-body")), "", "")
	if _, err := fs.PutObject(ctx, bucket, "source", sourceReader, types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	preconditionErr := types.MutationPreconditionFn(func(context.Context, string, string, types.ObjectOptions, types.GetObjectInfoFn) error {
		return lock.ErrObjectLocked
	})
	if _, err := fs.CopyObject(ctx, bucket, "source", bucket, "object",
		types.ObjectInfo{Name: "source", Size: int64(len("source-body")), UserDefined: map[string]string{"content-type": "text/plain"}, PutObjReader: mustGetPutObjReader(t, strings.NewReader("source-body"), int64(len("source-body")), "", "")},
		types.ObjectOptions{}, types.ObjectOptions{MutationPrecondition: preconditionErr}); !errors.Is(err, lock.ErrObjectLocked) {
		t.Fatalf("copy precondition error = %v, want ErrObjectLocked", err)
	}
	assertFSProtectedObject(t, fs, bucket, "object")

	fsDone, uploadBucket, object, uploadID, _ := newFSFinalizationUpload(t)
	_ = fsDone
	partBody := []byte("multipart-body")
	hash := checksum.CRC64NVME.New()
	_, _ = hash.Write(partBody)
	rawDigest := append([]byte(nil), hash.Sum(nil)...)
	partReader := finalizedFSPartReader(t, partBody, func(metadata map[string]string) error {
		state, err := checksum.DecodePartState(metadata[checksum.PartStateMetadataKey])
		if err != nil {
			return err
		}
		state.Parts = []checksum.PartChecksum{{Number: 1, Size: int64(len(partBody)), Digest: rawDigest}}
		encoded, err := checksum.EncodePartState(state)
		if err != nil {
			return err
		}
		metadata[checksum.PartStateMetadataKey] = encoded
		return nil
	})
	part, err := fsDone.PutObjectPart(ctx, uploadBucket, object, uploadID, 1, partReader, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fsDone.CompleteMultipartUpload(ctx, uploadBucket, object, uploadID, []types.CompletePart{{
		PartNumber: part.PartNumber, ETag: part.ETag, ChecksumCRC64NVME: base64.StdEncoding.EncodeToString(rawDigest),
	}}, types.ObjectOptions{MutationPrecondition: preconditionErr}); !errors.Is(err, lock.ErrObjectLocked) {
		t.Fatalf("complete precondition error = %v, want ErrObjectLocked", err)
	}

	if _, err := fs.PutObjectMetadata(ctx, bucket, "object", types.ObjectOptions{
		UserDefined:          map[string]string{"x-amz-meta-change": "blocked"},
		MutationPrecondition: preconditionErr,
	}); !errors.Is(err, lock.ErrObjectLocked) {
		t.Fatalf("metadata precondition error = %v, want ErrObjectLocked", err)
	}
	assertFSProtectedObject(t, fs, bucket, "object")
}
