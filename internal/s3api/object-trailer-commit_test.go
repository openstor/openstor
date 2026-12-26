/*
 * OpenStor Cloud Storage, (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package s3api

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
)

var errTrailerCommitValidation = errors.New("trailer validation failed")

type trailerCommitReader struct {
	data []byte
	err  error
}

func (r *trailerCommitReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	if r.err != nil {
		return 0, r.err
	}
	return 0, io.EOF
}

func newTrailerCommitReader(t TestErrHandler, payload []byte, terminalErr error) *types.PutObjReader {
	t.Helper()
	size := int64(len(payload))
	raw, err := hash.NewReader(&trailerCommitReader{data: append([]byte(nil), payload...), err: terminalErr}, size, "", "", size)
	if err != nil {
		t.Fatal(err)
	}
	return types.NewPutObjReader(raw)
}

func assertTrailerObjectAbsent(t TestErrHandler, obj types.ObjectLayer, bucket, key string) {
	t.Helper()
	_, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{NoLock: true})
	if err == nil || (!types.IsErrObjectNotFound(err) && !errors.Is(err, types.ErrFileNotFound)) {
		t.Errorf("object %q exists after rejected commit: %v", key, err)
	}
}

func TestTrailerCommitFinalizeMetadata(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, t TestErrHandler) {
		ctx := context.Background()
		bucket := "trailer-commit"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		tt := t.(*testing.T)

		tt.Run("success before rename "+instance, func(t *testing.T) {
			key := "validated"
			reader := newTrailerCommitReader(t, []byte("abc"), nil)
			calls := 0
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				calls++
				metadata["computed"] = "verified"
				return nil
			}
			if _, err := obj.PutObject(ctx, bucket, key, reader, types.ObjectOptions{UserDefined: map[string]string{"existing": "kept"}}); err != nil {
				t.Fatalf("PutObject: %v", err)
			}
			if calls != 1 {
				t.Fatalf("finalizer calls = %d, want 1", calls)
			}
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if info.UserDefined["computed"] != "verified" || info.UserDefined["existing"] != "kept" {
				t.Fatalf("committed metadata = %v", info.UserDefined)
			}
		})

		tt.Run("stream failure has no computed metadata "+instance, func(t *testing.T) {
			key := "rejected"
			reader := newTrailerCommitReader(t, []byte("abc"), errTrailerCommitValidation)
			calls := 0
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				calls++
				metadata["computed"] = "must-not-commit"
				return nil
			}
			userDefined := map[string]string{}
			if _, err := obj.PutObject(ctx, bucket, key, reader, types.ObjectOptions{UserDefined: userDefined}); !errors.Is(err, errTrailerCommitValidation) {
				t.Fatalf("PutObject error = %v, want %v", err, errTrailerCommitValidation)
			}
			if calls != 0 {
				t.Fatalf("finalizer called %d times after stream failure", calls)
			}
			if _, ok := userDefined["computed"]; ok {
				t.Fatalf("computed metadata added after failed validation: %v", userDefined)
			}
			assertTrailerObjectAbsent(t, obj, bucket, key)
		})

		tt.Run("finalizer failure prevents rename "+instance, func(t *testing.T) {
			key := "finalizer-rejected"
			reader := newTrailerCommitReader(t, []byte("abc"), nil)
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				metadata["computed"] = "not-durable"
				return errTrailerCommitValidation
			}
			if _, err := obj.PutObject(ctx, bucket, key, reader, types.ObjectOptions{UserDefined: map[string]string{}}); !errors.Is(err, errTrailerCommitValidation) {
				t.Fatalf("PutObject error = %v, want %v", err, errTrailerCommitValidation)
			}
			assertTrailerObjectAbsent(t, obj, bucket, key)
		})
	})
}

func TestTrailerMultipartFinalizeMetadata(t *testing.T) {
	ExecObjectLayerTestWithDirs(t, func(obj types.ObjectLayer, instance string, _ []string, t TestErrHandler) {
		ctx := context.Background()
		bucket := "trailer-multipart"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		tt := t.(*testing.T)

		newUpload := func(t *testing.T, key string) string {
			t.Helper()
			uploadID, err := obj.NewMultipartUpload(ctx, bucket, key, types.ObjectOptions{
				UserDefined: map[string]string{"existing": "kept"},
			})
			if err != nil {
				t.Fatalf("NewMultipartUpload: %v", err)
			}
			return uploadID.UploadID
		}
		listParts := func(t *testing.T, key, uploadID string) []types.PartInfo {
			t.Helper()
			parts, err := obj.ListObjectParts(ctx, bucket, key, uploadID, 0, types.MaxPartsList, types.ObjectOptions{})
			if err != nil {
				t.Fatalf("ListObjectParts: %v", err)
			}
			return parts.Parts
		}
		assertNoPart := func(t *testing.T, key, uploadID string) {
			t.Helper()
			if parts := listParts(t, key, uploadID); len(parts) != 0 {
				t.Fatalf("rejected part was committed: %+v", parts)
			}
		}

		tt.Run("success before rename "+instance, func(t *testing.T) {
			key := "multipart-validated"
			uploadID := newUpload(t, key)
			reader := newTrailerCommitReader(t, []byte("abc"), nil)
			calls := 0
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				calls++
				if metadata["existing"] != "kept" {
					t.Errorf("multipart metadata before finalize = %v", metadata)
				}
				metadata["computed"] = "verified"
				return nil
			}
			if _, err := obj.PutObjectPart(ctx, bucket, key, uploadID, 1, reader, types.ObjectOptions{}); err != nil {
				t.Fatalf("PutObjectPart: %v", err)
			}
			if calls != 1 {
				t.Fatalf("finalizer calls = %d, want 1", calls)
			}
			parts := listParts(t, key, uploadID)
			if len(parts) != 1 || parts[0].PartNumber != 1 || parts[0].Size != 3 {
				t.Fatalf("committed parts = %+v", parts)
			}
			info, err := obj.GetMultipartInfo(ctx, bucket, key, uploadID, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if info.UserDefined["computed"] != "verified" || info.UserDefined["existing"] != "kept" {
				t.Fatalf("multipart metadata after rename = %v", info.UserDefined)
			}
		})

		tt.Run("terminal stream error prevents part commit "+instance, func(t *testing.T) {
			key := "multipart-stream-rejected"
			uploadID := newUpload(t, key)
			reader := newTrailerCommitReader(t, []byte("abc"), errTrailerCommitValidation)
			calls := 0
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				calls++
				metadata["computed"] = "must-not-commit"
				return nil
			}
			if _, err := obj.PutObjectPart(ctx, bucket, key, uploadID, 1, reader, types.ObjectOptions{}); !errors.Is(err, errTrailerCommitValidation) {
				t.Fatalf("PutObjectPart error = %v, want %v", err, errTrailerCommitValidation)
			}
			if calls != 0 {
				t.Fatalf("finalizer called %d times after stream failure", calls)
			}
			assertNoPart(t, key, uploadID)
		})

		tt.Run("finalizer error prevents part commit "+instance, func(t *testing.T) {
			key := "multipart-finalizer-rejected"
			uploadID := newUpload(t, key)
			reader := newTrailerCommitReader(t, []byte("abc"), nil)
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				metadata["computed"] = "must-not-commit"
				return errTrailerCommitValidation
			}
			if _, err := obj.PutObjectPart(ctx, bucket, key, uploadID, 1, reader, types.ObjectOptions{}); !errors.Is(err, errTrailerCommitValidation) {
				t.Fatalf("PutObjectPart error = %v, want %v", err, errTrailerCommitValidation)
			}
			assertNoPart(t, key, uploadID)
			info, err := obj.GetMultipartInfo(ctx, bucket, key, uploadID, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := info.UserDefined["computed"]; ok {
				t.Fatalf("failed finalizer metadata became durable: %v", info.UserDefined)
			}
		})

		tt.Run("empty part drains and finalizes "+instance, func(t *testing.T) {
			key := "multipart-empty"
			uploadID := newUpload(t, key)
			reader := newTrailerCommitReader(t, nil, nil)
			calls := 0
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				calls++
				metadata["computed"] = "empty-verified"
				return nil
			}
			if _, err := obj.PutObjectPart(ctx, bucket, key, uploadID, 1, reader, types.ObjectOptions{}); err != nil {
				t.Fatalf("PutObjectPart: %v", err)
			}
			if calls != 1 {
				t.Fatalf("finalizer calls = %d, want 1", calls)
			}
			parts := listParts(t, key, uploadID)
			if len(parts) != 1 || parts[0].Size != 0 {
				t.Fatalf("committed empty parts = %+v", parts)
			}
			info, err := obj.GetMultipartInfo(ctx, bucket, key, uploadID, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if info.UserDefined["computed"] != "empty-verified" {
				t.Fatalf("empty-part metadata = %v", info.UserDefined)
			}
		})

		tt.Run("finalized metadata survives reread and completion "+instance, func(t *testing.T) {
			key := "multipart-persisted-metadata"
			uploadID := newUpload(t, key)
			reader := mustGetMultipartPutObjReader(t, 1, &trailerCommitReader{data: []byte("abc")}, 3, "", "", func(metadata map[string]string) error {
				metadata["computed"] = "verified"
				return nil
			})
			part, err := obj.PutObjectPart(ctx, bucket, key, uploadID, 1, reader, types.ObjectOptions{})
			if err != nil {
				t.Fatalf("PutObjectPart: %v", err)
			}
			uploadInfo, err := obj.GetMultipartInfo(ctx, bucket, key, uploadID, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if uploadInfo.UserDefined["computed"] != "verified" || uploadInfo.UserDefined["existing"] != "kept" {
				t.Fatalf("metadata lost by post-rename refresh: %v", uploadInfo.UserDefined)
			}
			if _, err = obj.CompleteMultipartUpload(ctx, bucket, key, uploadID, []types.CompletePart{
				{PartNumber: part.PartNumber, ETag: part.ETag, ChecksumCRC64NVME: part.Checksum},
			}, types.ObjectOptions{}); err != nil {
				t.Fatalf("CompleteMultipartUpload: %v", err)
			}
			objectInfo, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if objectInfo.UserDefined["computed"] != "verified" || objectInfo.UserDefined["existing"] != "kept" {
				t.Fatalf("completed object metadata = %v", objectInfo.UserDefined)
			}
		})
	})
}

func TestTrailerEmptyObjectFinalize(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, t TestErrHandler) {
		ctx := context.Background()
		bucket := "trailer-empty"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		tt := t.(*testing.T)

		for _, key := range []string{"empty-object", "empty-directory/"} {
			validKey := "valid-" + key
			invalidKey := "invalid-" + key
			tt.Run("valid "+key+" "+instance, func(t *testing.T) {
				reader := newTrailerCommitReader(t, nil, nil)
				calls := 0
				reader.FinalizeMetadata = func(metadata map[string]string) error {
					calls++
					metadata["computed"] = "empty-verified"
					return nil
				}
				info, err := obj.PutObject(ctx, bucket, validKey, reader, types.ObjectOptions{UserDefined: map[string]string{}})
				if err != nil {
					t.Fatalf("PutObject: %v", err)
				}
				if calls != 1 || info.UserDefined["computed"] != "empty-verified" {
					t.Fatalf("finalizer calls = %d, returned metadata = %v", calls, info.UserDefined)
				}
			})

			tt.Run("invalid "+key+" "+instance, func(t *testing.T) {
				reader := newTrailerCommitReader(t, nil, errTrailerCommitValidation)
				calls := 0
				reader.FinalizeMetadata = func(metadata map[string]string) error {
					calls++
					metadata["computed"] = "must-not-commit"
					return nil
				}
				if _, err := obj.PutObject(ctx, bucket, invalidKey, reader, types.ObjectOptions{UserDefined: map[string]string{}}); !errors.Is(err, errTrailerCommitValidation) {
					t.Fatalf("PutObject error = %v, want %v", err, errTrailerCommitValidation)
				}
				if calls != 0 {
					t.Fatalf("finalizer called %d times after empty-stream failure", calls)
				}
				assertTrailerObjectAbsent(t, obj, bucket, invalidKey)
			})
		}
	})
}
