// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type multipartFailOnceWriteMetadataDisk struct {
	types.StorageAPI
	fail atomic.Bool
}

func (d *multipartFailOnceWriteMetadataDisk) WriteMetadata(ctx context.Context, volume, path string, fi types.FileInfo) error {
	if d.fail.CompareAndSwap(true, false) {
		return types.ErrDiskNotFound
	}
	return d.StorageAPI.WriteMetadata(ctx, volume, path, fi)
}

func multipartReplacementErasure(t *testing.T, obj types.ObjectLayer) *ErasureObjects {
	t.Helper()
	pools, ok := obj.(*ErasureServerPools)
	if !ok || len(pools.ServerPools) != 1 || len(pools.ServerPools[0].Sets) != 1 {
		t.Fatalf("unexpected test topology %T", obj)
	}
	return pools.ServerPools[0].Sets[0]
}

func readMultipartGenerationXL(t *testing.T, er *ErasureObjects, bucket, object, uploadID string) []byte {
	t.Helper()
	ctx := context.Background()
	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)
	metadata, errs := ReadAllFileInfo(ctx, er.getDisks(), types.OpenStorMetaMultipartBucket, uploadIDPath, "", true)
	readQuorum, _, err := er.rt.ObjectQuorumFromMeta(ctx, metadata, errs, er.defaultParityCount)
	if err != nil {
		t.Fatal(err)
	}
	if reduced := types.ReduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs(), readQuorum); reduced != nil {
		t.Fatal(reduced)
	}
	onlineDisks, modTime, dataDir := ListOnlineDisks(er.getDisks(), metadata, errs)
	fi, err := PickValidFileInfo(ctx, metadata, modTime, dataDir, readQuorum)
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	for _, part := range fi.Parts {
		size += part.Size
	}
	fi.Size = size
	var decoded bytes.Buffer
	if err := er.getObjectWithFileInfo(ctx, types.OpenStorMetaMultipartBucket, uploadIDPath, 0, size, &decoded, fi, metadata, onlineDisks); err != nil {
		t.Fatal(err)
	}
	return decoded.Bytes()
}

func TestMultipartIdentityXLReplacementFailureAtomicity(t *testing.T) {
	for _, tc := range []struct {
		name        string
		injectFault bool
	}{
		{name: "successful-new-generation"},
		{name: "failed-replacement-restores-old-generation", injectFault: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
			defer obj.Shutdown(context.Background())
			er := multipartReplacementErasure(t, obj)
			const bucket = "multipart-replacement"
			const object = "object"
			ctx := context.Background()
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			initiation, err := obj.NewMultipartUpload(ctx, bucket, object, multipartIdentityXLOptions(t, multipartIdentityXLCase{
				algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT,
			}, types.NullVersionID, time.Now().UTC()))
			if err != nil {
				t.Fatal(err)
			}
			oldPayload := []byte("old-generation-bytes")
			oldPart, err := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 1, multipartIdentityXLReader(t, 1, checksum.CRC64NVME, oldPayload, nil, int64(len(oldPayload))), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}

			if tc.injectFault {
				originalDisks := er.getDisks()
				wrapped := append([]types.StorageAPI(nil), originalDisks...)
				for i, disk := range originalDisks {
					fault := &multipartFailOnceWriteMetadataDisk{StorageAPI: disk}
					fault.fail.Store(true)
					wrapped[i] = fault
				}
				er.DisksFn = func() []types.StorageAPI { return wrapped }
				defer func() { er.DisksFn = func() []types.StorageAPI { return originalDisks } }()
			}

			newPayload := []byte("new-generation-bytes-with-a-different-length")
			newPart, replaceErr := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 1, multipartIdentityXLReader(t, 1, checksum.CRC64NVME, newPayload, nil, int64(len(newPayload))), types.ObjectOptions{})
			if tc.injectFault && replaceErr == nil {
				t.Fatal("replacement unexpectedly succeeded despite injected metadata write failure")
			}
			if !tc.injectFault && replaceErr != nil {
				t.Fatal(replaceErr)
			}

			wantPayload := newPayload
			wantPart := newPart
			if tc.injectFault {
				wantPayload = oldPayload
				wantPart = oldPart
			}
			listed, err := obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, 0, 10, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(listed.Parts) != 1 || listed.Parts[0].ETag != wantPart.ETag || listed.Parts[0].Checksum != wantPart.Checksum {
				t.Fatalf("fresh part metadata = %+v, want ETag %q checksum %q", listed.Parts, wantPart.ETag, wantPart.Checksum)
			}
			if got := readMultipartGenerationXL(t, er, bucket, object, initiation.UploadID); !bytes.Equal(got, wantPayload) {
				t.Fatalf("fresh part bytes = %q, want %q", got, wantPayload)
			}

			if tc.injectFault {
				if _, badCompletionErr := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, []types.CompletePart{
					multipartIdentityXLCompletePart(newPart, checksum.CRC64NVME),
				}, types.ObjectOptions{VersionSuspended: true}); badCompletionErr == nil {
					t.Fatal("failed replacement committed the rejected new generation")
				}
				if _, statErr := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, object)) {
					t.Fatalf("rejected replacement completion created an object: %v", statErr)
				}
			}

			if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, []types.CompletePart{
				multipartIdentityXLCompletePart(wantPart, checksum.CRC64NVME),
			}, types.ObjectOptions{VersionSuspended: true}); err != nil {
				t.Fatalf("completion of the consistent generation failed: %v", err)
			}
			var decoded bytes.Buffer
			if err := er.getObject(ctx, bucket, object, 0, -1, &decoded, types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decoded.Bytes(), wantPayload) {
				t.Fatalf("completed bytes = %q, want %q", decoded.Bytes(), wantPayload)
			}
		})
	}
}
