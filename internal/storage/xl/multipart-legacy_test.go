// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func stripMultipartLegacyXL(t *testing.T, obj types.ObjectLayer, bucket, object, uploadID string) {
	t.Helper()
	pools := obj.(*ErasureServerPools)
	er := pools.ServerPools[0].Sets[0]
	ctx := context.Background()
	uploadIDPath := er.getUploadIDDir(bucket, object, uploadID)
	disks := er.getDisks()
	metadata, errs := ReadAllFileInfo(ctx, disks, types.OpenStorMetaMultipartBucket, uploadIDPath, "", false)
	_, writeQuorum, err := er.rt.ObjectQuorumFromMeta(ctx, metadata, errs, er.defaultParityCount)
	if err != nil {
		t.Fatal(err)
	}
	for i := range metadata {
		metadata[i].Metadata = types.CloneMSS(metadata[i].Metadata)
		delete(metadata[i].Metadata, checksum.PartStateMetadataKey)
		delete(metadata[i].Metadata, checksum.UploadIdentityMetadataKey)
		delete(metadata[i].Metadata, checksum.ChecksumMetadataKey)
	}
	if _, err := WriteUniqueFileInfo(ctx, disks, types.OpenStorMetaMultipartBucket, uploadIDPath, metadata, writeQuorum); err != nil {
		t.Fatal(err)
	}
}

func multipartLegacyXLReader(t *testing.T, payload []byte, persistUnverifiableDigest bool) *types.PutObjReader {
	t.Helper()
	raw, err := hashpkg.NewReader(bytes.NewReader(payload), int64(len(payload)), types.MD5Hash(payload), "", int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	reader := types.NewPutObjReader(raw)
	reader.FinalizeMetadata = func(metadata map[string]string) error {
		if !persistUnverifiableDigest {
			return nil
		}
		h := checksum.CRC64NVME.New()
		_, _ = h.Write(payload)
		encoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
			Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
			Digest: base64.StdEncoding.EncodeToString(h.Sum(nil)),
		})
		if err == nil {
			metadata[checksum.ChecksumMetadataKey] = encoded
		}
		return err
	}
	return reader
}

func TestMultipartIdentityLegacyResumedChecksumSafetyXL(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		oldPart                   bool
		persistUnverifiableDigest bool
	}{
		{name: "old-and-new-parts-checksum-free", oldPart: true},
		{name: "single-part-checksum-free"},
		{name: "old-and-new-parts-unverifiable-digest", oldPart: true, persistUnverifiableDigest: true},
		{name: "single-part-unverifiable-digest", persistUnverifiableDigest: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
			defer obj.Shutdown(context.Background())
			const bucket = "multipart-legacy"
			ctx := context.Background()
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			initiation, err := obj.NewMultipartUpload(ctx, bucket, "object", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			stripMultipartLegacyXL(t, obj, bucket, "object", initiation.UploadID)
			var completed []types.CompletePart
			newPartNumber := 1
			if tc.oldPart {
				oldPayload := bytes.Repeat([]byte("o"), 5*1024*1024)
				oldPart, err := obj.PutObjectPart(ctx, bucket, "object", initiation.UploadID, 1, multipartLegacyXLReader(t, oldPayload, false), types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				completed = append(completed, types.CompletePart{PartNumber: 1, ETag: oldPart.ETag})
				newPartNumber = 2
			}
			newPayload := []byte("legacy-new-part")
			newPart, err := obj.PutObjectPart(ctx, bucket, "object", initiation.UploadID, newPartNumber, multipartLegacyXLReader(t, newPayload, tc.persistUnverifiableDigest), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			completed = append(completed, types.CompletePart{PartNumber: newPartNumber, ETag: newPart.ETag})

			upload, err := obj.GetMultipartInfo(ctx, bucket, "object", initiation.UploadID, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if upload.UserDefined[checksum.PartStateMetadataKey] != "" || upload.UserDefined[checksum.UploadIdentityMetadataKey] != "" {
				t.Fatalf("legacy fixture gained identity/part state: %v", upload.UserDefined)
			}
			if got := upload.UserDefined[checksum.ChecksumMetadataKey] != ""; got != tc.persistUnverifiableDigest {
				t.Fatalf("fresh upload whole-object checksum presence = %v, want %v; metadata %v", got, tc.persistUnverifiableDigest, upload.UserDefined)
			}

			_, completeErr := obj.CompleteMultipartUpload(ctx, bucket, "object", initiation.UploadID, completed, types.ObjectOptions{})
			if tc.persistUnverifiableDigest {
				if completeErr == nil {
					t.Fatal("completion committed an unverifiable legacy part digest as whole-object state")
				}
				if _, statErr := obj.GetObjectInfo(ctx, bucket, "object", types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, "object")) {
					t.Fatalf("rejected legacy completion committed an object: %v", statErr)
				}
				if _, uploadErr := obj.GetMultipartInfo(ctx, bucket, "object", initiation.UploadID, types.ObjectOptions{}); uploadErr != nil {
					t.Fatalf("rejected legacy completion damaged the upload: %v", uploadErr)
				}
				return
			}
			if completeErr != nil {
				t.Fatal(completeErr)
			}
			stored, err := obj.GetObjectInfo(ctx, bucket, "object", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if stored.UserDefined[checksum.ChecksumMetadataKey] != "" || stored.UserDefined[checksum.PartStateMetadataKey] != "" || stored.UserDefined[checksum.UploadIdentityMetadataKey] != "" {
				t.Fatalf("checksum-free legacy completion invented state: %v", stored.UserDefined)
			}
		})
	}
}
