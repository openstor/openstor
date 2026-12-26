// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func stripMultipartLegacyFS(t *testing.T, metadataPath string) {
	t.Helper()
	metadata := readFSFinalizationMetadata(t, metadataPath)
	delete(metadata.Meta, checksum.PartStateMetadataKey)
	delete(metadata.Meta, checksum.UploadIdentityMetadataKey)
	delete(metadata.Meta, checksum.ChecksumMetadataKey)
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFSMetadataAtomic(metadataPath, raw); err != nil {
		t.Fatal(err)
	}
}

func multipartLegacyFSReader(t *testing.T, payload []byte, persistUnverifiableDigest bool) *types.PutObjReader {
	t.Helper()
	return finalizedFSPartReader(t, payload, func(metadata map[string]string) error {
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
	})
}

func TestMultipartIdentityLegacyResumedChecksumSafetyFS(t *testing.T) {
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
			obj, bucket, object, uploadID, metadataPath := newFSFinalizationUpload(t)
			stripMultipartLegacyFS(t, metadataPath)
			ctx := context.Background()
			var completed []types.CompletePart
			newPartNumber := 1
			if tc.oldPart {
				oldPayload := bytes.Repeat([]byte("o"), 5*1024*1024)
				oldPart, err := obj.PutObjectPart(ctx, bucket, object, uploadID, 1, multipartLegacyFSReader(t, oldPayload, false), types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				completed = append(completed, types.CompletePart{PartNumber: 1, ETag: oldPart.ETag})
				newPartNumber = 2
			}
			newPayload := []byte("legacy-new-part")
			newPart, err := obj.PutObjectPart(ctx, bucket, object, uploadID, newPartNumber, multipartLegacyFSReader(t, newPayload, tc.persistUnverifiableDigest), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			completed = append(completed, types.CompletePart{PartNumber: newPartNumber, ETag: newPart.ETag})

			upload, err := obj.GetMultipartInfo(ctx, bucket, object, uploadID, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if upload.UserDefined[checksum.PartStateMetadataKey] != "" || upload.UserDefined[checksum.UploadIdentityMetadataKey] != "" {
				t.Fatalf("legacy fixture gained identity/part state: %v", upload.UserDefined)
			}
			if got := upload.UserDefined[checksum.ChecksumMetadataKey] != ""; got != tc.persistUnverifiableDigest {
				t.Fatalf("fresh upload whole-object checksum presence = %v, want %v; metadata %v", got, tc.persistUnverifiableDigest, upload.UserDefined)
			}

			_, completeErr := obj.CompleteMultipartUpload(ctx, bucket, object, uploadID, completed, types.ObjectOptions{})
			if tc.persistUnverifiableDigest {
				if completeErr == nil {
					t.Fatal("completion committed an unverifiable legacy part digest as whole-object state")
				}
				if _, statErr := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); !types.IsErrObjectNotFound(types.ToObjectErr(statErr, bucket, object)) {
					t.Fatalf("rejected legacy completion committed an object: %v", statErr)
				}
				if _, uploadErr := obj.GetMultipartInfo(ctx, bucket, object, uploadID, types.ObjectOptions{}); uploadErr != nil {
					t.Fatalf("rejected legacy completion damaged the upload: %v", uploadErr)
				}
				return
			}
			if completeErr != nil {
				t.Fatal(completeErr)
			}
			stored, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if stored.UserDefined[checksum.ChecksumMetadataKey] != "" || stored.UserDefined[checksum.PartStateMetadataKey] != "" || stored.UserDefined[checksum.UploadIdentityMetadataKey] != "" {
				t.Fatalf("checksum-free legacy completion invented state: %v", stored.UserDefined)
			}
		})
	}
}
