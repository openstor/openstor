// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func assertFSDirectoryChecksum(t *testing.T, info types.ObjectInfo, algorithm checksum.Algorithm, digest string) {
	t.Helper()
	encoded, ok := info.UserDefined[checksum.ChecksumMetadataKey]
	if !ok {
		t.Fatalf("fresh object metadata has no checksum state: %#v", info.UserDefined)
	}
	state, err := checksum.DecodeChecksumMetadata(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if state.Algorithm != algorithm || state.Type != checksum.FULL_OBJECT || state.Digest != digest {
		t.Fatalf("fresh checksum = %s/%s %q, want %s/FULL_OBJECT %q", state.Algorithm, state.Type, state.Digest, algorithm, digest)
	}
}

func TestFSPutObjectDirectoryChecksumPersistence(t *testing.T) {
	for _, tc := range []struct {
		name      string
		algorithm checksum.Algorithm
		digest    string
	}{
		{name: "default", algorithm: checksum.CRC64NVME, digest: "AAAAAAAAAAA="},
		{name: "explicit", algorithm: checksum.SHA256, digest: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disk := t.TempDir()
			obj := initFSObjects(disk, t)
			fs := obj.(*FSObjects)
			ctx := context.Background()
			const bucket = "directory-checksum"
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}

			reader := mustGetPutObjReader(t, bytes.NewReader(nil), 0, "", "")
			reader.FinalizeMetadata = func(metadata map[string]string) error {
				encoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
					Algorithm: tc.algorithm,
					Type:      checksum.FULL_OBJECT,
					Digest:    tc.digest,
				})
				if err != nil {
					return err
				}
				metadata[checksum.ChecksumMetadataKey] = encoded
				return nil
			}
			object := tc.name + "/"
			if _, err := obj.PutObject(ctx, bucket, object, reader, types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}

			fresh, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			assertFSDirectoryChecksum(t, fresh, tc.algorithm, tc.digest)

			objectReader, err := obj.GetObjectNInfo(ctx, bucket, object, nil, nil, types.ReadLock, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer objectReader.Close()
			assertFSDirectoryChecksum(t, objectReader.ObjInfo, tc.algorithm, tc.digest)
			body, err := io.ReadAll(objectReader)
			if err != nil {
				t.Fatal(err)
			}
			if len(body) != 0 {
				t.Fatalf("directory body = %q, want empty", body)
			}

			metadataPath := types.PathJoin(fs.fsPath, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, fs.metaJSONFile)
			raw, err := os.ReadFile(metadataPath)
			if err != nil {
				t.Fatalf("read persisted directory metadata: %v", err)
			}
			var stored fsMetaV1
			if err := json.Unmarshal(raw, &stored); err != nil {
				t.Fatalf("persisted directory metadata is not complete JSON: %v", err)
			}
			storedInfo := stored.ToObjectInfo(bucket, object, nil, fs.cfg.DefaultStorageClass)
			assertFSDirectoryChecksum(t, storedInfo, tc.algorithm, tc.digest)
		})
	}
}
