// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xlmeta

import (
	"errors"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestSuspendedNullAddVersionRejectsOlderMultipart(t *testing.T) {
	newerTime := time.Date(2026, 12, 25, 1, 0, 1, 0, time.UTC)
	newerIdentity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{UploadID: "newer-upload", Bucket: "bucket", Object: "object", VersionID: types.NullVersionID, NullVersion: true, Initiated: newerTime})
	if err != nil {
		t.Fatal(err)
	}
	newer := types.FileInfo{
		Volume: "bucket", Name: "object", VersionID: "", DataDir: "c99b6572-9e2e-4b06-9d38-3c3c64c56402",
		ModTime: newerTime, Size: 1, Parts: []types.ObjectPartInfo{{Number: 1, Size: 1, ActualSize: 1}},
		Erasure:  types.ErasureInfo{Algorithm: types.ErasureAlgorithm, DataBlocks: 2, ParityBlocks: 2, BlockSize: 1, Index: 1, Distribution: []int{1, 2, 3, 4}, Checksums: []types.ChecksumInfo{{PartNumber: 1, Algorithm: types.HighwayHash256S}}},
		Metadata: map[string]string{checksum.UploadIdentityMetadataKey: newerIdentity},
	}
	var meta XLMetaV2
	if err := meta.AddVersion(newer); err != nil {
		t.Fatal(err)
	}
	older := newer
	older.DataDir = "da017d62-70e3-45f1-8a1a-587707e69ad1"
	older.ModTime = newerTime.Add(-time.Second)
	olderIdentity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{UploadID: "older-upload", Bucket: "bucket", Object: "object", VersionID: types.NullVersionID, NullVersion: true, Initiated: older.ModTime})
	if err != nil {
		t.Fatal(err)
	}
	older.Metadata = map[string]string{checksum.UploadIdentityMetadataKey: olderIdentity}
	if err := meta.AddVersion(older); !errors.Is(err, types.ErrConditionalRequestConflict) {
		t.Fatalf("older null AddVersion error = %v, want ConditionalRequestConflict", err)
	}
	entries := meta.Entries()
	if len(entries) != 1 {
		t.Fatalf("stale null write changed entry count to %d", len(entries))
	}
	current, err := meta.ToFileInfo("bucket", "object", types.NullVersionID)
	if err != nil {
		t.Fatal(err)
	}
	if current.DataDir != newer.DataDir || !current.ModTime.Equal(newerTime) || current.Metadata[checksum.UploadIdentityMetadataKey] != newerIdentity {
		t.Fatalf("stale null write replaced newer metadata: %+v", current)
	}
}
