// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"bytes"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func logicalCopySizeReader(t *testing.T, logicalSize int64, actualSize int64) *types.PutObjReader {
	t.Helper()
	reader, err := hash.NewReader(bytes.NewReader(make([]byte, logicalSize)), logicalSize, "", "", actualSize)
	if err != nil {
		t.Fatal(err)
	}
	return types.NewPutObjReader(reader)
}

func TestLogicalCopySizeDirectReaderFallbackAndEmptyObjects(t *testing.T) {
	actualSizeKey := types.ReservedMetadataPrefix + "actual-size"
	t.Run("default-zero-reader-falls-back-to-positive-metadata-actual-size", func(t *testing.T) {
		info := types.ObjectInfo{
			Size:         1,
			PutObjReader: logicalCopySizeReader(t, 1, 0),
			UserDefined:  map[string]string{actualSizeKey: "5"},
		}
		if got := LogicalCopySize(info); got != 5 {
			t.Fatalf("LogicalCopySize = %d, want metadata actual-size 5", got)
		}
	})
	t.Run("default-zero-reader-falls-back-to-positive-object-size", func(t *testing.T) {
		info := types.ObjectInfo{
			Size:         3,
			PutObjReader: logicalCopySizeReader(t, 3, 0),
		}
		if got := LogicalCopySize(info); got != 3 {
			t.Fatalf("LogicalCopySize = %d, want object size 3", got)
		}
	})
	t.Run("true-empty-objects-remain-zero", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			info types.ObjectInfo
		}{
			{name: "nil-reader", info: types.ObjectInfo{Size: 0}},
			{name: "zero-reader", info: types.ObjectInfo{Size: 0, PutObjReader: logicalCopySizeReader(t, 0, 0)}},
			{name: "zero-metadata", info: types.ObjectInfo{Size: 0, PutObjReader: logicalCopySizeReader(t, 0, 0), UserDefined: map[string]string{actualSizeKey: "0"}}},
			{name: "encrypted-empty", info: types.ObjectInfo{Size: 0, PutObjReader: logicalCopySizeReader(t, 0, 0), UserDefined: map[string]string{"x-amz-server-side-encryption": "AES256"}}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if got := LogicalCopySize(tc.info); got != 0 {
					t.Fatalf("LogicalCopySize = %d, want 0", got)
				}
			})
		}
	})
	t.Run("positive-reader-actual-size-precedes-metadata", func(t *testing.T) {
		info := types.ObjectInfo{
			Size:         3,
			PutObjReader: logicalCopySizeReader(t, 3, 7),
			UserDefined:  map[string]string{actualSizeKey: "5"},
		}
		if got := LogicalCopySize(info); got != 7 {
			t.Fatalf("LogicalCopySize = %d, want reader actual-size 7", got)
		}
	})
	t.Run("negative-reader-falls-back-to-metadata-or-size", func(t *testing.T) {
		withMetadata := types.ObjectInfo{
			Size:         1,
			PutObjReader: logicalCopySizeReader(t, 1, -1),
			UserDefined:  map[string]string{actualSizeKey: "5"},
		}
		if got := LogicalCopySize(withMetadata); got != 5 {
			t.Fatalf("LogicalCopySize = %d, want metadata actual-size 5", got)
		}
		plain := types.ObjectInfo{
			Size:         3,
			PutObjReader: logicalCopySizeReader(t, 3, -1),
		}
		if got := LogicalCopySize(plain); got != 3 {
			t.Fatalf("LogicalCopySize = %d, want object size 3", got)
		}
	})
}

func TestMarkPreservedLogicalPartStateIdentityRequirements(t *testing.T) {
	raw := []byte{1, 2, 3, 4}
	singleState, err := checksum.EncodePartState(checksum.PartState{
		Algorithm: checksum.CRC32C,
		Type:      checksum.FULL_OBJECT,
		Parts:     []checksum.PartChecksum{{Number: 1, Size: 9, Digest: raw}},
	})
	if err != nil {
		t.Fatal(err)
	}
	multiState, err := checksum.EncodePartState(checksum.PartState{
		Algorithm: checksum.CRC32C,
		Type:      checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{
			{Number: 1, Size: 4, Digest: raw},
			{Number: 2, Size: 5, Digest: raw},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID:  "logical-marker-upload",
		Bucket:    "bucket",
		Object:    "object",
		Initiated: time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC),
		Completed: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("single-part-without-identity", func(t *testing.T) {
		metadata := map[string]string{
			checksum.PartStateMetadataKey:        singleState,
			checksum.LogicalPartStateMetadataKey: "stale-marker",
		}
		if err := MarkPreservedLogicalPartState(metadata, "bucket", "object"); err != nil {
			t.Fatalf("single-part state without identity was rejected: %v", err)
		}
		if marker, ok := metadata[checksum.LogicalPartStateMetadataKey]; ok {
			t.Fatalf("single-part state wrote logical marker %q, want none", marker)
		}
		if metadata[checksum.PartStateMetadataKey] != singleState {
			t.Fatalf("single-part state changed: %q", metadata[checksum.PartStateMetadataKey])
		}

		preserved := map[string]string{}
		if err := PreserveSelfCopyStateMetadata(preserved, map[string]string{checksum.PartStateMetadataKey: singleState}, "bucket", "object"); err != nil {
			t.Fatalf("single-part self-copy state without identity was rejected: %v", err)
		}
		if preserved[checksum.PartStateMetadataKey] != singleState {
			t.Fatalf("preserved single-part state = %q, want %q", preserved[checksum.PartStateMetadataKey], singleState)
		}
		if marker, ok := preserved[checksum.LogicalPartStateMetadataKey]; ok {
			t.Fatalf("preserved single-part state wrote logical marker %q, want none", marker)
		}
	})

	t.Run("multi-part-missing-identity", func(t *testing.T) {
		metadata := map[string]string{
			checksum.PartStateMetadataKey:        multiState,
			checksum.LogicalPartStateMetadataKey: "stale-marker",
		}
		if err := MarkPreservedLogicalPartState(metadata, "bucket", "object"); err == nil {
			t.Fatal("multi-part logical marker accepted missing upload identity")
		}
		if marker, ok := metadata[checksum.LogicalPartStateMetadataKey]; ok {
			t.Fatalf("failed marker write retained marker %q", marker)
		}

		preserved := map[string]string{}
		if err := PreserveSelfCopyStateMetadata(preserved, map[string]string{checksum.PartStateMetadataKey: multiState}, "bucket", "object"); err == nil {
			t.Fatal("multi-part self-copy state accepted missing upload identity")
		}
	})

	t.Run("multi-part-completed-identity", func(t *testing.T) {
		metadata := map[string]string{
			checksum.PartStateMetadataKey:      multiState,
			checksum.UploadIdentityMetadataKey: identity,
		}
		if err := MarkPreservedLogicalPartState(metadata, "bucket", "object"); err != nil {
			t.Fatalf("multi-part state with completed identity was rejected: %v", err)
		}
		if got, want := metadata[checksum.LogicalPartStateMetadataKey], checksum.LogicalPartStateMarker(multiState); got != want {
			t.Fatalf("multi-part marker = %q, want %q", got, want)
		}
	})
}
