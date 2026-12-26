// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"bytes"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/hash"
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
