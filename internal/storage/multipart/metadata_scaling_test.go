// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package multipart

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func multipartScalingState(t *testing.T, count int) (string, []types.PartInfo, string) {
	t.Helper()
	state := checksum.PartState{Algorithm: checksum.SHA256, Type: checksum.COMPOSITE, Parts: make([]checksum.PartChecksum, count)}
	parts := make([]types.PartInfo, count)
	digest := bytes.Repeat([]byte{0x5a}, checksum.SHA256.RawSize())
	for i := 0; i < count; i++ {
		state.Parts[i] = checksum.PartChecksum{Number: i + 1, Size: 5 * 1024 * 1024, Digest: digest}
		parts[i] = types.PartInfo{PartNumber: i + 1}
	}
	encoded, err := checksum.EncodePartState(state)
	if err != nil {
		t.Fatal(err)
	}
	return encoded, parts, base64.StdEncoding.EncodeToString(digest)
}

func multipartScalingList(bucket, object, uploadID string, parts []types.PartInfo) types.ListPartsInfo {
	return types.ListPartsInfo{
		Bucket: bucket, Object: object, UploadID: uploadID,
		Parts: append([]types.PartInfo(nil), parts...),
	}
}

func TestMultipartIdentityListPartsScalingAndValidation(t *testing.T) {
	const bucket = "bucket"
	const object = "object"
	const uploadID = "upload-id"
	for _, count := range []int{64, 128} {
		encoded, parts, wantDigest := multipartScalingState(t, count)
		info := multipartScalingList(bucket, object, uploadID, parts)
		if err := PopulateListPartsInfo(&info, map[string]string{checksum.PartStateMetadataKey: encoded}); err != nil {
			t.Fatal(err)
		}
		if info.ChecksumAlgorithm != "SHA256" || info.ChecksumType != "COMPOSITE" || len(info.Parts) != count {
			t.Fatalf("populated list = %+v", info)
		}
		for i, part := range info.Parts {
			if part.PartNumber != i+1 || part.Checksum != wantDigest {
				t.Fatalf("part %d = %+v, want digest %q", i+1, part, wantDigest)
			}
		}
	}

	encoded64, parts64, _ := multipartScalingState(t, 64)
	encoded128, parts128, _ := multipartScalingState(t, 128)
	metadata64 := map[string]string{checksum.PartStateMetadataKey: encoded64}
	metadata128 := map[string]string{checksum.PartStateMetadataKey: encoded128}
	allocs64 := testing.AllocsPerRun(5, func() {
		info := multipartScalingList(bucket, object, uploadID, parts64)
		_ = PopulateListPartsInfo(&info, metadata64)
	})
	allocs128 := testing.AllocsPerRun(5, func() {
		info := multipartScalingList(bucket, object, uploadID, parts128)
		_ = PopulateListPartsInfo(&info, metadata128)
	})
	ratio := allocs128 / allocs64
	t.Logf("ListParts allocations: 64 parts=%.0f 128 parts=%.0f ratio=%.3f", allocs64, allocs128, ratio)
	if ratio >= 3 {
		t.Fatalf("ListParts allocation growth is quadratic: 64 parts=%.0f 128 parts=%.0f ratio=%.3f", allocs64, allocs128, ratio)
	}

	valid, _, digest := multipartScalingState(t, 1)
	malformed := strings.Replace(valid, digest, "AAAA", 1)
	if malformed == valid {
		t.Fatal("failed to construct malformed part-state fixture")
	}
	for _, parts := range [][]types.PartInfo{nil, {{PartNumber: 1}}} {
		info := multipartScalingList(bucket, object, uploadID, parts)
		if err := PopulateListPartsInfo(&info, map[string]string{checksum.PartStateMetadataKey: malformed}); err == nil {
			t.Fatalf("malformed state was accepted with %d listed parts", len(parts))
		}
	}
}
