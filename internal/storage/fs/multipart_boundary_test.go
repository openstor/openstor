// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// boundaryMultipartFixtureFS builds the 10,000-part metadata/threshold fixture
// only inside the test binary. It generates part-state metadata and empty
// physical part files instead of a physical 10,000 x 5 MiB upload.
func boundaryMultipartFixtureFS(t *testing.T, count int) ([]byte, []types.PartInfo, []types.CompletePart, *checksum.PartState) {
	t.Helper()
	algorithm := checksum.SHA256
	digest := make([]byte, algorithm.RawSize())
	for i := range digest {
		digest[i] = byte(i + 1)
	}
	state := &checksum.PartState{Algorithm: algorithm, Type: checksum.COMPOSITE, Parts: make([]checksum.PartChecksum, count)}
	for i := 0; i < count; i++ {
		state.Parts[i] = checksum.PartChecksum{Number: i + 1, Size: 5 * 1024 * 1024, Digest: append([]byte(nil), digest...)}
	}
	encoded, err := checksum.EncodePartState(*state)
	if err != nil {
		t.Fatal(err)
	}
	partDigest := base64.StdEncoding.EncodeToString(digest)
	const etag = "d41d8cd98f00b204e9800998ecf8427e"
	listed := make([]types.PartInfo, count)
	completed := make([]types.CompletePart, count)
	for i := 0; i < count; i++ {
		number := i + 1
		listed[i] = types.PartInfo{PartNumber: number, ETag: etag, Size: 5 * 1024 * 1024, ActualSize: 5 * 1024 * 1024}
		completed[i] = types.CompletePart{PartNumber: number, ETag: etag, ChecksumSHA256: partDigest}
	}
	return []byte(encoded), listed, completed, state
}

func TestMultipartTenThousandPartsBoundaryFS(t *testing.T) {
	if types.MaxPartID != 10000 || types.MaxPartsList != 10000 {
		t.Fatalf("multipart limits changed: MaxPartID=%d MaxPartsList=%d", types.MaxPartID, types.MaxPartsList)
	}
	if types.MaxMultipartObjectSize != int64(50_000_000_000_000) ||
		int64(types.MaxPartID)*5*1024*1024 > types.MaxMultipartObjectSize {
		t.Fatalf("multipart object ceiling changed: MaxPartID=%d ceiling=%d", types.MaxPartID, types.MaxMultipartObjectSize)
	}
	ctx := context.Background()
	fsObj, err := New(ctx, t.TempDir(), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	obj := fsObj.(*FSObjects)
	defer obj.Shutdown(ctx)
	const bucket = "multipart-boundary"
	const object = "ten-thousand-parts"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	encodedState, _, completed, state := boundaryMultipartFixtureFS(t, types.MaxPartID)
	initiation, err := obj.NewMultipartUpload(ctx, bucket, object, types.ObjectOptions{
		UserDefined: map[string]string{checksum.PartStateMetadataKey: string(encodedState)},
	})
	if err != nil {
		t.Fatal(err)
	}
	const etag = "d41d8cd98f00b204e9800998ecf8427e"
	uploadIDDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
	for partNumber := 1; partNumber <= types.MaxPartID; partNumber++ {
		name := obj.encodePartFile(partNumber, etag, 5*1024*1024)
		if err := os.WriteFile(filepath.Join(uploadIDDir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, 0, types.MaxPartID, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Parts) != types.MaxPartID || listed.IsTruncated {
		t.Fatalf("ListObjectParts count=%d truncated=%v", len(listed.Parts), listed.IsTruncated)
	}
	if listed.ChecksumAlgorithm != "SHA256" || listed.ChecksumType != "COMPOSITE" || listed.Parts[0].PartNumber != 1 || listed.Parts[len(listed.Parts)-1].PartNumber != types.MaxPartID {
		t.Fatalf("ListObjectParts boundary metadata = %+v", listed)
	}
	if listed.Parts[0].Checksum == "" || listed.Parts[len(listed.Parts)-1].Checksum != listed.Parts[0].Checksum {
		t.Fatalf("ListObjectParts checksum boundary = %q/%q", listed.Parts[0].Checksum, listed.Parts[len(listed.Parts)-1].Checksum)
	}
	page, err := obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, types.MaxPartID-2, 10, types.ObjectOptions{})
	if err != nil || len(page.Parts) != 2 || page.Parts[0].PartNumber != types.MaxPartID-1 || page.Parts[1].PartNumber != types.MaxPartID || page.IsTruncated {
		t.Fatalf("ListObjectParts terminal page = %+v err=%v", page, err)
	}
	info, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, completed, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Parts) != types.MaxPartID || info.Parts[0].Number != 1 || info.Parts[len(info.Parts)-1].Number != types.MaxPartID {
		t.Fatalf("completed boundary parts = %d", len(info.Parts))
	}
	if got := info.UserDefined[types.ReservedMetadataPrefix+"actual-size"]; got != strconv.FormatInt(int64(types.MaxPartID)*5*1024*1024, 10) {
		t.Fatalf("completed logical actual-size = %q", got)
	}
	finalPartState, err := checksum.DecodePartState(info.UserDefined[checksum.PartStateMetadataKey])
	if err != nil || len(finalPartState.Parts) != types.MaxPartID {
		t.Fatalf("completed part state = %d err=%v", len(finalPartState.Parts), err)
	}
	expectedFinal, _, err := state.Finalize(func() []int {
		numbers := make([]int, types.MaxPartID)
		for i := range numbers {
			numbers[i] = i + 1
		}
		return numbers
	}())
	if err != nil {
		t.Fatal(err)
	}
	finalChecksum, err := checksum.DecodeChecksumMetadata(info.UserDefined[checksum.ChecksumMetadataKey])
	if err != nil || finalChecksum != expectedFinal {
		t.Fatalf("completed final checksum = %+v want %+v err=%v", finalChecksum, expectedFinal, err)
	}
	got, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Parts) != types.MaxPartID {
		t.Fatalf("persisted boundary parts = %d, want %d", len(got.Parts), types.MaxPartID)
	}
}
