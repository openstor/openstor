// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestMultipartIdentityXLManyPartsListAndCompletion(t *testing.T) {
	obj := openMultipartIdentityXL(t, newMultipartIdentityXLRoots(t))
	defer obj.Shutdown(context.Background())
	const bucket = "multipart-scaling"
	const object = "object"
	const partCount = 128
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiated := time.Date(2026, 12, 25, 1, 2, 3, 4, time.UTC)
	initiation, err := obj.NewMultipartUpload(ctx, bucket, object, multipartIdentityXLOptions(t, multipartIdentityXLCase{
		algorithm: checksum.SHA256, kind: checksum.COMPOSITE,
	}, "00000000-0000-0000-0000-000000000128", initiated))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("x")
	const logicalPartSize = int64(5 * 1024 * 1024)
	completed := make([]types.CompletePart, partCount)
	for i := 1; i <= partCount; i++ {
		part, err := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, i, multipartIdentityXLReader(t, i, checksum.SHA256, payload, nil, logicalPartSize), types.ObjectOptions{})
		if err != nil {
			t.Fatalf("upload part %d: %v", i, err)
		}
		completed[i-1] = multipartIdentityXLCompletePart(part, checksum.SHA256)
	}

	listStarted := time.Now()
	listed, err := obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, 0, types.MaxPartID, types.ObjectOptions{})
	listDuration := time.Since(listStarted)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Parts) != partCount {
		t.Fatalf("listed %d parts, want %d", len(listed.Parts), partCount)
	}
	for i, part := range listed.Parts {
		if part.PartNumber != i+1 || part.ActualSize != logicalPartSize || part.Size != logicalPartSize || part.Checksum == "" {
			t.Fatalf("listed part %d = %+v", i+1, part)
		}
	}

	completeStarted := time.Now()
	stored, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID, completed, types.ObjectOptions{})
	completeDuration := time.Since(completeStarted)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d-part ListParts=%s CompleteMultipartUpload=%s (tiny physical bodies, 5 MiB logical parts)", partCount, listDuration, completeDuration)
	state, err := checksum.DecodePartState(stored.UserDefined[checksum.PartStateMetadataKey])
	if err != nil || len(state.Parts) != partCount {
		t.Fatalf("completed part state has %d parts, want %d: %v", len(state.Parts), partCount, err)
	}
	final, err := checksum.DecodeChecksumMetadata(stored.UserDefined[checksum.ChecksumMetadataKey])
	if err != nil || final.Algorithm != checksum.SHA256 || final.Type != checksum.COMPOSITE || final.Digest == "" {
		t.Fatalf("completed checksum = %+v, %v", final, err)
	}
	actualSize, err := strconv.ParseInt(stored.UserDefined[types.ReservedMetadataPrefix+"actual-size"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if stored.Size != partCount || actualSize != int64(partCount)*logicalPartSize {
		t.Fatalf("completed physical/logical sizes = %d/%d", stored.Size, actualSize)
	}
}
