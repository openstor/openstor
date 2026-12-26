// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func overwriteFSObjectWithoutLifecycleCleanup(t *testing.T, obj *FSObjects, bucket, object string, payload []byte) types.ObjectInfo {
	t.Helper()
	ctx := context.Background()
	lk := obj.NewNSLock(bucket, object)
	lockedCtx, err := lk.GetLock(ctx, obj.cfg.OperationTimeout)
	if err != nil {
		t.Fatal(err)
	}
	defer lk.Unlock()
	info, err := obj.putObject(lockedCtx, bucket, object,
		mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), types.MD5Hash(payload), ""),
		types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func assertFSInvalidUploadID(t *testing.T, operation string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s succeeded, want InvalidUploadID", operation)
	}
	if _, ok := err.(types.InvalidUploadID); !ok {
		t.Fatalf("%s error = %T %v, want InvalidUploadID", operation, err, err)
	}
}

func TestFSCompletedLedgerRejectsUploadMutatorsOnRestoredActiveSnapshot(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "ledger-mutators", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	payload := []byte("completed-before-restore")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
	snapshot := snapshotUploadDir(t, obj, bucket, object, initiation.UploadID)
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}

	// Restore the pre-completion active upload snapshot while the completed
	// ledger still proves the upload published. Create a newer object through
	// the lower-level write path to model a crash before lifecycle cleanup.
	restorePublishingResidualWithoutState(t, obj, bucket, object, initiation.UploadID, snapshot)
	newerPayload := []byte("newer-current-object-must-survive")
	newer := overwriteFSObjectWithoutLifecycleCleanup(t, obj, bucket, object, newerPayload)

	uploadDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
	metadataPath := types.PathJoin(uploadDir, obj.metaJSONFile)
	beforeMetadata, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	beforeEntries, err := os.ReadDir(uploadDir)
	if err != nil {
		t.Fatal(err)
	}
	assertUnchangedUploadDir := func(label string) {
		t.Helper()
		afterMetadata, err := os.ReadFile(metadataPath)
		if err != nil {
			t.Fatalf("%s removed upload metadata: %v", label, err)
		}
		if !bytes.Equal(afterMetadata, beforeMetadata) {
			t.Fatalf("%s mutated upload metadata", label)
		}
		afterEntries, err := os.ReadDir(uploadDir)
		if err != nil {
			t.Fatalf("%s removed upload directory: %v", label, err)
		}
		if len(afterEntries) != len(beforeEntries) {
			t.Fatalf("%s changed upload entries: before=%d after=%d", label, len(beforeEntries), len(afterEntries))
		}
		for i := range beforeEntries {
			if beforeEntries[i].Name() != afterEntries[i].Name() {
				t.Fatalf("%s changed upload entry %d: before=%q after=%q", label, i, beforeEntries[i].Name(), afterEntries[i].Name())
			}
		}
	}

	_, err = obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts)
	assertFSInvalidUploadID(t, "retry CompleteMultipartUpload", err)
	assertUnchangedUploadDir("retry CompleteMultipartUpload")

	_, err = obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 2,
		multipartIdentityReader(t, 2, checksum.CRC64NVME, []byte("new-part"), nil, int64(len("new-part"))),
		types.ObjectOptions{})
	assertFSInvalidUploadID(t, "PutObjectPart", err)
	assertUnchangedUploadDir("PutObjectPart")

	assertFSInvalidUploadID(t, "AbortMultipartUpload",
		obj.AbortMultipartUpload(ctx, bucket, object, initiation.UploadID, types.ObjectOptions{}))
	assertUnchangedUploadDir("AbortMultipartUpload")

	_, err = obj.GetMultipartInfo(ctx, bucket, object, initiation.UploadID, types.ObjectOptions{})
	assertFSInvalidUploadID(t, "GetMultipartInfo", err)

	_, err = obj.ListObjectParts(ctx, bucket, object, initiation.UploadID, 0, 10, types.ObjectOptions{})
	assertFSInvalidUploadID(t, "ListObjectParts", err)

	listed, err := obj.ListMultipartUploads(ctx, bucket, object, "", "", "", 100)
	if err != nil {
		t.Fatalf("ListMultipartUploads: %v", err)
	}
	for _, upload := range listed.Uploads {
		if upload.UploadID == initiation.UploadID {
			t.Fatalf("ListMultipartUploads reported ledger-completed upload %q", upload.UploadID)
		}
	}

	if _, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts); err == nil {
		t.Fatal("GetObjectPart served restored active snapshot")
	} else {
		assertFSInvalidUploadID(t, "GetObjectPart", err)
	}

	objectBody, objectInfo := readObjectPayloadFS(t, obj, bucket, object)
	if !bytes.Equal(objectBody, newerPayload) || objectInfo.ETag != newer.ETag {
		t.Fatalf("mutator attempts changed newer object: body=%q etag=%q want body=%q etag=%q",
			objectBody, objectInfo.ETag, newerPayload, newer.ETag)
	}

	// A valid new upload identity for the same object remains usable.
	fresh, err := obj.NewMultipartUpload(ctx, bucket, object, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	freshPayload := []byte("fresh-upload-part")
	if _, err := obj.PutObjectPart(ctx, bucket, object, fresh.UploadID, 1,
		multipartIdentityReader(t, 1, checksum.CRC64NVME, freshPayload, nil, int64(len(freshPayload))),
		types.ObjectOptions{}); err != nil {
		t.Fatalf("fresh upload PutObjectPart: %v", err)
	}
	if err := obj.AbortMultipartUpload(ctx, bucket, object, fresh.UploadID, types.ObjectOptions{}); err != nil {
		t.Fatalf("fresh upload AbortMultipartUpload: %v", err)
	}
}
