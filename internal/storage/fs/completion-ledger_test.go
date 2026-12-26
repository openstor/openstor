// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"runtime"
	"testing"
	"time"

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

func assertFSPathGone(t *testing.T, label, path string) {
	t.Helper()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("%s still exists at %s: %v", label, path, err)
	}
}

func completeLedgerFSUploadWithActiveSnapshot(t *testing.T, obj *FSObjects, bucket, object, payload string) (string, types.ObjectOptions, string) {
	t.Helper()
	initiation, uploadOpts, _ := initGetPartFSUpload(t, obj, bucket, object, "")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte(payload))
	snapshot := snapshotUploadDir(t, obj, bucket, object, initiation.UploadID)
	if _, err := obj.CompleteMultipartUpload(context.Background(), bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	restorePublishingResidualWithoutState(t, obj, bucket, object, initiation.UploadID, snapshot)
	return initiation.UploadID, uploadOpts, snapshot
}

func TestFSCompletedLedgerLifecycleCleanup(t *testing.T) {
	t.Run("object-overwrite", func(t *testing.T) {
		obj, _ := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "ledger-cleanup-overwrite", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		uploadID, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucket, object, "old-completed")
		ledgerPath := obj.completedUploadRecordPath(bucket, object, uploadID)
		uploadDir := obj.getUploadIDDir(bucket, object, uploadID)
		if _, err := os.Stat(ledgerPath); err != nil {
			t.Fatalf("expected completed ledger before overwrite: %v", err)
		}
		if _, err := os.Stat(uploadDir); err != nil {
			t.Fatalf("expected restored upload state before overwrite: %v", err)
		}

		newerPayload := []byte("newer-object-after-overwrite")
		newer, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(newerPayload), int64(len(newerPayload)), types.MD5Hash(newerPayload), ""),
			types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		assertFSPathGone(t, "completed ledger", ledgerPath)
		assertFSPathGone(t, "upload directory", uploadDir)
		assertFSPathGone(t, "completed ledger shadir", types.PathJoin(obj.fsPath, types.OpenStorMetaBucket, fsCompletedUploadDir, types.SHA256Hash([]byte(types.PathJoin(bucket, object)))))

		body, info := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(body, newerPayload) || info.ETag != newer.ETag {
			t.Fatalf("overwrite cleanup damaged newer object: body=%q etag=%q want etag=%q", body, info.ETag, newer.ETag)
		}
		_, err = obj.GetObjectPart(ctx, bucket, object, uploadID, 1, nil, types.ObjectOptions{})
		assertFSInvalidUploadID(t, "GetObjectPart after overwrite cleanup", err)
		_, err = obj.PutObjectPart(ctx, bucket, object, uploadID, 2,
			multipartIdentityReader(t, 2, checksum.CRC64NVME, []byte("part"), nil, int64(len("part"))), types.ObjectOptions{})
		assertFSInvalidUploadID(t, "PutObjectPart after overwrite cleanup", err)
	})

	t.Run("multipart-overwrite", func(t *testing.T) {
		obj, _ := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "ledger-cleanup-multipart-overwrite", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		firstUploadID, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucket, object, "first-completed")
		firstLedger := obj.completedUploadRecordPath(bucket, object, firstUploadID)
		firstUploadDir := obj.getUploadIDDir(bucket, object, firstUploadID)

		second, secondOpts, _ := initGetPartFSUpload(t, obj, bucket, object, "")
		secondPayload := []byte("second-completed-payload")
		secondPart := putGetPartFSPart(t, obj, bucket, object, second.UploadID, 1, secondPayload)
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, second.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(secondPart, checksum.CRC64NVME)}, secondOpts); err != nil {
			t.Fatal(err)
		}
		assertFSPathGone(t, "previous completed ledger", firstLedger)
		assertFSPathGone(t, "previous upload directory", firstUploadDir)
		if _, err := os.Stat(obj.completedUploadRecordPath(bucket, object, second.UploadID)); err != nil {
			t.Fatalf("second completed ledger missing: %v", err)
		}
		body, _ := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(body, secondPayload) {
			t.Fatalf("second completed object body = %q, want %q", body, secondPayload)
		}
		gr, err := obj.GetObjectPart(ctx, bucket, object, second.UploadID, 1, nil, types.ObjectOptions{})
		if err != nil {
			t.Fatalf("second completed GetPart: %v", err)
		}
		got, _ := readGetPart(t, gr)
		if !bytes.Equal(got, secondPayload) {
			t.Fatalf("second completed GetPart body = %q, want %q", got, secondPayload)
		}
		_, err = obj.GetObjectPart(ctx, bucket, object, firstUploadID, 1, nil, types.ObjectOptions{})
		assertFSInvalidUploadID(t, "first completed GetPart after overwrite", err)
	})

	t.Run("object-delete", func(t *testing.T) {
		obj, _ := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "ledger-cleanup-delete", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		uploadID, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucket, object, "deleted-completed")
		ledgerPath := obj.completedUploadRecordPath(bucket, object, uploadID)
		uploadDir := obj.getUploadIDDir(bucket, object, uploadID)
		if _, err := obj.DeleteObject(ctx, bucket, object, types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		assertFSPathGone(t, "completed ledger after delete", ledgerPath)
		assertFSPathGone(t, "upload directory after delete", uploadDir)
		if _, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); err == nil {
			t.Fatal("deleted object still exists")
		}
		_, err := obj.GetObjectPart(ctx, bucket, object, uploadID, 1, nil, types.ObjectOptions{})
		assertFSInvalidUploadID(t, "GetObjectPart after delete cleanup", err)
		assertFSInvalidUploadID(t, "AbortMultipartUpload after delete cleanup",
			obj.AbortMultipartUpload(ctx, bucket, object, uploadID, types.ObjectOptions{}))
	})

	t.Run("bucket-delete", func(t *testing.T) {
		obj, _ := openGetPartFS(t)
		ctx := context.Background()
		const bucketA, bucketB = "ledger-cleanup-bucket-a", "ledger-cleanup-bucket-b"
		const objectA, objectB = "key-a", "key-b"
		for _, bucket := range []string{bucketA, bucketB} {
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		uploadA, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucketA, objectA, "bucket-a-completed")
		uploadB, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucketB, objectB, "bucket-b-completed")
		ledgerA := obj.completedUploadRecordPath(bucketA, objectA, uploadA)
		uploadDirA := obj.getUploadIDDir(bucketA, objectA, uploadA)
		ledgerB := obj.completedUploadRecordPath(bucketB, objectB, uploadB)
		if err := obj.DeleteBucket(ctx, bucketA, true); err != nil {
			t.Fatal(err)
		}
		assertFSPathGone(t, "bucket-a completed ledger", ledgerA)
		assertFSPathGone(t, "bucket-a upload directory", uploadDirA)
		if _, err := os.Stat(ledgerB); err != nil {
			t.Fatalf("bucket-b completed ledger unexpectedly removed: %v", err)
		}
		gr, err := obj.GetObjectPart(ctx, bucketB, objectB, uploadB, 1, nil, types.ObjectOptions{})
		if err != nil {
			t.Fatalf("bucket-b GetPart after other bucket delete: %v", err)
		}
		body, _ := readGetPart(t, gr)
		if string(body) != "bucket-b-completed" {
			t.Fatalf("bucket-b GetPart body = %q", body)
		}
		_, err = obj.GetObjectPart(ctx, bucketA, objectA, uploadA, 1, nil, types.ObjectOptions{})
		if err == nil {
			t.Fatal("bucket-a completed upload readable after bucket delete")
		}
	})

	t.Run("stale-cleanup", func(t *testing.T) {
		obj, _ := openGetPartFS(t)
		ctx := context.Background()
		const bucket = "ledger-cleanup-stale"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		const liveObject, goneObject = "live", "gone"
		liveUpload, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucket, liveObject, "live-completed")
		goneUpload, _, _ := completeLedgerFSUploadWithActiveSnapshot(t, obj, bucket, goneObject, "gone-completed")
		goneLedger := obj.completedUploadRecordPath(bucket, goneObject, goneUpload)
		goneUploadDir := obj.getUploadIDDir(bucket, goneObject, goneUpload)
		liveLedger := obj.completedUploadRecordPath(bucket, liveObject, liveUpload)
		liveUploadDir := obj.getUploadIDDir(bucket, liveObject, liveUpload)
		newerPayload := []byte("newer-gone-object")
		newer := overwriteFSObjectWithoutLifecycleCleanup(t, obj, bucket, goneObject, newerPayload)

		cleanupCtx, cancel := context.WithCancel(context.Background())
		cleanupDone := make(chan struct{})
		go func() {
			obj.cleanupStaleUploads(cleanupCtx, time.Millisecond, 24*time.Hour)
			close(cleanupDone)
		}()
		deadline := time.Now().Add(5 * time.Second)
		for {
			_, ledgerErr := os.Stat(goneLedger)
			_, dirErr := os.Stat(goneUploadDir)
			if os.IsNotExist(ledgerErr) && os.IsNotExist(dirErr) {
				break
			}
			if time.Now().After(deadline) {
				cancel()
				<-cleanupDone
				t.Fatalf("stale cleanup did not remove orphan ledger/upload state: ledger=%v uploadDir=%v", ledgerErr, dirErr)
			}
			runtime.Gosched()
		}
		cancel()
		<-cleanupDone

		assertFSPathGone(t, "orphan completed ledger", goneLedger)
		assertFSPathGone(t, "orphan upload directory", goneUploadDir)
		body, info := readObjectPayloadFS(t, obj, bucket, goneObject)
		if !bytes.Equal(body, newerPayload) || info.ETag != newer.ETag {
			t.Fatalf("stale cleanup damaged newer object: body=%q etag=%q", body, info.ETag)
		}
		_, err := obj.GetObjectPart(ctx, bucket, goneObject, goneUpload, 1, nil, types.ObjectOptions{})
		assertFSInvalidUploadID(t, "GetObjectPart after stale cleanup", err)

		if _, err := os.Stat(liveLedger); err != nil {
			t.Fatalf("stale cleanup removed ledger for live version: %v", err)
		}
		if _, err := os.Stat(liveUploadDir); err != nil {
			t.Fatalf("stale cleanup removed fresh upload state for live version: %v", err)
		}
		gr, err := obj.GetObjectPart(ctx, bucket, liveObject, liveUpload, 1, nil, types.ObjectOptions{})
		if err != nil {
			t.Fatalf("live completed GetPart after stale cleanup: %v", err)
		}
		body, _ = readGetPart(t, gr)
		if string(body) != "live-completed" {
			t.Fatalf("live completed GetPart body = %q", body)
		}
		_, err = obj.PutObjectPart(ctx, bucket, liveObject, liveUpload, 2,
			multipartIdentityReader(t, 2, checksum.CRC64NVME, []byte("part"), nil, int64(len("part"))), types.ObjectOptions{})
		assertFSInvalidUploadID(t, "PutObjectPart on live ledger-completed snapshot", err)
	})
}

func TestFSListObjectsWaitsForPublicationLock(t *testing.T) {
	obj, root := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "list-publication", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	oldPayload := []byte("old-object")
	if _, err := obj.PutObject(ctx, bucket, object,
		mustGetPutObjReader(t, bytes.NewReader(oldPayload), int64(len(oldPayload)), types.MD5Hash(oldPayload), ""),
		types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}

	lk := obj.NewNSLock(bucket, object)
	lockedCtx, err := lk.GetLock(ctx, obj.cfg.OperationTimeout)
	if err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			lk.Unlock()
		}
	}()

	// Simulate a publication transaction mid-swap: data is replaced before
	// metadata while the object write lock is held.
	newPayload := []byte("new-object-with-new-length")
	if err := os.WriteFile(types.PathJoin(root, bucket, object), newPayload, 0644); err != nil {
		t.Fatal(err)
	}

	type listResult struct {
		loi types.ListObjectsInfo
		err error
	}
	done := make(chan listResult, 1)
	go func() {
		loi, listErr := obj.ListObjects(lockedCtx, bucket, "", "", "", 100)
		done <- listResult{loi: loi, err: listErr}
	}()

	select {
	case result := <-done:
		t.Fatalf("listing returned while publication write lock was held: err=%v objects=%+v", result.err, result.loi.Objects)
	case <-time.After(100 * time.Millisecond):
	}

	newMeta := newFSMetaV1()
	newMeta.Meta = map[string]string{
		"etag":         types.MD5Hash(newPayload),
		"content-type": "application/octet-stream",
	}
	metaBytes, err := json.Marshal(newMeta)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFSMetadataAtomic(types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, obj.metaJSONFile), metaBytes); err != nil {
		t.Fatal(err)
	}
	lk.Unlock()
	locked = false

	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("listing failed after publication: %v", result.err)
		}
		if len(result.loi.Objects) != 1 {
			t.Fatalf("listing returned %d objects, want 1: %+v", len(result.loi.Objects), result.loi.Objects)
		}
		info := result.loi.Objects[0]
		if info.Name != object || info.ETag != types.MD5Hash(newPayload) || info.Size != int64(len(newPayload)) {
			t.Fatalf("listing paired old metadata with new data: info=%+v want etag=%q size=%d", info, types.MD5Hash(newPayload), len(newPayload))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("listing did not finish after publication lock release")
	}
}

func TestFSCompletionMarkerRecoveryAndFailClosed(t *testing.T) {
	t.Run("pending-marker-fails-closed", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "marker-pending", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		oldPayload := []byte("old-payload-during-pending")
		oldInfo, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(oldPayload), int64(len(oldPayload)), types.MD5Hash(oldPayload), ""),
			types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := obj.writeCompletionMarker(ctx, bucket, object, "pending-upload"); err != nil {
			t.Fatal(err)
		}
		markerPath := obj.completionMarkerPath(bucket, object)

		if _, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); err == nil {
			t.Fatal("GetObjectInfo succeeded while completion.pending exists")
		}
		if gr, err := obj.GetObjectNInfo(ctx, bucket, object, nil, nil, types.ReadLock, types.ObjectOptions{}); err == nil {
			gr.Close()
			t.Fatal("GetObjectNInfo succeeded while completion.pending exists")
		}
		if loi, err := obj.ListObjects(ctx, bucket, "", "", "", 100); err == nil {
			t.Fatalf("ListObjects succeeded while completion.pending exists: %+v", loi.Objects)
		}
		if loi, err := obj.ListObjectsV2(ctx, bucket, "", "", "", 100, false, ""); err == nil {
			t.Fatalf("ListObjectsV2 succeeded while completion.pending exists: %+v", loi.Objects)
		}
		walked := make(chan types.ObjectInfo, 4)
		if err := obj.Walk(ctx, bucket, "", walked, types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		for info := range walked {
			t.Fatalf("Walk yielded object while completion.pending exists: %+v", info)
		}

		newPayload := []byte("must-not-write-while-pending")
		if _, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(newPayload), int64(len(newPayload)), types.MD5Hash(newPayload), ""),
			types.ObjectOptions{RequireNewObject: true}); err == nil {
			t.Fatal("conditional create PutObject succeeded while completion.pending exists")
		}
		if _, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(newPayload), int64(len(newPayload)), types.MD5Hash(newPayload), ""),
			types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: oldInfo.ETag}}); err == nil {
			t.Fatal("conditional If-Match PutObject succeeded while completion.pending exists")
		}
		if _, err := obj.DeleteObject(ctx, bucket, object,
			types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: oldInfo.ETag}}); err == nil {
			t.Fatal("conditional If-Match DeleteObject succeeded while completion.pending exists")
		}
		if _, err := os.Stat(markerPath); err != nil {
			t.Fatalf("failed conditional operations removed completion.pending: %v", err)
		}
		raw, err := os.ReadFile(types.PathJoin(root, bucket, object))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, oldPayload) {
			t.Fatalf("failed conditional operations changed object data: %q", raw)
		}
	})

	t.Run("putobject-recovers-pending-marker", func(t *testing.T) {
		obj, _ := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "marker-recover-put", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		oldPayload := []byte("old-payload")
		if _, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(oldPayload), int64(len(oldPayload)), types.MD5Hash(oldPayload), ""),
			types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := obj.writeCompletionMarker(ctx, bucket, object, "crashed-upload"); err != nil {
			t.Fatal(err)
		}
		newPayload := []byte("recovered-by-putobject")
		newInfo, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(newPayload), int64(len(newPayload)), types.MD5Hash(newPayload), ""),
			types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		assertFSPathGone(t, "completion.pending after PutObject recovery", obj.completionMarkerPath(bucket, object))
		body, info := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(body, newPayload) || info.ETag != newInfo.ETag {
			t.Fatalf("PutObject recovery read body=%q etag=%q want etag=%q", body, info.ETag, newInfo.ETag)
		}
		loi, err := obj.ListObjects(ctx, bucket, "", "", "", 100)
		if err != nil {
			t.Fatalf("ListObjects after PutObject recovery: %v", err)
		}
		if len(loi.Objects) != 1 || loi.Objects[0].ETag != newInfo.ETag || loi.Objects[0].Size != int64(len(newPayload)) {
			t.Fatalf("ListObjects after PutObject recovery = %+v", loi.Objects)
		}
	})

	t.Run("deleteobject-recovers-pending-marker", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "marker-recover-delete", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		oldPayload := []byte("old-payload-to-delete")
		if _, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(oldPayload), int64(len(oldPayload)), types.MD5Hash(oldPayload), ""),
			types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := obj.writeCompletionMarker(ctx, bucket, object, "crashed-upload"); err != nil {
			t.Fatal(err)
		}
		if _, err := obj.DeleteObject(ctx, bucket, object, types.ObjectOptions{}); err != nil {
			t.Fatalf("DeleteObject recovery: %v", err)
		}
		assertFSPathGone(t, "completion.pending after DeleteObject recovery", obj.completionMarkerPath(bucket, object))
		assertFSPathGone(t, "object data after DeleteObject recovery", types.PathJoin(root, bucket, object))
		if _, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{}); err == nil {
			t.Fatal("object still exists after DeleteObject recovery")
		}
		loi, err := obj.ListObjects(ctx, bucket, "", "", "", 100)
		if err != nil {
			t.Fatalf("ListObjects after DeleteObject recovery: %v", err)
		}
		if len(loi.Objects) != 0 {
			t.Fatalf("ListObjects after DeleteObject recovery returned %+v", loi.Objects)
		}
	})
}
