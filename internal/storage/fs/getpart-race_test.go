// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func openGetPartFS(t *testing.T) (*FSObjects, string) {
	t.Helper()
	root := t.TempDir()
	layer, err := New(context.Background(), root, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	obj := layer.(*FSObjects)
	t.Cleanup(func() { _ = obj.Shutdown(context.Background()) })
	return obj, root
}

func initGetPartFSUpload(t *testing.T, obj *FSObjects, bucket, object, versionID string) (types.MultipartInitiation, types.ObjectOptions, types.ObjectOptions) {
	t.Helper()
	initiated := time.Date(2026, 12, 25, 1, 2, 3, 456789, time.UTC)
	uploadOpts := multipartIdentityOptions(t, multipartIdentityCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}, versionID, initiated)
	initiation, err := obj.NewMultipartUpload(context.Background(), bucket, object, uploadOpts)
	if err != nil {
		t.Fatal(err)
	}
	readOpts := types.ObjectOptions{}
	if versionID != "" {
		readOpts.VersionID = versionID
	}
	return initiation, uploadOpts, readOpts
}

func putGetPartFSPart(t *testing.T, obj *FSObjects, bucket, object, uploadID string, number int, payload []byte) types.PartInfo {
	t.Helper()
	part, err := obj.PutObjectPart(context.Background(), bucket, object, uploadID, number,
		multipartIdentityReader(t, number, checksum.CRC64NVME, payload, nil, int64(len(payload))), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return part
}

func readGetPart(t *testing.T, gr *types.GetObjectReader) ([]byte, types.ObjectInfo) {
	t.Helper()
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	return body, gr.ObjInfo
}

func TestGetPartInProgressFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const versionID = "00000000-0000-0000-0000-000000000011"
	initiation, _, readOpts := initGetPartFSUpload(t, obj, bucket, object, versionID)
	first := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("small"))
	second := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 2, []byte("abcdefghij"))

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 2, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info := readGetPart(t, gr)
	if string(body) != "abcdefghij" {
		t.Fatalf("part body = %q", body)
	}
	if info.ETag != second.ETag || info.VersionID != versionID || info.Size != 10 || len(info.Parts) != 1 || info.Parts[0].Number != 2 {
		t.Fatalf("part info = %+v", info)
	}
	if info.UserDefined[checksum.UploadIdentityMetadataKey] == "" {
		t.Fatal("part info lost upload identity metadata")
	}

	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 2, &types.HTTPRangeSpec{Start: 2, End: 5}, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info = readGetPart(t, gr)
	if string(body) != "cdef" || info.ETag != second.ETag {
		t.Fatalf("range body=%q info=%+v", body, info)
	}

	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info = readGetPart(t, gr)
	if string(body) != "small" || info.ETag != first.ETag {
		t.Fatalf("part 1 body=%q info=%+v", body, info)
	}

	if _, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 99, nil, readOpts); err == nil {
		t.Fatal("unknown part succeeded")
	} else if _, ok := err.(types.NoSuchPart); !ok {
		t.Fatalf("unknown part error = %T %v, want NoSuchPart", err, err)
	}
	if _, err = obj.GetObjectPart(ctx, bucket, object, "missing-upload", 1, nil, readOpts); err == nil {
		t.Fatal("unknown upload succeeded")
	} else if _, ok := err.(types.InvalidUploadID); !ok {
		t.Fatalf("unknown upload error = %T %v, want InvalidUploadID", err, err)
	}

	conflict := readOpts
	conflict.VersionID = "00000000-0000-0000-0000-000000000012"
	if _, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, conflict); err == nil {
		t.Fatal("version conflict succeeded")
	} else if _, ok := err.(types.InvalidVersionID); !ok {
		t.Fatalf("version conflict error = %T %v, want InvalidVersionID", err, err)
	}
}

func TestGetPartMalformedIdentityAndSSECFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-bad", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("data"))
	metadataPath := types.PathJoin(obj.getUploadIDDir(bucket, object, initiation.UploadID), obj.metaJSONFile)
	metadata, err := readFSMultipartMetadata(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	delete(metadata.Meta, checksum.UploadIdentityMetadataKey)
	raw, err := json.Marshal(metadata)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFSMetadataAtomic(metadataPath, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts); err == nil {
		t.Fatal("upload without identity succeeded")
	}

	ssecOpts := types.ObjectOptions{UserDefined: map[string]string{crypto.MetaSealedKeySSEC: "sealed"}}
	ssec, err := obj.NewMultipartUpload(ctx, bucket, "ssec", ssecOpts)
	if err != nil {
		t.Fatal(err)
	}
	putGetPartFSPart(t, obj, bucket, "ssec", ssec.UploadID, 1, []byte("secret"))
	if _, err := obj.GetObjectPart(ctx, bucket, "ssec", ssec.UploadID, 1, nil, types.ObjectOptions{}); err == nil {
		t.Fatal("SSE-C GetPart succeeded")
	}
}

func TestGetPartCompletedOverwriteDeleteRestartFS(t *testing.T) {
	obj, root := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-complete", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const versionID = "00000000-0000-0000-0000-000000000021"
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, versionID)
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("completed-data"))
	completed, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts)
	if err != nil {
		t.Fatal(err)
	}
	if completed.UserDefined[checksum.UploadIdentityMetadataKey] == "" {
		t.Fatal("completed object has no upload identity")
	}

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info := readGetPart(t, gr)
	if string(body) != "completed-data" || info.ETag != part.ETag || info.VersionID != versionID {
		t.Fatalf("completed part body=%q info=%+v", body, info)
	}

	if err := obj.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	layer, err := New(ctx, root, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	obj = layer.(*FSObjects)
	defer obj.Shutdown(ctx)
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = readGetPart(t, gr)
	if string(body) != "completed-data" {
		t.Fatalf("restart completed body = %q", body)
	}

	if _, err := obj.PutObject(ctx, bucket, object, mustGetPutObjReader(t, strings.NewReader("overwritten"), 11, "", ""), types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts); err == nil {
		t.Fatal("FS historical completed part succeeded after overwrite")
	} else if _, ok := err.(types.InvalidUploadID); !ok {
		t.Fatalf("overwritten error = %T %v, want InvalidUploadID", err, err)
	}

	// Complete a fresh upload, then delete it; the persisted identity must fail explicitly.
	last, _, lastReadOpts := initGetPartFSUpload(t, obj, bucket, "deleted", "")
	lastPart := putGetPartFSPart(t, obj, bucket, "deleted", last.UploadID, 1, []byte("to-delete"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, "deleted", last.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(lastPart, checksum.CRC64NVME)}, types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.DeleteObject(ctx, bucket, "deleted", types.ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, "deleted", last.UploadID, 1, nil, lastReadOpts); err == nil {
		t.Fatal("deleted completed upload part succeeded")
	}
}

func TestGetPartRejectsNonConsecutiveCompletedFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-gap", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	state := checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Parts: []checksum.PartChecksum{
		{Number: 1, Size: 1, Digest: bytes.Repeat([]byte{1}, checksum.CRC64NVME.RawSize())},
		{Number: 3, Size: 1, Digest: bytes.Repeat([]byte{2}, checksum.CRC64NVME.RawSize())},
	}}
	encodedState, err := checksum.EncodePartState(state)
	if err != nil {
		t.Fatal(err)
	}
	const uploadID = "gap-upload"
	identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID: uploadID, Bucket: bucket, Object: object, Initiated: time.Now().UTC(), Completed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{
		checksum.PartStateMetadataKey:      encodedState,
		checksum.UploadIdentityMetadataKey: identity,
	}
	if _, err := obj.PutObject(ctx, bucket, object, mustGetPutObjReader(t, strings.NewReader("ab"), 2, "", ""), types.ObjectOptions{UserDefined: metadata}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, uploadID, 1, nil, types.ObjectOptions{}); err == nil {
		t.Fatal("non-consecutive completed part state succeeded")
	}
}

func TestGetPartPartReplacementIsolationFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-race", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	oldPayload := bytes.Repeat([]byte("old-generation-"), 64)
	oldPart := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, oldPayload)

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, 64)
	if _, err := io.ReadFull(gr, prefix); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prefix, oldPayload[:64]) {
		t.Fatalf("prefix = %q", prefix)
	}

	newPayload := bytes.Repeat([]byte("new-generation!"), 64)
	type putResult struct {
		part types.PartInfo
		err  error
	}
	done := make(chan putResult, 1)
	go func() {
		part, err := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 1,
			multipartIdentityReader(t, 1, checksum.CRC64NVME, newPayload, nil, int64(len(newPayload))), types.ObjectOptions{})
		done <- putResult{part, err}
	}()
	select {
	case result := <-done:
		t.Fatalf("replacement completed while reader active: %+v", result)
	case <-time.After(50 * time.Millisecond):
	}
	rest, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(prefix, rest...), oldPayload) || gr.ObjInfo.ETag != oldPart.ETag {
		t.Fatalf("active read mixed generations: len=%d etag=%q want %q", len(prefix)+len(rest), gr.ObjInfo.ETag, oldPart.ETag)
	}
	if err := gr.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatal(err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, newPayload) || info.ETag != result.part.ETag || info.ETag == oldPart.ETag {
			t.Fatalf("new generation body len=%d info=%+v want etag=%q", len(body), info, result.part.ETag)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not finish after reader close")
	}
}

func TestGetPartAbortWaitsForActiveReaderFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-abort", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, bytes.Repeat([]byte("a"), 1024))
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(gr, make([]byte, 16)); err != nil {
		t.Fatal(err)
	}
	abortDone := make(chan error, 1)
	go func() {
		abortDone <- obj.AbortMultipartUpload(ctx, bucket, object, initiation.UploadID, types.ObjectOptions{})
	}()
	select {
	case err := <-abortDone:
		t.Fatalf("abort completed while reader active: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := gr.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-abortDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("abort did not finish after reader close")
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts); err == nil {
		t.Fatal("aborted upload still readable")
	}
}

func TestGetPartCompletedReaderConditionalFS(t *testing.T) {
	// Ensure completed metadata remains usable with a condition callback evaluated
	// before streaming, and that a false condition prevents body access.
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-cond", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("cond-data"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	readOpts.CheckPrecondFn = func(types.ObjectInfo) bool { return true }
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if gr != nil {
		gr.Close()
	}
	if !types.IsErrPreconditionFailed(err) {
		t.Fatalf("precondition error = %T %v, want PreConditionFailed", err, err)
	}
}

func TestGetPartCompleteWaitsForActiveReaderFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-complete-race", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	payload := bytes.Repeat([]byte("c"), 1024)
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, 16)
	if _, err := io.ReadFull(gr, prefix); err != nil {
		t.Fatal(err)
	}
	completeDone := make(chan error, 1)
	go func() {
		_, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts)
		completeDone <- err
	}()
	select {
	case err := <-completeDone:
		t.Fatalf("complete finished while reader active: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	rest, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(prefix, rest...), payload) {
		t.Fatal("active read changed bytes during completion")
	}
	if err := gr.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-completeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("completion did not finish after reader close")
	}
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := readGetPart(t, gr)
	if !bytes.Equal(body, payload) {
		t.Fatal("completed read changed bytes")
	}
}

func TestGetPartCompletedInvalidRangeReleasesLocksFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-invalid-range", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("range-data"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, &types.HTTPRangeSpec{Start: 100, End: 200}, readOpts); err == nil {
		t.Fatal("completed invalid range succeeded")
	}
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("locks leaked after invalid range: %v", err)
	}
	body, _ := readGetPart(t, gr)
	if string(body) != "range-data" {
		t.Fatalf("body after invalid range = %q", body)
	}
}
