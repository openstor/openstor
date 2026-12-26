// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package fs

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/crypto"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func waitForFSLockHeld(t *testing.T, lock storagelock.RWLocker, label string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := lock.GetLock(context.Background(), newShortTimeout()); err != nil {
			return
		}
		lock.Unlock()
		runtime.Gosched()
	}
	t.Fatalf("%s write lock was never held", label)
}

func newShortTimeout() *storagelock.DynamicTimeout {
	return storagelock.NewDynamicTimeout(20*time.Millisecond, 10*time.Millisecond)
}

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

func assertGetPartGenerationFS(t *testing.T, info types.ObjectInfo, partNumber int, payload []byte) {
	t.Helper()
	state, ok, err := multipartDecodePartStateForTest(info.UserDefined)
	if err != nil || !ok {
		t.Fatalf("decode part state: %v found=%v metadata=%v", err, ok, info.UserDefined)
	}
	var selected []byte
	for _, part := range state.Parts {
		if part.Number == partNumber {
			selected = part.Digest
			if part.Size != int64(len(payload)) {
				t.Fatalf("part %d checksum size = %d, want %d", partNumber, part.Size, len(payload))
			}
		}
	}
	if selected == nil {
		t.Fatalf("part %d missing from checksum state %+v", partNumber, state)
	}
	h := checksum.CRC64NVME.New()
	_, _ = h.Write(payload)
	if got, want := base64.StdEncoding.EncodeToString(selected), base64.StdEncoding.EncodeToString(h.Sum(nil)); got != want {
		t.Fatalf("part %d selected checksum = %q, want %q for payload %q", partNumber, got, want, payload)
	}
}

func multipartDecodePartStateForTest(metadata map[string]string) (checksum.PartState, bool, error) {
	for key, value := range metadata {
		if strings.EqualFold(key, checksum.PartStateMetadataKey) {
			state, err := checksum.DecodePartState(value)
			return state, true, err
		}
	}
	return checksum.PartState{}, false, nil
}

func copyFSDir(t *testing.T, src, dst string) {
	t.Helper()
	if err := os.MkdirAll(dst, 0755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		srcPath := types.PathJoin(src, entry.Name())
		dstPath := types.PathJoin(dst, entry.Name())
		if entry.IsDir() {
			copyFSDir(t, srcPath, dstPath)
			continue
		}
		in, err := os.Open(srcPath)
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.Create(dstPath)
		if err != nil {
			in.Close()
			t.Fatal(err)
		}
		if _, err = io.Copy(out, in); err != nil {
			in.Close()
			out.Close()
			t.Fatal(err)
		}
		if err = out.Close(); err != nil {
			in.Close()
			t.Fatal(err)
		}
		if err = in.Close(); err != nil {
			t.Fatal(err)
		}
	}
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

func TestGetPartZeroLengthPartFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-zero", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte{})

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("in-progress zero-length GetPart: %v", err)
	}
	body, info := readGetPart(t, gr)
	if len(body) != 0 || info.Size != 0 || info.ETag != part.ETag {
		t.Fatalf("in-progress zero-length body=%q info=%+v etag=%q", body, info, part.ETag)
	}
	assertGetPartGenerationFS(t, info, 1, nil)
	for _, rs := range []*types.HTTPRangeSpec{
		{Start: 0, End: 0},
		{IsSuffixLength: true, Start: -5},
	} {
		if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, rs, readOpts); err != types.ErrInvalidRange {
			t.Fatalf("in-progress zero-length range %+v error = %T %v, want InvalidRange", rs, err, err)
		}
	}

	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("completed zero-length GetPart: %v", err)
	}
	body, info = readGetPart(t, gr)
	if len(body) != 0 || info.Size != 0 || info.ETag != part.ETag {
		t.Fatalf("completed zero-length body=%q info=%+v etag=%q", body, info, part.ETag)
	}
	assertGetPartGenerationFS(t, info, 1, nil)
	for _, rs := range []*types.HTTPRangeSpec{
		{Start: 0, End: 0},
		{IsSuffixLength: true, Start: -5},
	} {
		if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, rs, readOpts); err != types.ErrInvalidRange {
			t.Fatalf("completed zero-length range %+v error = %T %v, want InvalidRange", rs, err, err)
		}
	}
}

func TestGetPartInProgressGenerationAuthoritativeFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-generation", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	oldPayload := []byte("old-generation-data")
	newPayload := []byte("new-generation-data")
	if len(oldPayload) != len(newPayload) {
		t.Fatal("test payload lengths must match")
	}
	oldPart := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, oldPayload)
	newPart := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, newPayload)
	uploadDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
	oldPath := types.PathJoin(uploadDir, obj.encodePartFile(1, oldPart.ETag, int64(len(oldPayload))))
	newPath := types.PathJoin(uploadDir, obj.encodePartFile(1, newPart.ETag, int64(len(newPayload))))
	if _, err := os.Stat(oldPath); err != nil {
		t.Fatalf("old part generation missing: %v", err)
	}
	if _, err := os.Stat(newPath); err != nil {
		t.Fatalf("new part generation missing: %v", err)
	}

	// Out-of-order mtimes: the retained old generation must not win.
	future := time.Now().Add(24 * time.Hour)
	if err := os.Chtimes(oldPath, future, future); err != nil {
		t.Fatal(err)
	}
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info := readGetPart(t, gr)
	if !bytes.Equal(body, newPayload) || info.ETag != newPart.ETag || info.ETag == oldPart.ETag {
		t.Fatalf("out-of-order mtime read mixed generations: body=%q etag=%q want etag=%q", body, info.ETag, newPart.ETag)
	}
	assertGetPartGenerationFS(t, info, 1, newPayload)

	// Tied mtimes: selection must still be driven by persisted part metadata.
	tied := time.Now().Add(48 * time.Hour).Round(0)
	if err := os.Chtimes(oldPath, tied, tied); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newPath, tied, tied); err != nil {
		t.Fatal(err)
	}
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info = readGetPart(t, gr)
	if !bytes.Equal(body, newPayload) || info.ETag != newPart.ETag {
		t.Fatalf("tied mtime read mixed generations: body=%q etag=%q want etag=%q", body, info.ETag, newPart.ETag)
	}
	assertGetPartGenerationFS(t, info, 1, newPayload)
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
	if gr.ObjInfo.ETag != oldPart.ETag {
		t.Fatalf("active reader etag = %q, want %q", gr.ObjInfo.ETag, oldPart.ETag)
	}
	assertGetPartGenerationFS(t, gr.ObjInfo, 1, oldPayload)

	newPayload := bytes.Repeat([]byte("new-generation!"), 64)
	type putResult struct {
		part types.PartInfo
		err  error
	}
	done := make(chan putResult, 1)
	writerStarted := make(chan struct{})
	go func() {
		close(writerStarted)
		part, err := obj.PutObjectPart(ctx, bucket, object, initiation.UploadID, 1,
			multipartIdentityReader(t, 1, checksum.CRC64NVME, newPayload, nil, int64(len(newPayload))), types.ObjectOptions{})
		done <- putResult{part, err}
	}()
	<-writerStarted
	// The writer acquires the upload lock and then blocks on the part write
	// lock held by the active reader.
	waitForFSLockHeld(t, obj.newMultipartUploadLock(bucket, object, initiation.UploadID), "upload")
	probeLock := obj.newMultipartPartLock(bucket, object, initiation.UploadID, 1)
	if _, err := probeLock.GetLock(ctx, newShortTimeout()); err == nil {
		probeLock.Unlock()
		t.Fatal("part write lock succeeded while active reader held part lock")
	}
	rest, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(prefix, rest...), oldPayload) || gr.ObjInfo.ETag != oldPart.ETag {
		t.Fatalf("active read mixed generations: len=%d etag=%q want %q", len(prefix)+len(rest), gr.ObjInfo.ETag, oldPart.ETag)
	}
	assertGetPartGenerationFS(t, gr.ObjInfo, 1, oldPayload)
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
		assertGetPartGenerationFS(t, info, 1, newPayload)
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not finish after reader close")
	}
}

func TestGetPartCompletedResidualUploadDirectoryFS(t *testing.T) {
	obj, root := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-residual", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("completed-data"))
	uploadDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
	residualDir := t.TempDir()
	copyFSDir(t, uploadDir, residualDir)
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}

	// Simulate a crash after object commit but before upload-directory purge:
	// the residual upload metadata and retained part file still exist.
	copyFSDir(t, residualDir, uploadDir)
	partFile := types.PathJoin(uploadDir, obj.encodePartFile(1, part.ETag, int64(len("completed-data"))))
	if err := os.WriteFile(partFile, []byte("stale-residual-"), 0644); err != nil {
		t.Fatal(err)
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

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("residual upload directory broke completed GetPart: %v", err)
	}
	body, info := readGetPart(t, gr)
	if string(body) != "completed-data" || info.ETag != part.ETag {
		t.Fatalf("residual completed read body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
	}
	encoded := multipart.MetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey)
	identity, err := checksum.DecodeUploadIdentity(encoded)
	if err != nil || !identity.Completed {
		t.Fatalf("residual completed identity = %+v, %v; want COMPLETED", identity, err)
	}
	assertGetPartGenerationFS(t, info, 1, []byte("completed-data"))
}

func TestGetPartPersistedCompletedMarkerResidualDirectoryFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-marker", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("marker-data"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	completed, err := obj.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	uploadDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		t.Fatal(err)
	}
	completedMeta := newFSMetaV1()
	completedMeta.Meta = types.CloneMSS(completed.UserDefined)
	completedMeta.Meta["etag"] = completed.ETag
	completedMeta.Parts = completed.Parts
	raw, err := json.Marshal(completedMeta)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFSMetadataAtomic(types.PathJoin(uploadDir, obj.metaJSONFile), raw); err != nil {
		t.Fatal(err)
	}
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("persisted completed marker residual directory: %v", err)
	}
	body, info := readGetPart(t, gr)
	if string(body) != "marker-data" || info.ETag != part.ETag {
		t.Fatalf("marker read body=%q etag=%q", body, info.ETag)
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
	abortStarted := make(chan struct{})
	go func() {
		close(abortStarted)
		abortDone <- obj.AbortMultipartUpload(ctx, bucket, object, initiation.UploadID, types.ObjectOptions{})
	}()
	<-abortStarted
	waitForFSLockHeld(t, obj.newMultipartUploadLock(bucket, object, initiation.UploadID), "abort upload")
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
	completeStarted := make(chan struct{})
	go func() {
		close(completeStarted)
		_, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts)
		completeDone <- err
	}()
	<-completeStarted
	waitForFSLockHeld(t, obj.newMultipartUploadLock(bucket, object, initiation.UploadID), "complete upload")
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
	writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := obj.PutObject(writeCtx, bucket, object, mustGetPutObjReader(t, strings.NewReader("write-after-invalid-range"), int64(len("write-after-invalid-range")), "", ""), types.ObjectOptions{}); err != nil {
		t.Fatalf("write blocked after invalid range: %v", err)
	}
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err == nil {
		gr.Close()
		t.Fatal("completed GetPart succeeded after overwrite")
	}
	if _, ok := err.(types.InvalidUploadID); !ok {
		t.Fatalf("overwritten completed error = %T %v, want InvalidUploadID", err, err)
	}
}

func TestGetPartInProgressInvalidRangeReleasesLocksFS(t *testing.T) {
	obj, _ := openGetPartFS(t)
	ctx := context.Background()
	const bucket, object = "getpart-invalid-range-progress", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
	putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("range-data"))
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, &types.HTTPRangeSpec{Start: 100, End: 200}, readOpts); err == nil {
		t.Fatal("in-progress invalid range succeeded")
	}
	abortCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := obj.AbortMultipartUpload(abortCtx, bucket, object, initiation.UploadID, types.ObjectOptions{}); err != nil {
		t.Fatalf("abort blocked after in-progress invalid range: %v", err)
	}
}

func TestGetPartCompletionPublicationFailureAndCrashWindowFS(t *testing.T) {
	t.Run("publication-failure-keeps-upload-active", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-publish-fail", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("active-part-before-publication")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)

		// Force the final data rename to fail after metadata has been prepared.
		objectPath := types.PathJoin(root, bucket, object)
		if err := os.MkdirAll(objectPath, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(types.PathJoin(objectPath, "blocker"), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err == nil {
			t.Fatal("completion succeeded despite publication failure")
		}

		metadataPath := types.PathJoin(obj.getUploadIDDir(bucket, object, initiation.UploadID), obj.metaJSONFile)
		metadata, err := readFSMultipartMetadata(metadataPath)
		if err != nil {
			t.Fatalf("read upload metadata after failed completion: %v", err)
		}
		rawIdentity, found, err := multipart.Identity(metadata.Meta, bucket, object, initiation.UploadID)
		if err != nil || !found {
			t.Fatalf("failed completion upload identity found=%v err=%v metadata=%v", found, err, metadata.Meta)
		}
		if rawIdentity.Completed {
			t.Fatal("failed completion left the active upload marked COMPLETED")
		}

		gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("active part unreadable after failed completion: %T %v", err, err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("active part after failed completion body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}

		if err := os.RemoveAll(objectPath); err != nil {
			t.Fatal(err)
		}
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatalf("completion retry failed: %v", err)
		}
		gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("completed part unreadable after retry: %v", err)
		}
		body, info = readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("completed part after retry body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
	})

	t.Run("residual-pre-marker-crash-window", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-crash-window", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("published-before-marker")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)

		uploadDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
		preMarkerDir := t.TempDir()
		copyFSDir(t, uploadDir, preMarkerDir)
		preMetadata, err := readFSMultipartMetadata(types.PathJoin(preMarkerDir, obj.metaJSONFile))
		if err != nil {
			t.Fatal(err)
		}
		preIdentity, found, err := multipart.Identity(preMetadata.Meta, bucket, object, initiation.UploadID)
		if err != nil || !found || preIdentity.Completed {
			t.Fatalf("pre-marker upload identity = %+v found=%v err=%v", preIdentity, found, err)
		}

		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatal(err)
		}

		// Simulate a crash after object publication but before the completion
		// marker is persisted or the upload directory is purged.
		if err := os.MkdirAll(uploadDir, 0755); err != nil {
			t.Fatal(err)
		}
		copyFSDir(t, preMarkerDir, uploadDir)
		restored, err := readFSMultipartMetadata(types.PathJoin(uploadDir, obj.metaJSONFile))
		if err != nil {
			t.Fatal(err)
		}
		restoredIdentity, found, err := multipart.Identity(restored.Meta, bucket, object, initiation.UploadID)
		if err != nil || !found || restoredIdentity.Completed {
			t.Fatalf("restored residual identity = %+v found=%v err=%v", restoredIdentity, found, err)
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

		gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("completed read through crash window failed: %T %v", err, err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("crash-window completed body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
		encoded := multipart.MetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey)
		identity, err := checksum.DecodeUploadIdentity(encoded)
		if err != nil || !identity.Completed {
			t.Fatalf("crash-window identity = %+v err=%v; want COMPLETED", identity, err)
		}
	})
}
