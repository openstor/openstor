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

func writeUploadCompletionStateRaw(t *testing.T, metadataPath, state string) []byte {
	t.Helper()
	raw, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	completion, err := json.Marshal(map[string]any{"version": 1, "state": state})
	if err != nil {
		t.Fatal(err)
	}
	document["completion"] = completion
	updated, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFSMetadataAtomic(metadataPath, updated); err != nil {
		t.Fatal(err)
	}
	return updated
}

func uploadCompletionStateRaw(t *testing.T, metadataPath string) string {
	t.Helper()
	raw, err := os.ReadFile(metadataPath)
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Completion *struct {
			Version int    `json:"version"`
			State   string `json:"state"`
		} `json:"completion"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	if document.Completion == nil {
		return ""
	}
	if document.Completion.Version != 1 {
		t.Fatalf("upload completion state version = %d, want 1", document.Completion.Version)
	}
	return document.Completion.State
}

func snapshotUploadDir(t *testing.T, obj *FSObjects, bucket, object, uploadID string) string {
	t.Helper()
	snapshot := t.TempDir()
	copyFSDir(t, obj.getUploadIDDir(bucket, object, uploadID), snapshot)
	return snapshot
}

// restorePublishingResidual reconstructs the durable state left by a crash
// after completion publication began but before the final COMPLETED upload
// marker was persisted. The object publication marker has already been
// removed, so the current object is the authoritative publication witness.
func restorePublishingResidual(t *testing.T, obj *FSObjects, bucket, object, uploadID, snapshot string) {
	t.Helper()
	uploadDir := obj.getUploadIDDir(bucket, object, uploadID)
	if err := os.RemoveAll(uploadDir); err != nil {
		t.Fatal(err)
	}
	copyFSDir(t, snapshot, uploadDir)
	writeUploadCompletionStateRaw(t, types.PathJoin(uploadDir, obj.metaJSONFile), "publishing")
}

func restorePublishingResidualWithoutState(t *testing.T, obj *FSObjects, bucket, object, uploadID, snapshot string) {
	t.Helper()
	uploadDir := obj.getUploadIDDir(bucket, object, uploadID)
	if err := os.RemoveAll(uploadDir); err != nil {
		t.Fatal(err)
	}
	copyFSDir(t, snapshot, uploadDir)
}

func removeCompletedUploadLedgerFS(t *testing.T, root string) {
	t.Helper()
	if err := os.RemoveAll(types.PathJoin(root, types.OpenStorMetaBucket, "completed-multipart")); err != nil {
		t.Fatal(err)
	}
}

func reopenGetPartFS(t *testing.T, obj *FSObjects, root string) *FSObjects {
	t.Helper()
	ctx := context.Background()
	if err := obj.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	layer, err := New(ctx, root, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	reopened := layer.(*FSObjects)
	t.Cleanup(func() { _ = reopened.Shutdown(context.Background()) })
	return reopened
}

func readObjectPayloadFS(t *testing.T, obj *FSObjects, bucket, object string) ([]byte, types.ObjectInfo) {
	t.Helper()
	gr, err := obj.GetObjectNInfo(context.Background(), bucket, object, nil, nil, types.NoLock, types.ObjectOptions{})
	if err != nil {
		t.Fatalf("GetObjectNInfo(%s/%s): %v", bucket, object, err)
	}
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	return body, gr.ObjInfo
}

func decodeUploadIdentityFS(t *testing.T, info types.ObjectInfo) checksum.UploadIdentity {
	t.Helper()
	encoded := multipart.MetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey)
	identity, err := checksum.DecodeUploadIdentity(encoded)
	if err != nil {
		t.Fatalf("decode completed authorization identity: %v", err)
	}
	return identity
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
	removeCompletedUploadLedgerFS(t, root)

	// Simulate a crash after object publication but before the final upload
	// COMPLETED marker: the publishing-state metadata and retained part file
	// still exist beside the published object.
	copyFSDir(t, residualDir, uploadDir)
	writeUploadCompletionStateRaw(t, types.PathJoin(uploadDir, obj.metaJSONFile), "publishing")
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
		if state := uploadCompletionStateRaw(t, metadataPath); state != "active" {
			t.Fatalf("failed completion upload completion state = %q, want active", state)
		}
		markerPath := types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, "completion.pending")
		if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
			t.Fatalf("failed completion left durable publication marker err=%v", statErr)
		}
		if info, err := os.Stat(objectPath); err != nil || !info.IsDir() {
			t.Fatalf("fresh publication failure replaced blocker with object data info=%v err=%v", info, err)
		}
		if _, err := os.Stat(types.PathJoin(objectPath, "blocker")); err != nil {
			t.Fatalf("fresh publication failure removed blocker: %v", err)
		}
		if _, err := os.Stat(types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, obj.metaJSONFile)); !os.IsNotExist(err) {
			t.Fatalf("fresh publication failure falsely created object metadata err=%v", err)
		}

		gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("active part unreadable after failed completion: %T %v", err, err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("active part after failed completion body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, payload)
		obj = reopenGetPartFS(t, obj, root)
		gr, err = obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("restart active part unreadable after failed completion: %T %v", err, err)
		}
		body, info = readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("restart active part body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, payload)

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
		removeCompletedUploadLedgerFS(t, root)

		// Simulate a crash after object publication but before the completion
		// marker is persisted or the upload directory is purged. The durable
		// publication-in-progress state was persisted before publication.
		if err := os.MkdirAll(uploadDir, 0755); err != nil {
			t.Fatal(err)
		}
		copyFSDir(t, preMarkerDir, uploadDir)
		writeUploadCompletionStateRaw(t, types.PathJoin(uploadDir, obj.metaJSONFile), "publishing")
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
		assertGetPartGenerationFS(t, info, 1, payload)
		encoded := multipart.MetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey)
		identity, err := checksum.DecodeUploadIdentity(encoded)
		if err != nil || !identity.Completed {
			t.Fatalf("crash-window identity = %+v err=%v; want COMPLETED", identity, err)
		}
	})
}

func TestGetPartCompletionTransactionFS(t *testing.T) {
	t.Run("fresh-object-publication-failure-creates-nothing", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-fresh-fail", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("fresh-active-part")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
		uploadMetaPath := types.PathJoin(obj.getUploadIDDir(bucket, object, initiation.UploadID), obj.metaJSONFile)
		bucketDir := types.PathJoin(root, bucket)
		if err := os.Chmod(bucketDir, 0555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(bucketDir, 0755) }()
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err == nil {
			_ = os.Chmod(bucketDir, 0755)
			t.Fatal("fresh completion succeeded despite publication failure")
		}
		if err := os.Chmod(bucketDir, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(types.PathJoin(root, bucket, object)); !os.IsNotExist(err) {
			t.Fatalf("fresh publication failure created object data err=%v", err)
		}
		if _, err := os.Stat(types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, obj.metaJSONFile)); !os.IsNotExist(err) {
			t.Fatalf("fresh publication failure created object metadata err=%v", err)
		}
		markerPath := types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, "completion.pending")
		if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
			t.Fatalf("fresh publication failure left marker err=%v", err)
		}
		if state := uploadCompletionStateRaw(t, uploadMetaPath); state != "active" {
			t.Fatalf("fresh publication failure upload state = %q, want active", state)
		}
		gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("fresh failed upload unreadable: %T %v", err, err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("fresh active part body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, payload)
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatalf("fresh completion retry: %v", err)
		}
		if body, info := readObjectPayloadFS(t, obj, bucket, object); !bytes.Equal(body, payload) || info.ETag == "" {
			t.Fatalf("fresh completion retry object body=%q etag=%q", body, info.ETag)
		}
	})

	t.Run("overwrite-publication-failure-keeps-active-and-old-object", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-overwrite-fail", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		oldPayload := []byte("old-object-payload-must-stay-consistent-and-long")
		oldInfo, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(oldPayload), int64(len(oldPayload)), types.MD5Hash(oldPayload), ""), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}

		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		newPayload := []byte("new-active-part")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, newPayload)
		uploadMetaPath := types.PathJoin(obj.getUploadIDDir(bucket, object, initiation.UploadID), obj.metaJSONFile)

		// Force publication over the existing object to fail: the bucket
		// directory is read-only, so replacing the old data is impossible.
		bucketDir := types.PathJoin(root, bucket)
		if err := os.Chmod(bucketDir, 0555); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = os.Chmod(bucketDir, 0755) }()
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err == nil {
			_ = os.Chmod(bucketDir, 0755)
			t.Fatal("completion succeeded despite overwrite publication failure")
		}
		if err := os.Chmod(bucketDir, 0755); err != nil {
			t.Fatal(err)
		}

		metadata, err := readFSMultipartMetadata(uploadMetaPath)
		if err != nil {
			t.Fatalf("read upload metadata: %v", err)
		}
		identity, found, err := multipart.Identity(metadata.Meta, bucket, object, initiation.UploadID)
		if err != nil || !found || identity.Completed {
			t.Fatalf("failed overwrite completion upload identity = %+v found=%v err=%v, want ACTIVE", identity, found, err)
		}

		// The active upload must remain readable as its own complete generation.
		gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("active upload unreadable after overwrite failure: %T %v", err, err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, newPayload) || info.ETag != part.ETag {
			t.Fatalf("active GetPart mixed generations: body=%q etag=%q want body=%q etag=%q", body, info.ETag, newPayload, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, newPayload)
		if activeIdentity := decodeUploadIdentityFS(t, info); activeIdentity.Completed {
			t.Fatal("failed overwrite classified active upload as COMPLETED")
		}

		// The old object must retain its exact generation: bytes, size and ETag.
		oldBody, oldAfter := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(oldBody, oldPayload) || oldAfter.ETag != oldInfo.ETag || oldAfter.Size != oldInfo.Size {
			t.Fatalf("failed overwrite mixed object generations: body=%q etag=%q/%q size=%d/%d", oldBody, oldAfter.ETag, oldInfo.ETag, oldAfter.Size, oldInfo.Size)
		}
		if state := uploadCompletionStateRaw(t, uploadMetaPath); state != "active" {
			t.Fatalf("upload completion state after overwrite failure = %q, want active", state)
		}
		markerPath := types.PathJoin(root, types.OpenStorMetaBucket, types.BucketMetaPrefix, bucket, object, "completion.pending")
		if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
			t.Fatalf("overwrite failure left publication marker err=%v", statErr)
		}

		// Restart must preserve the active upload and old object consistently.
		obj = reopenGetPartFS(t, obj, root)
		gr, err = obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("restart active upload unreadable after overwrite failure: %T %v", err, err)
		}
		body, info = readGetPart(t, gr)
		if !bytes.Equal(body, newPayload) || info.ETag != part.ETag {
			t.Fatalf("restart active GetPart mixed generations: body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, newPayload)
		restartOldBody, restartOldInfo := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(restartOldBody, oldPayload) || restartOldInfo.ETag != oldInfo.ETag {
			t.Fatalf("restart changed failed-overwrite object: body=%q etag=%q want etag=%q", restartOldBody, restartOldInfo.ETag, oldInfo.ETag)
		}

		// Retrying completion from the restored active state must publish cleanly.
		completed, err := obj.CompleteMultipartUpload(context.Background(), bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts)
		if err != nil {
			t.Fatalf("completion retry after overwrite failure: %v", err)
		}
		gr, err = obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("completed GetPart after retry: %v", err)
		}
		body, info = readGetPart(t, gr)
		if !bytes.Equal(body, newPayload) || info.ETag != part.ETag {
			t.Fatalf("completed retry GetPart body=%q etag=%q want etag=%q", body, info.ETag, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, newPayload)
		if completedIdentity := decodeUploadIdentityFS(t, info); !completedIdentity.Completed {
			t.Fatal("completed retry did not resolve COMPLETED identity")
		}
		replacedBody, replacedInfo := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(replacedBody, newPayload) || replacedInfo.ETag != completed.ETag {
			t.Fatalf("completed retry object body=%q etag=%q/%q", replacedBody, replacedInfo.ETag, completed.ETag)
		}
	})

	t.Run("publishing-crash-residual-success", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-publishing-success", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("published-before-completed-marker")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
		uploadDir := obj.getUploadIDDir(bucket, object, initiation.UploadID)
		snapshot := snapshotUploadDir(t, obj, bucket, object, initiation.UploadID)
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatal(err)
		}
		removeCompletedUploadLedgerFS(t, root)

		restorePublishingResidual(t, obj, bucket, object, initiation.UploadID, snapshot)
		// Corrupt the residual active part payload so a completed read must use
		// the published object generation, never the stale active part file.
		partFile := types.PathJoin(uploadDir, obj.encodePartFile(1, part.ETag, int64(len(payload))))
		if err := os.WriteFile(partFile, []byte("stale-active-residual-bytes"), 0644); err != nil {
			t.Fatal(err)
		}
		obj = reopenGetPartFS(t, obj, root)

		var authorizedInfo types.ObjectInfo
		authCalled := false
		readOpts.AuthorizeReadFn = func(info types.ObjectInfo) bool {
			authCalled = true
			authorizedInfo = info
			return false
		}
		gr, err := obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err != nil {
			t.Fatalf("publishing crash residual completed read failed: %T %v", err, err)
		}
		body, info := readGetPart(t, gr)
		if !bytes.Equal(body, payload) || info.ETag != part.ETag {
			t.Fatalf("publishing crash residual body=%q etag=%q want payload=%q etag=%q", body, info.ETag, payload, part.ETag)
		}
		assertGetPartGenerationFS(t, info, 1, payload)
		if identity := decodeUploadIdentityFS(t, info); !identity.Completed {
			t.Fatal("publishing crash residual was not resolved as COMPLETED")
		}
		if !authCalled {
			t.Fatal("publishing crash residual did not authorize the completed identity")
		}
		if authIdentity := decodeUploadIdentityFS(t, authorizedInfo); !authIdentity.Completed {
			t.Fatalf("publishing crash residual authorization identity = %+v, want COMPLETED", authIdentity)
		}
	})

	t.Run("publishing-crash-overwrite-fails-closed", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-publishing-overwrite", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("completed-before-completed-marker")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
		snapshot := snapshotUploadDir(t, obj, bucket, object, initiation.UploadID)
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatal(err)
		}
		removeCompletedUploadLedgerFS(t, root)
		restorePublishingResidual(t, obj, bucket, object, initiation.UploadID, snapshot)

		newerPayload := []byte("newer-current-object")
		newer, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(newerPayload), int64(len(newerPayload)), "", ""), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		obj = reopenGetPartFS(t, obj, root)

		var authorizedInfo types.ObjectInfo
		authCalled := false
		readOpts.AuthorizeReadFn = func(info types.ObjectInfo) bool {
			authCalled = true
			authorizedInfo = info
			return false
		}
		gr, err := obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err == nil {
			body, info := readGetPart(t, gr)
			t.Fatalf("publishing crash plus overwrite served stale part: body=%q etag=%q want explicit failure", body, info.ETag)
		}
		if _, ok := err.(types.InvalidUploadID); !ok {
			t.Fatalf("publishing crash plus overwrite error = %T %v, want InvalidUploadID", err, err)
		}
		if !authCalled {
			t.Fatal("publishing crash plus overwrite error did not authorize completed identity")
		}
		if authIdentity := decodeUploadIdentityFS(t, authorizedInfo); !authIdentity.Completed {
			t.Fatalf("publishing crash plus overwrite authorization identity = %+v, want COMPLETED", authIdentity)
		}
		if strings.Contains(err.Error(), string(payload)) {
			t.Fatal("publishing crash error leaked stale payload")
		}

		objectBody, objectInfo := readObjectPayloadFS(t, obj, bucket, object)
		if !bytes.Equal(objectBody, newerPayload) || objectInfo.ETag != newer.ETag {
			t.Fatalf("publishing crash overwrite object changed: body=%q etag=%q want body=%q etag=%q", objectBody, objectInfo.ETag, newerPayload, newer.ETag)
		}
	})

	t.Run("restored-precompletion-snapshot-overwrite-fails-closed", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-precompletion-snapshot", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("completed-before-snapshot-reset")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
		snapshot := snapshotUploadDir(t, obj, bucket, object, initiation.UploadID)
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatal(err)
		}
		// Restoring the pre-completion upload directory snapshot must not make a
		// previously published upload active again.
		restorePublishingResidualWithoutState(t, obj, bucket, object, initiation.UploadID, snapshot)
		newerPayload := []byte("newer-current-object-after-snapshot")
		newer, err := obj.PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, bytes.NewReader(newerPayload), int64(len(newerPayload)), types.MD5Hash(newerPayload), ""), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		obj = reopenGetPartFS(t, obj, root)
		var authorizedInfo types.ObjectInfo
		authCalled := false
		readOpts.AuthorizeReadFn = func(info types.ObjectInfo) bool {
			authCalled = true
			authorizedInfo = info
			return false
		}
		gr, err := obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err == nil {
			body, info := readGetPart(t, gr)
			t.Fatalf("restored pre-completion snapshot served stale part: body=%q etag=%q want explicit failure", body, info.ETag)
		}
		if _, ok := err.(types.InvalidUploadID); !ok {
			t.Fatalf("restored pre-completion snapshot error = %T %v, want InvalidUploadID", err, err)
		}
		if !authCalled || !decodeUploadIdentityFS(t, authorizedInfo).Completed {
			t.Fatal("restored pre-completion snapshot did not authorize as COMPLETED")
		}
		if body, info := readObjectPayloadFS(t, obj, bucket, object); !bytes.Equal(body, newerPayload) || info.ETag != newer.ETag {
			t.Fatalf("restored pre-completion snapshot changed newer object body=%q etag=%q want etag=%q", body, info.ETag, newer.ETag)
		}
	})

	t.Run("publishing-crash-delete-fails-closed", func(t *testing.T) {
		obj, root := openGetPartFS(t)
		ctx := context.Background()
		const bucket, object = "getpart-publishing-delete", "key"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		initiation, uploadOpts, readOpts := initGetPartFSUpload(t, obj, bucket, object, "")
		payload := []byte("completed-before-delete")
		part := putGetPartFSPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
		snapshot := snapshotUploadDir(t, obj, bucket, object, initiation.UploadID)
		if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
			[]types.CompletePart{multipartIdentityCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
			t.Fatal(err)
		}
		removeCompletedUploadLedgerFS(t, root)
		restorePublishingResidual(t, obj, bucket, object, initiation.UploadID, snapshot)
		if _, err := obj.DeleteObject(ctx, bucket, object, types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		obj = reopenGetPartFS(t, obj, root)

		var authorizedInfo types.ObjectInfo
		authCalled := false
		readOpts.AuthorizeReadFn = func(info types.ObjectInfo) bool {
			authCalled = true
			authorizedInfo = info
			return false
		}
		gr, err := obj.GetObjectPart(context.Background(), bucket, object, initiation.UploadID, 1, nil, readOpts)
		if err == nil {
			body, info := readGetPart(t, gr)
			t.Fatalf("publishing crash plus delete served stale part: body=%q etag=%q want explicit failure", body, info.ETag)
		}
		if _, ok := err.(types.InvalidUploadID); !ok {
			t.Fatalf("publishing crash plus delete error = %T %v, want InvalidUploadID", err, err)
		}
		if !authCalled {
			t.Fatal("publishing crash plus delete error did not authorize completed identity")
		}
		if authIdentity := decodeUploadIdentityFS(t, authorizedInfo); !authIdentity.Completed {
			t.Fatalf("publishing crash plus delete authorization identity = %+v, want COMPLETED", authIdentity)
		}
		if _, err := obj.GetObjectInfo(context.Background(), bucket, object, types.ObjectOptions{}); err == nil {
			t.Fatal("publishing crash plus delete revived deleted object")
		}
	})
}
