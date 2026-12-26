// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package xl

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/crypto"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func newXLShortTimeout() *storagelock.DynamicTimeout {
	return storagelock.NewDynamicTimeout(20*time.Millisecond, 10*time.Millisecond)
}

func getPartXLSet(t *testing.T, obj types.ObjectLayer, object string) *ErasureObjects {
	t.Helper()
	pools, ok := obj.(*ErasureServerPools)
	if !ok || len(pools.ServerPools) == 0 {
		t.Fatalf("unexpected XL fixture type %T", obj)
	}
	return pools.ServerPools[0].GetHashedSet(object)
}

func waitForXLLockHeld(t *testing.T, lock storagelock.RWLocker, label string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := lock.GetLock(context.Background(), newXLShortTimeout()); err != nil {
			return
		}
		lock.Unlock()
		runtime.Gosched()
	}
	t.Fatalf("%s write lock was never held", label)
}

func assertGetPartGenerationXL(t *testing.T, info types.ObjectInfo, partNumber int, payload []byte) {
	t.Helper()
	var encoded string
	for key, value := range info.UserDefined {
		if strings.EqualFold(key, checksum.PartStateMetadataKey) {
			encoded = value
		}
	}
	state, err := checksum.DecodePartState(encoded)
	if err != nil {
		t.Fatalf("decode part state: %v (%q)", err, encoded)
	}
	for _, part := range state.Parts {
		if part.Number != partNumber {
			continue
		}
		h := checksum.CRC64NVME.New()
		_, _ = h.Write(payload)
		if base64.StdEncoding.EncodeToString(part.Digest) != base64.StdEncoding.EncodeToString(h.Sum(nil)) {
			t.Fatalf("part %d digest mismatch for payload %q", partNumber, payload)
		}
		if part.Size != int64(len(payload)) {
			t.Fatalf("part %d size = %d, want %d", partNumber, part.Size, len(payload))
		}
		return
	}
	t.Fatalf("part %d missing from state %+v", partNumber, state)
}

func openGetPartXL(t *testing.T) (types.ObjectLayer, []string) {
	t.Helper()
	roots := newMultipartIdentityXLRoots(t)
	obj := openMultipartIdentityXL(t, roots)
	t.Cleanup(func() { _ = obj.Shutdown(context.Background()) })
	return obj, roots
}

func initGetPartXLUpload(t *testing.T, obj types.ObjectLayer, bucket, object, versionID string) (types.MultipartInitiation, types.ObjectOptions, types.ObjectOptions) {
	t.Helper()
	initiated := time.Date(2026, 12, 25, 2, 3, 4, 567890, time.UTC)
	uploadOpts := multipartIdentityXLOptions(t, multipartIdentityXLCase{algorithm: checksum.CRC64NVME, kind: checksum.FULL_OBJECT}, versionID, initiated)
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

func putGetPartXLPart(t *testing.T, obj types.ObjectLayer, bucket, object, uploadID string, number int, payload []byte) types.PartInfo {
	t.Helper()
	part, err := obj.PutObjectPart(context.Background(), bucket, object, uploadID, number,
		multipartIdentityXLReader(t, number, checksum.CRC64NVME, payload, nil, int64(len(payload))), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return part
}

func readGetPartXL(t *testing.T, gr *types.GetObjectReader) ([]byte, types.ObjectInfo) {
	t.Helper()
	defer gr.Close()
	body, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	return body, gr.ObjInfo
}

func TestGetPartZeroLengthPartXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-zero", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	part := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, []byte{})

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("in-progress zero-length GetPart: %v", err)
	}
	body, info := readGetPartXL(t, gr)
	if len(body) != 0 || info.Size != 0 || info.ETag != part.ETag {
		t.Fatalf("in-progress zero-length body=%q info=%+v etag=%q", body, info, part.ETag)
	}
	assertGetPartGenerationXL(t, info, 1, nil)
	for _, rs := range []*types.HTTPRangeSpec{
		{Start: 0, End: 0},
		{IsSuffixLength: true, Start: -5},
	} {
		if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, rs, readOpts); err != types.ErrInvalidRange {
			t.Fatalf("in-progress zero-length range %+v error = %T %v, want InvalidRange", rs, err, err)
		}
	}

	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityXLCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatalf("completed zero-length GetPart: %v", err)
	}
	body, info = readGetPartXL(t, gr)
	if len(body) != 0 || info.Size != 0 || info.ETag != part.ETag {
		t.Fatalf("completed zero-length body=%q info=%+v etag=%q", body, info, part.ETag)
	}
	assertGetPartGenerationXL(t, info, 1, nil)
	for _, rs := range []*types.HTTPRangeSpec{
		{Start: 0, End: 0},
		{IsSuffixLength: true, Start: -5},
	} {
		if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, rs, readOpts); err != types.ErrInvalidRange {
			t.Fatalf("completed zero-length range %+v error = %T %v, want InvalidRange", rs, err, err)
		}
	}
}

func TestGetPartInProgressAndErrorsXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const versionID = "00000000-0000-0000-0000-000000000031"
	initiation, _, readOpts := initGetPartXLUpload(t, obj, bucket, object, versionID)
	first := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("small"))
	second := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 2, []byte("abcdefghij"))

	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 2, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info := readGetPartXL(t, gr)
	if string(body) != "abcdefghij" || info.ETag != second.ETag || info.VersionID != versionID || info.Size != 10 || len(info.Parts) != 1 {
		t.Fatalf("part body=%q info=%+v", body, info)
	}
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 2, &types.HTTPRangeSpec{Start: 2, End: 5}, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info = readGetPartXL(t, gr)
	if string(body) != "cdef" || info.ETag != second.ETag {
		t.Fatalf("range body=%q info=%+v", body, info)
	}
	gr, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	body, info = readGetPartXL(t, gr)
	if string(body) != "small" || info.ETag != first.ETag {
		t.Fatalf("part 1 body=%q info=%+v", body, info)
	}

	if _, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 99, nil, readOpts); err == nil {
		t.Fatal("unknown part succeeded")
	} else if _, ok := err.(types.NoSuchPart); !ok {
		t.Fatalf("unknown part error = %T %v", err, err)
	}
	if _, err = obj.GetObjectPart(ctx, bucket, object, "missing-upload", 1, nil, readOpts); err == nil {
		t.Fatal("unknown upload succeeded")
	} else if _, ok := err.(types.InvalidUploadID); !ok {
		t.Fatalf("unknown upload error = %T %v", err, err)
	}
	conflict := readOpts
	conflict.VersionID = "00000000-0000-0000-0000-000000000032"
	if _, err = obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, conflict); err == nil {
		t.Fatal("version conflict succeeded")
	} else if _, ok := err.(types.InvalidVersionID); !ok {
		t.Fatalf("version conflict error = %T %v", err, err)
	}
}

func TestGetPartMalformedIdentityAndSSECXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-bad", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("data"))
	stripMultipartLegacyXL(t, obj, bucket, object, initiation.UploadID)
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts); err == nil {
		t.Fatal("upload without identity succeeded")
	}

	ssecOpts := types.ObjectOptions{UserDefined: map[string]string{crypto.MetaSealedKeySSEC: "sealed"}}
	ssec, err := obj.NewMultipartUpload(ctx, bucket, "ssec", ssecOpts)
	if err != nil {
		t.Fatal(err)
	}
	putGetPartXLPart(t, obj, bucket, "ssec", ssec.UploadID, 1, []byte("secret"))
	if _, err := obj.GetObjectPart(ctx, bucket, "ssec", ssec.UploadID, 1, nil, types.ObjectOptions{}); err == nil {
		t.Fatal("SSE-C GetPart succeeded")
	}
}

func TestGetPartCompletedHistoricalRestartXL(t *testing.T) {
	obj, roots := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-history", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const version1 = "00000000-0000-0000-0000-000000000041"
	const version2 = "00000000-0000-0000-0000-000000000042"
	init1, opts1, read1 := initGetPartXLUpload(t, obj, bucket, object, version1)
	part1 := putGetPartXLPart(t, obj, bucket, object, init1.UploadID, 1, []byte("first-version"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, init1.UploadID,
		[]types.CompletePart{multipartIdentityXLCompletePart(part1, checksum.CRC64NVME)}, opts1); err != nil {
		t.Fatal(err)
	}
	init2, opts2, read2 := initGetPartXLUpload(t, obj, bucket, object, version2)
	part2 := putGetPartXLPart(t, obj, bucket, object, init2.UploadID, 1, []byte("second-version"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, init2.UploadID,
		[]types.CompletePart{multipartIdentityXLCompletePart(part2, checksum.CRC64NVME)}, opts2); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		uploadID string
		version  string
		want     string
		etag     string
	}{{"first", init1.UploadID, version1, "first-version", part1.ETag}, {"second", init2.UploadID, version2, "second-version", part2.ETag}} {
		opts := types.ObjectOptions{VersionID: tc.version}
		gr, err := obj.GetObjectPart(ctx, bucket, object, tc.uploadID, 1, nil, opts)
		if err != nil {
			t.Fatalf("%s read: %v", tc.name, err)
		}
		body, info := readGetPartXL(t, gr)
		if string(body) != tc.want || info.ETag != tc.etag || info.VersionID != tc.version {
			t.Fatalf("%s body=%q info=%+v", tc.name, body, info)
		}
	}
	_ = read1
	_ = read2

	if err := obj.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	obj = openMultipartIdentityXL(t, roots)
	defer obj.Shutdown(ctx)
	for _, tc := range []struct {
		uploadID, version, want string
	}{{init1.UploadID, version1, "first-version"}, {init2.UploadID, version2, "second-version"}} {
		gr, err := obj.GetObjectPart(ctx, bucket, object, tc.uploadID, 1, nil, types.ObjectOptions{VersionID: tc.version})
		if err != nil {
			t.Fatalf("restart read %s: %v", tc.version, err)
		}
		body, _ := readGetPartXL(t, gr)
		if string(body) != tc.want {
			t.Fatalf("restart %s body = %q", tc.version, body)
		}
	}

	if _, err := obj.DeleteObject(ctx, bucket, object, types.ObjectOptions{Versioned: true, VersionID: version1}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, init1.UploadID, 1, nil, types.ObjectOptions{VersionID: version1}); err == nil {
		t.Fatal("purged historical upload remained readable")
	}
	gr, err := obj.GetObjectPart(ctx, bucket, object, init2.UploadID, 1, nil, types.ObjectOptions{VersionID: version2})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := readGetPartXL(t, gr)
	if string(body) != "second-version" {
		t.Fatalf("remaining version body = %q", body)
	}
}

func TestGetPartRejectsNonConsecutiveCompletedXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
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
	if _, err := obj.PutObject(ctx, bucket, object, multipartIdentityXLReader(t, 1, checksum.CRC64NVME, []byte("ab"), nil, 2), types.ObjectOptions{UserDefined: metadata}); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, uploadID, 1, nil, types.ObjectOptions{}); err == nil {
		t.Fatal("non-consecutive completed part state succeeded")
	}
}

func TestGetPartPartReplacementIsolationXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-race", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	oldPayload := bytes.Repeat([]byte("old-generation-"), 64)
	oldPart := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, oldPayload)
	gr, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, nil, readOpts)
	if err != nil {
		t.Fatal(err)
	}
	prefix := make([]byte, 64)
	if _, err := io.ReadFull(gr, prefix); err != nil {
		t.Fatal(err)
	}
	assertGetPartGenerationXL(t, gr.ObjInfo, 1, oldPayload)
	if gr.ObjInfo.ETag != oldPart.ETag {
		t.Fatalf("active reader etag = %q, want %q", gr.ObjInfo.ETag, oldPart.ETag)
	}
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
			multipartIdentityXLReader(t, 1, checksum.CRC64NVME, newPayload, nil, int64(len(newPayload))), types.ObjectOptions{})
		done <- putResult{part, err}
	}()
	<-writerStarted
	set := getPartXLSet(t, obj, object)
	waitForXLLockHeld(t, set.NewNSLock(bucket, multipartUploadLockPath(object, initiation.UploadID)), "replacement upload")
	probeLock := set.NewNSLock(bucket, multipartPartLockPath(object, initiation.UploadID, 1))
	if _, err := probeLock.GetLock(context.Background(), newXLShortTimeout()); err == nil {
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
	assertGetPartGenerationXL(t, gr.ObjInfo, 1, oldPayload)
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
		body, info := readGetPartXL(t, gr)
		if !bytes.Equal(body, newPayload) || info.ETag != result.part.ETag || info.ETag == oldPart.ETag {
			t.Fatalf("new generation len=%d info=%+v want etag=%q", len(body), info, result.part.ETag)
		}
		assertGetPartGenerationXL(t, info, 1, newPayload)
	case <-time.After(5 * time.Second):
		t.Fatal("replacement did not finish after reader close")
	}
}

func TestGetPartAbortWaitsForActiveReaderXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-abort", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, bytes.Repeat([]byte("a"), 1024))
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
	set := getPartXLSet(t, obj, object)
	waitForXLLockHeld(t, set.NewNSLock(bucket, multipartUploadLockPath(object, initiation.UploadID)), "abort upload")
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

func TestGetPartCompletedReaderConditionalXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-cond", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	part := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("cond-data"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityXLCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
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

func TestGetPartCompleteWaitsForActiveReaderXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-complete-race", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	payload := bytes.Repeat([]byte("c"), 1024)
	part := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, payload)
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
			[]types.CompletePart{multipartIdentityXLCompletePart(part, checksum.CRC64NVME)}, uploadOpts)
		completeDone <- err
	}()
	<-completeStarted
	set := getPartXLSet(t, obj, object)
	waitForXLLockHeld(t, set.NewNSLock(bucket, multipartUploadLockPath(object, initiation.UploadID)), "complete upload")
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
	body, _ := readGetPartXL(t, gr)
	if !bytes.Equal(body, payload) {
		t.Fatal("completed read changed bytes")
	}
}

func TestGetPartCompletedInvalidRangeReleasesLocksXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-invalid-range", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, uploadOpts, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	part := putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("range-data"))
	if _, err := obj.CompleteMultipartUpload(ctx, bucket, object, initiation.UploadID,
		[]types.CompletePart{multipartIdentityXLCompletePart(part, checksum.CRC64NVME)}, uploadOpts); err != nil {
		t.Fatal(err)
	}
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, &types.HTTPRangeSpec{Start: 100, End: 200}, readOpts); err == nil {
		t.Fatal("completed invalid range succeeded")
	}
	writeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	payload := []byte("write-after-invalid-range")
	raw, err := hashpkg.NewReader(bytes.NewReader(payload), int64(len(payload)), types.MD5Hash(payload), "", int64(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := obj.PutObject(writeCtx, bucket, object, types.NewPutObjReader(raw), types.ObjectOptions{}); err != nil {
		t.Fatalf("write blocked after invalid range: %v", err)
	}
}

func TestGetPartInProgressInvalidRangeReleasesLocksXL(t *testing.T) {
	obj, _ := openGetPartXL(t)
	ctx := context.Background()
	const bucket, object = "getpart-invalid-range-progress", "key"
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	initiation, _, readOpts := initGetPartXLUpload(t, obj, bucket, object, "")
	putGetPartXLPart(t, obj, bucket, object, initiation.UploadID, 1, []byte("range-data"))
	if _, err := obj.GetObjectPart(ctx, bucket, object, initiation.UploadID, 1, &types.HTTPRangeSpec{Start: 100, End: 200}, readOpts); err == nil {
		t.Fatal("in-progress invalid range succeeded")
	}
	abortCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := obj.AbortMultipartUpload(abortCtx, bucket, object, initiation.UploadID, types.ObjectOptions{}); err != nil {
		t.Fatalf("abort blocked after in-progress invalid range: %v", err)
	}
}
