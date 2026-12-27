package bucket

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/http"
	"testing"
	"time"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func replicationTestIdentity(t *testing.T, bucket, object, versionID string, initiated time.Time) (checksum.UploadIdentity, string) {
	t.Helper()
	identity := checksum.UploadIdentity{
		UploadID:    "22222222-2222-2222-2222-222222222222",
		Bucket:      bucket,
		Object:      object,
		VersionID:   versionID,
		Initiated:   initiated,
		Completed:   true,
		NullVersion: versionID == types.NullVersionID,
	}
	encoded, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	return identity, encoded
}

func replicationTestSourceWithParts(t *testing.T, bucket, object, versionID string, partBodies [][]byte, algorithm checksum.Algorithm, checksumType checksum.ChecksumType, now time.Time) (types.ObjectInfo, []byte) {
	t.Helper()
	var data []byte
	for _, part := range partBodies {
		data = append(data, part...)
	}
	state := checksum.PartState{Algorithm: algorithm, Type: checksumType}
	numbers := make([]int, 0, len(partBodies))
	for i, body := range partBodies {
		h := algorithm.New()
		_, _ = h.Write(body)
		state.Parts = append(state.Parts, checksum.PartChecksum{Number: i + 1, Size: int64(len(body)), Digest: h.Sum(nil)})
		numbers = append(numbers, i+1)
	}
	final, _, err := state.Finalize(numbers)
	if err != nil {
		t.Fatal(err)
	}
	encodedState, err := checksum.EncodePartState(state)
	if err != nil {
		t.Fatal(err)
	}
	encodedFinal, err := checksum.EncodeChecksumMetadata(final)
	if err != nil {
		t.Fatal(err)
	}
	_, encodedIdentity := replicationTestIdentity(t, bucket, object, versionID, now)
	info := types.ObjectInfo{
		Bucket: bucket, Name: object, Size: int64(len(data)), ETag: fmt.Sprintf("%x", md5.Sum(data)),
		ModTime: now, VersionID: versionID, ContentType: "text/plain",
		UserDefined: map[string]string{
			"content-type":                     "text/plain",
			"x-amz-meta-key":                   "value",
			checksum.PartStateMetadataKey:      encodedState,
			checksum.ChecksumMetadataKey:       encodedFinal,
			checksum.UploadIdentityMetadataKey: encodedIdentity,
			xhttp.AmzBucketReplicationStatus:   replication.Pending.String(),
		},
	}
	return info, data
}

func replicationTestSingleSourceWithChecksum(t *testing.T, bucket, object, versionID string, data []byte, algorithm checksum.Algorithm, checksumType checksum.ChecksumType, now time.Time, withIdentity bool) types.ObjectInfo {
	t.Helper()
	h := algorithm.New()
	_, _ = h.Write(data)
	var final checksum.ChecksumMetadata
	if checksumType == checksum.COMPOSITE {
		// A single-part composite still has the -1 suffix.
		digest, err := algorithm.Composite([]checksum.PartChecksum{{Number: 1, Size: int64(len(data)), Digest: h.Sum(nil)}})
		if err != nil {
			t.Fatal(err)
		}
		final = checksum.ChecksumMetadata{Algorithm: algorithm, Type: checksumType, Digest: digest}
	} else {
		final = checksum.ChecksumMetadata{Algorithm: algorithm, Type: checksumType, Digest: base64.StdEncoding.EncodeToString(h.Sum(nil))}
	}
	encodedFinal, err := checksum.EncodeChecksumMetadata(final)
	if err != nil {
		t.Fatal(err)
	}
	user := map[string]string{
		"content-type":                   "text/plain",
		"x-amz-meta-key":                 "value",
		checksum.ChecksumMetadataKey:     encodedFinal,
		xhttp.AmzBucketReplicationStatus: replication.Pending.String(),
	}
	if withIdentity {
		_, encodedIdentity := replicationTestIdentity(t, bucket, object, versionID, now)
		user[checksum.UploadIdentityMetadataKey] = encodedIdentity
	}
	return types.ObjectInfo{
		Bucket: bucket, Name: object, Size: int64(len(data)), ETag: fmt.Sprintf("%x", md5.Sum(data)),
		ModTime: now, VersionID: versionID, ContentType: "text/plain", UserDefined: user,
	}
}

func replicationTestCompletedStatus(f *replicationTestFixture) bool {
	f.updateMu.Lock()
	defer f.updateMu.Unlock()
	if len(f.updated) == 0 {
		return false
	}
	for _, metadata := range f.updated {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			return true
		}
	}
	return false
}

func replicationTestWriteRequests(f *replicationTestFixture, from int) int {
	count := 0
	for _, req := range replicationTestRequests(f)[from:] {
		if req.Method == http.MethodPut || req.Method == http.MethodPost || req.Method == http.MethodDelete {
			count++
		}
	}
	return count
}

func TestReplicationModernUnversionedMultipartCompletionPreservesIdentity(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	info, data := replicationTestSourceWithParts(t, f.bucket, "unversioned-multipart.bin", "", [][]byte{[]byte("abc"), []byte("def")}, checksum.SHA256, checksum.COMPOSITE, now)
	f.source.setObject(info, data)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	if !replicationTestCompletedStatus(f) {
		t.Fatalf("unversioned multipart replication did not complete: updates=%+v", f.updated)
	}
	completedUpload := false
	for _, req := range requests {
		if req.Method == http.MethodPost && req.Query.Has("uploads") {
			if got := req.Header.Get(testSourceVersionHeader); got != "" {
				t.Fatalf("unversioned multipart initiation source version = %q, want empty", got)
			}
			if got := req.Query.Get("versionId"); got != "" {
				t.Fatalf("unversioned multipart initiation versionId = %q, want empty", got)
			}
		}
		if req.Method == http.MethodPost && req.Query.Get("uploadId") != "" && !req.Query.Has("uploads") {
			completedUpload = true
			if got := req.Header.Get(testSourceUploadIdentity); got != "" {
				identity, err := checksum.DecodeUploadIdentity(got)
				if err != nil || identity.VersionID != "" || identity.NullVersion {
					t.Fatalf("unversioned completion identity = %+v err=%v", identity, err)
				}
			}
		}
	}
	if !completedUpload {
		t.Fatalf("multipart completion was not requested")
	}
	// A second scan of the same completed transfer must not loop.
	before := len(replicationTestRequests(f))
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	if writes := replicationTestWriteRequests(f, before); writes != 0 {
		t.Fatalf("second unversioned multipart replication looped with %d writes", writes)
	}
}

func TestReplicationModernRejectsDestinationDigestAndMetadataMismatches(t *testing.T) {
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	newMultipartSource := func(t *testing.T, f *replicationTestFixture) (types.ObjectInfo, []byte) {
		info, data := replicationTestSourceWithParts(t, f.bucket, "mismatch.bin", "11111111-1111-1111-1111-111111111111", [][]byte{[]byte("abc"), []byte("def")}, checksum.CRC64NVME, checksum.FULL_OBJECT, now)
		info.UserDefined[checksum.LogicalPartStateMetadataKey] = checksum.LogicalPartStateMarker(info.UserDefined[checksum.PartStateMetadataKey])
		return info, data
	}
	newSingleSource := func(t *testing.T, f *replicationTestFixture) types.ObjectInfo {
		data := []byte("single mismatch payload")
		info := replicationTestSingleSourceWithChecksum(t, f.bucket, "single.bin", "11111111-1111-1111-1111-111111111111", data, checksum.CRC64NVME, checksum.FULL_OBJECT, now, true)
		return info
	}

	t.Run("multipart-part-digest-mismatch", func(t *testing.T) {
		target := newReplicationFakeTarget()
		target.corruptPartDigest = 2
		f := newReplicationTestFixture(t, target)
		info, data := newMultipartSource(t, f)
		f.source.setObject(info, data)
		f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
		if replicationTestCompletedStatus(f) {
			t.Fatalf("part digest mismatch marked COMPLETED")
		}
		aborts := 0
		for _, req := range replicationTestRequests(f) {
			if req.Method == http.MethodDelete && req.Query.Get("uploadId") != "" {
				aborts++
			}
		}
		if aborts == 0 {
			t.Fatalf("part digest mismatch did not abort destination upload")
		}
	})

	t.Run("multipart-final-digest-mismatch", func(t *testing.T) {
		target := newReplicationFakeTarget()
		target.corruptFinalDigest = true
		f := newReplicationTestFixture(t, target)
		info, data := newMultipartSource(t, f)
		f.source.setObject(info, data)
		f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
		if replicationTestCompletedStatus(f) {
			t.Fatalf("final checksum mismatch marked COMPLETED")
		}
	})

	t.Run("single-put-final-digest-mismatch", func(t *testing.T) {
		target := newReplicationFakeTarget()
		target.corruptFinalDigest = true
		f := newReplicationTestFixture(t, target)
		info := newSingleSource(t, f)
		f.source.setObject(info, []byte("single mismatch payload"))
		f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
		if replicationTestCompletedStatus(f) {
			t.Fatalf("single PUT checksum mismatch marked COMPLETED")
		}
	})

	for _, tc := range []struct {
		name      string
		multipart bool
		configure func(*replicationFakeTarget)
	}{
		{name: "multipart-post-commit-checksum-mismatch", multipart: true, configure: func(target *replicationFakeTarget) { target.corruptStatChecksum = true }},
		{name: "single-post-commit-etag-mismatch", configure: func(target *replicationFakeTarget) { target.corruptStatETag = true }},
		{name: "single-post-commit-mtime-mismatch", configure: func(target *replicationFakeTarget) { target.corruptStatMtime = true }},
		{name: "single-post-commit-identity-mismatch", configure: func(target *replicationFakeTarget) { target.corruptStatIdentity = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newReplicationFakeTarget()
			tc.configure(target)
			f := newReplicationTestFixture(t, target)
			if tc.multipart {
				info, data := newMultipartSource(t, f)
				f.source.setObject(info, data)
				f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
			} else {
				info := newSingleSource(t, f)
				f.source.setObject(info, []byte("single mismatch payload"))
				f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
			}
			if replicationTestCompletedStatus(f) {
				t.Fatalf("post-commit metadata mismatch marked COMPLETED")
			}
		})
	}
}

func TestReplicationModernReplicateNoneRecoversLostCompletion(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	data := []byte("lost completion response")
	info := replicationTestSingleSourceWithChecksum(t, f.bucket, "recover.bin", "11111111-1111-1111-1111-111111111111", data, checksum.CRC64NVME, checksum.FULL_OBJECT, now, true)
	f.source.setObject(info, data)
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	if !replicationTestCompletedStatus(f) {
		t.Fatalf("first replication did not complete")
	}
	// Simulate a source left PENDING/FAILED after the destination commit
	// succeeded but its response was lost.
	retryInfo := info.Clone()
	retryInfo.ReplicationStatus = replication.Failed
	retryInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Failed.String()
	f.source.setObject(retryInfo, data)
	f.updateMu.Lock()
	f.updated = nil
	f.updateMu.Unlock()
	before := len(replicationTestRequests(f))
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: retryInfo, OpType: replication.HealReplicationType}, f.source)
	if writes := replicationTestWriteRequests(f, before); writes != 0 {
		t.Fatalf("recovery path transferred data again: %d writes", writes)
	}
	if !replicationTestCompletedStatus(f) {
		t.Fatalf("recovery path did not repair source status: %+v", f.updated)
	}
}

func TestReplicationModernFinalStatusVerificationRejectsReplacement(t *testing.T) {
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		versionID string
	}{
		{name: "unversioned", versionID: ""},
		{name: "null", versionID: types.NullVersionID},
		{name: "uuid", versionID: "11111111-1111-1111-1111-111111111111"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newReplicationFakeTarget()
			target.block = make(chan struct{})
			target.started = make(chan struct{})
			f := newReplicationTestFixture(t, target)
			oldData := []byte("old snapshot payload")
			info := types.ObjectInfo{
				Bucket: f.bucket, Name: "race.bin", Size: int64(len(oldData)), ETag: fmt.Sprintf("%x", md5.Sum(oldData)),
				ModTime: now, VersionID: tc.versionID, ContentType: "text/plain",
				UserDefined: map[string]string{"content-type": "text/plain", "x-amz-meta-gen": "old", xhttp.AmzBucketReplicationStatus: replication.Pending.String()},
			}
			f.source.setObject(info, oldData)
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
			}()
			select {
			case <-target.started:
			case <-time.After(5 * time.Second):
				t.Fatal("replication did not reach destination")
			}
			newData := []byte("replacement payload")
			replacement := info.Clone()
			replacement.Size = int64(len(newData))
			replacement.ETag = fmt.Sprintf("%x", md5.Sum(newData))
			replacement.ModTime = now.Add(time.Second)
			replacement.UserDefined["x-amz-meta-gen"] = "new"
			f.source.setObject(replacement, newData)
			close(target.block)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("replication did not finish")
			}
			if replicationTestCompletedStatus(f) {
				t.Fatalf("replacement snapshot was marked COMPLETED: %+v", f.updated)
			}
			stored := f.target.objects["/"+f.dest+"/"+info.Name]
			if !bytes.Equal(stored, oldData) {
				t.Fatalf("transferred bytes = %q, want old snapshot %q", stored, oldData)
			}
			current, err := f.source.GetObjectInfo(context.Background(), f.bucket, info.Name, types.ObjectOptions{VersionID: tc.versionID})
			if err != nil {
				t.Fatal(err)
			}
			if current.ReplicationStatus == replication.Completed {
				t.Fatalf("replacement object was marked COMPLETED")
			}
		})
	}
}

func TestReplicationModernMutableSnapshotUsesReadLock(t *testing.T) {
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		versionID string
	}{
		{name: "unversioned", versionID: ""},
		{name: "null", versionID: types.NullVersionID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReplicationTestFixture(t, nil)
			data := []byte("locked snapshot payload")
			info := types.ObjectInfo{
				Bucket: f.bucket, Name: "mutable.bin", Size: int64(len(data)), ETag: fmt.Sprintf("%x", md5.Sum(data)),
				ModTime: now, VersionID: tc.versionID, ContentType: "text/plain",
				UserDefined: map[string]string{"content-type": "text/plain", xhttp.AmzBucketReplicationStatus: replication.Pending.String()},
			}
			f.source.setObject(info, data)
			f.source.readBlock = make(chan struct{})
			f.source.readStarted = make(chan struct{})
			done := make(chan struct{})
			go func() {
				defer close(done)
				f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
			}()
			select {
			case <-f.source.readStarted:
			case <-time.After(5 * time.Second):
				t.Fatal("replication did not start reading")
			}
			if f.source.lock.TryLock() {
				f.source.lock.Unlock()
				t.Fatal("mutable source read lock allowed concurrent write")
			}
			close(f.source.readBlock)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("replication did not finish")
			}
			if !replicationTestCompletedStatus(f) {
				t.Fatalf("mutable snapshot replication did not complete: %+v", f.updated)
			}
			stored := f.target.objects["/"+f.dest+"/"+info.Name]
			if !bytes.Equal(stored, data) {
				t.Fatalf("destination bytes = %q, want %q", stored, data)
			}
			f.source.mu.Lock()
			lockTypes := append([]types.LockType(nil), f.source.lockTypes...)
			f.source.mu.Unlock()
			foundRead := false
			for _, lockType := range lockTypes {
				if lockType == types.WriteLock {
					t.Fatalf("replication used source WriteLock")
				}
				if lockType == types.ReadLock {
					foundRead = true
				}
			}
			if !foundRead {
				t.Fatalf("mutable replication did not use ReadLock: %v", lockTypes)
			}
		})
	}
}

func TestReplicationModernFailedAbortDoesNotCompleteAndRetries(t *testing.T) {
	target := newReplicationFakeTarget()
	target.failPart = 2
	target.failAbort = 10
	f := newReplicationTestFixture(t, target)
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	info, data := replicationTestSourceWithParts(t, f.bucket, "abort-fail.bin", "11111111-1111-1111-1111-111111111111", [][]byte{[]byte("abc"), []byte("def")}, checksum.CRC64NVME, checksum.FULL_OBJECT, now)
	f.source.setObject(info, data)
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	if replicationTestCompletedStatus(f) {
		t.Fatalf("failed abort marked replication COMPLETED")
	}
	if target.abortAttempts != 2 {
		t.Fatalf("abort attempts = %d, want retry after failure", target.abortAttempts)
	}
	target.mu.Lock()
	orphanUploads := len(target.uploads)
	target.failAbort = 0
	target.failPart = 0
	target.mu.Unlock()
	if orphanUploads == 0 {
		t.Fatalf("failed abort unexpectedly removed destination upload")
	}
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.HealReplicationType}, f.source)
	if !replicationTestCompletedStatus(f) {
		t.Fatalf("retry after failed abort did not complete: %+v", f.updated)
	}
}

func TestReplicationModernMetadataComparisonIncludesPartStateAndIdentity(t *testing.T) {
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	info, data := replicationTestSourceWithParts(t, "source-bucket", "key", types.NullVersionID, [][]byte{[]byte("abc")}, checksum.CRC64NVME, checksum.FULL_OBJECT, now)
	plan, err := buildReplicationPlan(info)
	if err != nil {
		t.Fatal(err)
	}
	partFP, err := checksum.PartStateFingerprint(plan.partState)
	if err != nil {
		t.Fatal(err)
	}
	identityFP, err := checksum.UploadIdentityFingerprint(plan.uploadIdentity)
	if err != nil {
		t.Fatal(err)
	}
	headers := make(http.Header)
	headers.Set("X-Amz-Checksum-Algorithm", "CRC64NVME")
	headers.Set("X-Amz-Checksum-Type", "FULL_OBJECT")
	h := checksum.CRC64NVME.New()
	_, _ = h.Write(data)
	headers.Set(checksum.CRC64NVME.Header(), base64.StdEncoding.EncodeToString(h.Sum(nil)))
	headers.Set(xhttp.OpenStorReplicationPartStateFingerprint, partFP)
	headers.Set(xhttp.OpenStorReplicationUploadIdentityFingerprint, identityFP)
	headers.Set(objectlock.AmzObjectLockEventHold, "")
	dest := openstorgo.ObjectInfo{
		ETag: info.ETag, Size: info.Size, VersionID: info.VersionID, LastModified: now,
		ContentType: "text/plain", UserTags: map[string]string{},
		Metadata: map[string][]string{
			"Content-Type":   {"text/plain"},
			"X-Amz-Meta-Key": {"value"},
		},
		Headers: headers, ChecksumAlgorithm: "CRC64NVME", ChecksumCRC64NVME: headers.Get(checksum.CRC64NVME.Header()),
		ChecksumMode: "FULL_OBJECT",
	}
	if action := getReplicationAction(info, dest); action != replicateNone {
		t.Fatalf("matching checksum/part/identity action = %v, want none", action)
	}
	mismatchedPart := dest
	mismatchedPart.Headers = headers.Clone()
	mismatchedPart.Headers.Set(xhttp.OpenStorReplicationPartStateFingerprint, "stale-part-state")
	if action := getReplicationAction(info, mismatchedPart); action == replicateNone {
		t.Fatal("stale part state yielded replicateNone")
	}
	mismatchedIdentity := dest
	mismatchedIdentity.Headers = headers.Clone()
	mismatchedIdentity.Headers.Set(xhttp.OpenStorReplicationUploadIdentityFingerprint, "stale-identity")
	if action := getReplicationAction(info, mismatchedIdentity); action == replicateNone {
		t.Fatal("stale upload identity yielded replicateNone")
	}
	// A stale raw destination part state in Metadata is also detected.
	rawDest := dest
	rawHeaders := headers.Clone()
	rawHeaders.Del(xhttp.OpenStorReplicationPartStateFingerprint)
	rawDest.Headers = rawHeaders
	rawDest.Metadata = map[string][]string{
		"Content-Type":                {"text/plain"},
		"X-Amz-Meta-Key":              {"value"},
		checksum.PartStateMetadataKey: {"stale-state"},
	}
	if action := getReplicationAction(info, rawDest); action == replicateNone {
		t.Fatal("stale raw part state yielded replicateNone")
	}
}

func TestReplicationModernAbove5TiBSparsePlanCompletionEvidence(t *testing.T) {
	now := time.Date(2026, 12, 27, 2, 3, 4, 0, time.UTC)
	const size = int64(5)*1024*1024*1024*1024 + 1
	info := types.ObjectInfo{
		Bucket: "source-bucket", Name: "sparse.bin", Size: size,
		ETag: "sparse-etag", ModTime: now, VersionID: "11111111-1111-1111-1111-111111111111",
		UserDefined: map[string]string{"content-type": "application/octet-stream"},
	}
	plan, err := buildReplicationPlan(info)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.useMultipart || len(plan.logicalPartSizes) == 0 || len(plan.logicalPartSizes) > types.MaxPartID {
		t.Fatalf(">5 TiB plan did not use bounded multipart: multipart=%v parts=%d", plan.useMultipart, len(plan.logicalPartSizes))
	}
	var total int64
	for _, partSize := range plan.logicalPartSizes {
		total += partSize
	}
	if total != size {
		t.Fatalf("sparse plan part sum = %d, want %d", total, size)
	}
}
