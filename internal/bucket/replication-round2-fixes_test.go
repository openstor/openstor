package bucket

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func r2SeedDestination(f *replicationTestFixture, info types.ObjectInfo, data []byte, headers http.Header) {
	f.target.mu.Lock()
	defer f.target.mu.Unlock()
	f.target.stored["/"+f.dest+"/"+info.Name] = headers
	f.target.objects["/"+f.dest+"/"+info.Name] = append([]byte(nil), data...)
}

func r2MatchingDestinationHeaders(info types.ObjectInfo, data []byte) http.Header {
	headers := make(http.Header)
	headers.Set("ETag", `"`+info.ETag+`"`)
	headers.Set("Content-Length", strconv.Itoa(len(data)))
	headers.Set("Last-Modified", info.ModTime.Format(http.TimeFormat))
	headers.Set("X-Amz-Version-Id", info.VersionID)
	headers.Set("X-Amz-Replication-Status", testReplicationStatusValue)
	headers.Set("Content-Type", "text/plain")
	headers.Set("X-Amz-Meta-Key", "value")
	return headers
}

func r2CopyRequests(requests []replicationCapturedRequest) []*replicationCapturedRequest {
	var copies []*replicationCapturedRequest
	for i := range requests {
		req := &requests[i]
		if req.Method == http.MethodPut && req.Header.Get("X-Amz-Copy-Source") != "" {
			copies = append(copies, req)
		}
	}
	return copies
}

func r2RetentionRequests(requests []replicationCapturedRequest) []*replicationCapturedRequest {
	var retentions []*replicationCapturedRequest
	for i := range requests {
		req := &requests[i]
		if req.Method == http.MethodPut && req.Query.Has(testReplicationRetentionQ) {
			retentions = append(retentions, req)
		}
	}
	return retentions
}

func TestReplicationModernMetadataOnlyReleaseRepairsMetadataBeforeCompletion(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
	data := []byte("metadata repair release")
	info := replicationTestSourceInfo(f.bucket, "repair-release.txt", data, now)
	info.UserTags = "env=prod"
	info.UserDefined["cache-control"] = "max-age=60"
	info.UserDefined["x-amz-meta-key"] = "new-value"
	info.UserDefined[objectlock.EventHoldMetadataKey] = replicationTestEventHoldOFF(t, objectlock.RetGovernance, 5, now.Add(24*time.Hour), now.Add(6*24*time.Hour), now)
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	f.source.setObject(info, data)

	destHeaders := r2MatchingDestinationHeaders(info, data)
	destHeaders.Set("Content-Type", "application/json")
	destHeaders.Set("Cache-Control", "no-cache")
	destHeaders.Set("X-Amz-Meta-Key", "old-value")
	destHeaders.Set("X-Amz-Tagging", "env=dev")
	destHeaders.Set(xhttp.AmzObjectLockMode, string(objectlock.RetGovernance))
	destHeaders.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOn))
	destHeaders.Set(objectlock.AmzObjectLockEventHoldDurationDays, "5")
	destHeaders.Set(xhttp.AmzObjectLockRetainUntilDate, now.Add(5*24*time.Hour).Format(time.RFC3339))
	r2SeedDestination(f, info, data, destHeaders)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.MetadataReplicationType}, f.source)
	requests := replicationTestRequests(f)
	copies := r2CopyRequests(requests)
	if len(copies) == 0 {
		t.Fatalf("metadata-only release with divergent metadata skipped CopyObject repair: %+v", requests)
	}
	for _, req := range copies {
		if got := req.Header.Get(testSourceEventHoldHeader); got != "" {
			t.Fatalf("metadata repair CopyObject carried SourceEventHold %q instead of using retention update", got)
		}
	}
	retentions := r2RetentionRequests(requests)
	if len(retentions) != 1 {
		t.Fatalf("release did not use exactly one dedicated retention update: %+v", requests)
	}
	wantOff := replicationTestEventHoldOFF(t, objectlock.RetGovernance, 5, now.Add(24*time.Hour), now.Add(6*24*time.Hour), now)
	if got := retentions[0].Header.Get(testSourceEventHoldHeader); got != wantOff {
		t.Fatalf("retention update event hold = %q, want %q", got, wantOff)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("metadata-only release did not complete after repair: %+v", f.updated)
	}
	f.target.mu.Lock()
	finalHeaders := f.target.stored["/"+f.dest+"/"+info.Name].Clone()
	f.target.mu.Unlock()
	if got := finalHeaders.Get("Content-Type"); got != "text/plain" {
		t.Fatalf("destination content type not repaired: %q", got)
	}
	if got := finalHeaders.Get("Cache-Control"); got != "max-age=60" {
		t.Fatalf("destination cache control not repaired: %q", got)
	}
	if got := finalHeaders.Get("X-Amz-Meta-Key"); got != "new-value" {
		t.Fatalf("destination user metadata not repaired: %q", got)
	}
	if got := finalHeaders.Get("X-Amz-Tagging"); got != "env=prod" {
		t.Fatalf("destination tags not repaired: %q", got)
	}
	if got := finalHeaders.Get(objectlock.AmzObjectLockEventHold); got != string(objectlock.EventHoldOff) {
		t.Fatalf("destination event hold not updated: %q", got)
	}
}

func TestReplicationModernMetadataDestinationMismatchFailsVerification(t *testing.T) {
	for _, tc := range []struct {
		name    string
		corrupt func(*replicationFakeTarget)
	}{
		{name: "content-type", corrupt: func(f *replicationFakeTarget) { f.corruptStatContentType = true }},
		{name: "tags", corrupt: func(f *replicationFakeTarget) { f.corruptStatTagging = true }},
		{name: "user-metadata", corrupt: func(f *replicationFakeTarget) { f.corruptStatUserMetadata = true }},
		{name: "cache-control", corrupt: func(f *replicationFakeTarget) { f.corruptStatCacheControl = true }},
		{name: "content-encoding", corrupt: func(f *replicationFakeTarget) { f.corruptStatContentEncoding = true }},
		{name: "expires", corrupt: func(f *replicationFakeTarget) { f.corruptStatExpires = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := newReplicationFakeTarget()
			tc.corrupt(target)
			f := newReplicationTestFixture(t, target)
			now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
			data := []byte("metadata mismatch payload")
			info := replicationTestSourceInfo(f.bucket, "mismatch-"+tc.name+".txt", data, now)
			info.UserTags = "env=prod"
			info.UserDefined["cache-control"] = "max-age=60"
			info.UserDefined["x-amz-meta-key"] = "expected"
			info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
			f.source.setObject(info, data)

			f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
			for _, metadata := range f.updated {
				if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
					t.Fatalf("destination metadata mismatch (%s) was marked COMPLETED: %+v", tc.name, metadata)
				}
			}
		})
	}
}

func TestReplicationModernDestinationEventHoldMatchesExplicitMinimumFloor(t *testing.T) {
	now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
	days := uint64(5)
	sourceOn := &objectlock.EventHoldState{
		Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn,
		Duration:    objectlock.EventHoldDuration{Days: &days},
		ExplicitMin: now.Add(10 * 24 * time.Hour), HighWater: now.Add(10 * 24 * time.Hour),
	}
	body := []byte("explicit minimum compare")
	info := replicationTestSourceInfo("source-bucket", "key", body, now)
	info.UserDefined[objectlock.EventHoldMetadataKey], _ = sourceOn.Encode()

	destHeaders := func(retain string) http.Header {
		h := http.Header{}
		h.Set(xhttp.AmzObjectLockMode, string(objectlock.RetGovernance))
		h.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOn))
		h.Set(objectlock.AmzObjectLockEventHoldDurationDays, "5")
		if retain != "" {
			h.Set(xhttp.AmzObjectLockRetainUntilDate, retain)
		}
		return h
	}
	for _, tc := range []struct {
		name    string
		retain  string
		matches bool
	}{
		{name: "below-explicit-minimum", retain: now.Add(5 * 24 * time.Hour).Format(time.RFC3339), matches: false},
		{name: "at-explicit-minimum", retain: now.Add(10 * 24 * time.Hour).Format(time.RFC3339), matches: true},
		{name: "above-explicit-minimum", retain: now.Add(12 * 24 * time.Hour).Format(time.RFC3339), matches: true},
		{name: "missing-retain-until", retain: "", matches: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := destHeaders(tc.retain)
			if tc.retain == "" {
				headers.Set(xhttp.AmzObjectLockRetainUntilDate, "not-a-time")
			}
			dest, err := openstorgo.ToObjectInfo("dest-bucket", "key", fakeHeadHeaders(info, headers))
			if err != nil {
				t.Fatal(err)
			}
			if got := destinationEventHoldMatches(sourceOn, dest); got != tc.matches {
				t.Fatalf("destinationEventHoldMatches = %v, want %v", got, tc.matches)
			}
			headers.Set("ETag", `"`+info.ETag+`"`)
			headers.Set("Content-Length", strconv.Itoa(len(body)))
			headers.Set("Last-Modified", now.Format(http.TimeFormat))
			headers.Set("X-Amz-Version-Id", info.VersionID)
			headers.Set("Content-Type", "text/plain")
			headers.Set("X-Amz-Meta-Key", "value")
			dest, err = openstorgo.ToObjectInfo("dest-bucket", "key", headers)
			if err != nil {
				t.Fatal(err)
			}
			action := getReplicationAction(info, dest)
			if tc.matches && action != replicateNone {
				t.Fatalf("matching explicit minimum action = %v, want none", action)
			}
			if !tc.matches && action != replicateMetadata {
				t.Fatalf("stale explicit minimum action = %v, want metadata", action)
			}
		})
	}
}

func fakeHeadHeaders(info types.ObjectInfo, headers http.Header) http.Header {
	out := headers.Clone()
	out.Set("ETag", `"`+info.ETag+`"`)
	out.Set("Content-Length", strconv.Itoa(int(info.Size)))
	out.Set("Last-Modified", info.ModTime.Format(http.TimeFormat))
	out.Set("X-Amz-Version-Id", info.VersionID)
	out.Set("Content-Type", "text/plain")
	out.Set("X-Amz-Meta-Key", "value")
	return out
}

func TestReplicationModernMetadataOnlyEventHoldChangesRouteThroughRetention(t *testing.T) {
	for _, tc := range []struct {
		name              string
		sourceState       objectlock.EventHoldState
		destHeaders       func(types.ObjectInfo, []byte, time.Time) http.Header
		expectCopyRequest bool
	}{
		{
			name: "on-explicit-minimum-raise",
			sourceState: objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn,
				Duration:    objectlock.EventHoldDuration{Days: func() *uint64 { d := uint64(5); return &d }()},
				ExplicitMin: time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC).Add(10 * 24 * time.Hour),
				HighWater:   time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC).Add(10 * 24 * time.Hour),
			},
			destHeaders: func(info types.ObjectInfo, data []byte, now time.Time) http.Header {
				h := r2MatchingDestinationHeaders(info, data)
				h.Set(xhttp.AmzObjectLockMode, string(objectlock.RetGovernance))
				h.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOn))
				h.Set(objectlock.AmzObjectLockEventHoldDurationDays, "5")
				h.Set(xhttp.AmzObjectLockRetainUntilDate, now.Add(2*24*time.Hour).Format(time.RFC3339))
				return h
			},
			expectCopyRequest: false,
		},
		{
			name: "off-with-metadata-repair",
			sourceState: objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff,
				Duration:    objectlock.EventHoldDuration{Days: func() *uint64 { d := uint64(5); return &d }()},
				ExplicitMin: time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC).Add(24 * time.Hour),
				HighWater:   time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC).Add(6 * 24 * time.Hour),
				ReleasedAt:  time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC),
			},
			destHeaders: func(info types.ObjectInfo, data []byte, now time.Time) http.Header {
				h := r2MatchingDestinationHeaders(info, data)
				h.Set("X-Amz-Meta-Key", "stale")
				h.Set(xhttp.AmzObjectLockMode, string(objectlock.RetGovernance))
				h.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOn))
				h.Set(objectlock.AmzObjectLockEventHoldDurationDays, "5")
				h.Set(xhttp.AmzObjectLockRetainUntilDate, now.Add(15*24*time.Hour).Format(time.RFC3339))
				return h
			},
			expectCopyRequest: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReplicationTestFixture(t, nil)
			now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
			if tc.sourceState.ReleasedAt.IsZero() {
				tc.sourceState.ReleasedAt = time.Time{}
			}
			data := []byte("event hold metadata routing")
			info := replicationTestSourceInfo(f.bucket, tc.name+".txt", data, now)
			encoded, err := tc.sourceState.Encode()
			if err != nil {
				t.Fatal(err)
			}
			info.UserDefined[objectlock.EventHoldMetadataKey] = encoded
			info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
			f.source.setObject(info, data)
			r2SeedDestination(f, info, data, tc.destHeaders(info, data, now))

			f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.MetadataReplicationType}, f.source)
			requests := replicationTestRequests(f)
			copies := r2CopyRequests(requests)
			if tc.expectCopyRequest && len(copies) == 0 {
				t.Fatalf("expected metadata repair CopyObject: %+v", requests)
			}
			if !tc.expectCopyRequest && len(copies) != 0 {
				t.Fatalf("unexpected CopyObject for matching metadata: %+v", copies)
			}
			for _, req := range copies {
				if got := req.Header.Get(testSourceEventHoldHeader); got != "" {
					t.Fatalf("CopyObject carried SourceEventHold %q", got)
				}
			}
			retentions := r2RetentionRequests(requests)
			if len(retentions) != 1 {
				t.Fatalf("event hold change did not route through one retention update: %+v", requests)
			}
			if got := retentions[0].Header.Get(testSourceEventHoldHeader); got != encoded {
				t.Fatalf("retention update event hold = %q, want %q", got, encoded)
			}
			if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
				t.Fatalf("event hold metadata replication did not complete: %+v", f.updated)
			}
		})
	}
}

func TestReplicationModernMetadataOnlyClearsDestinationOnlyState(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
	data := []byte("legacy no state payload")
	info := replicationTestSourceInfo(f.bucket, "legacy-clear.txt", data, now)
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	f.source.setObject(info, data)

	sum := checksum.CRC64NVME.New()
	_, _ = sum.Write(data)
	digest := base64.StdEncoding.EncodeToString(sum.Sum(nil))
	_, staleIdentity := replicationTestIdentity(t, f.bucket, info.Name, info.VersionID, now)
	destHeaders := r2MatchingDestinationHeaders(info, data)
	destHeaders.Set("X-Amz-Checksum-Algorithm", "CRC64NVME")
	destHeaders.Set("X-Amz-Checksum-Type", "FULL_OBJECT")
	destHeaders.Set("X-Amz-Checksum-Crc64nvme", digest)
	destHeaders.Set(xhttp.OpenStorReplicationPartStateFingerprint, "stale-part-state")
	destHeaders.Set(xhttp.OpenStorReplicationUploadIdentityFingerprint, "stale-identity")
	destHeaders.Set(testSourceUploadIdentity, staleIdentity)
	r2SeedDestination(f, info, data, destHeaders)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.MetadataReplicationType}, f.source)
	requests := replicationTestRequests(f)
	if len(r2CopyRequests(requests)) == 0 {
		t.Fatalf("destination-only checksum/part/identity state was not repaired: %+v", requests)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("legacy no-state repair did not complete: %+v", f.updated)
	}
	f.target.mu.Lock()
	finalHeaders := f.target.stored["/"+f.dest+"/"+info.Name].Clone()
	f.target.mu.Unlock()
	for key := range finalHeaders {
		lower := strings.ToLower(key)
		if strings.HasPrefix(lower, "x-amz-checksum-") || lower == strings.ToLower(testSourceUploadIdentity) {
			t.Fatalf("stale destination checksum/identity header survived repair: %q=%q", key, finalHeaders.Get(key))
		}
	}
	if got := finalHeaders.Get(xhttp.OpenStorReplicationPartStateFingerprint); got != "" && got != checksum.ReplicationFingerprintNone {
		t.Fatalf("stale part-state fingerprint survived repair: %q", got)
	}
	if got := finalHeaders.Get(xhttp.OpenStorReplicationUploadIdentityFingerprint); got != checksum.ReplicationFingerprintNone {
		t.Fatalf("stale identity fingerprint survived repair: %q", got)
	}
}

func TestReplicationModernMetadataRepairPreservesValidLegacyState(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
	data := []byte("legacy valid state payload")
	info := replicationTestSourceInfo(f.bucket, "legacy-preserve.txt", data, now)
	sum := checksum.CRC64NVME.New()
	_, _ = sum.Write(data)
	rawDigest := append([]byte(nil), sum.Sum(nil)...)
	digest := base64.StdEncoding.EncodeToString(rawDigest)
	finalEncoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
		Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Digest: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	partStateEncoded, err := checksum.EncodePartState(checksum.PartState{
		Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(data)), Digest: rawDigest}},
	})
	if err != nil {
		t.Fatal(err)
	}
	identity, identityEncoded := replicationTestIdentity(t, f.bucket, info.Name, info.VersionID, now)
	info.UserDefined[checksum.ChecksumMetadataKey] = finalEncoded
	info.UserDefined[checksum.PartStateMetadataKey] = partStateEncoded
	info.UserDefined[checksum.UploadIdentityMetadataKey] = identityEncoded
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	f.source.setObject(info, data)

	destHeaders := r2MatchingDestinationHeaders(info, data)
	destHeaders.Set("X-Amz-Checksum-Algorithm", "CRC64NVME")
	destHeaders.Set("X-Amz-Checksum-Type", "FULL_OBJECT")
	destHeaders.Set("X-Amz-Checksum-Crc64nvme", digest)
	destHeaders.Set(xhttp.OpenStorReplicationPartStateFingerprint, "stale-part-state")
	destHeaders.Set(xhttp.OpenStorReplicationUploadIdentityFingerprint, "stale-identity")
	r2SeedDestination(f, info, data, destHeaders)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.MetadataReplicationType}, f.source)
	requests := replicationTestRequests(f)
	if len(r2CopyRequests(requests)) == 0 {
		t.Fatalf("stale part/identity state was not repaired: %+v", requests)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("legacy state-preserving repair did not complete: %+v", f.updated)
	}
	f.target.mu.Lock()
	finalHeaders := f.target.stored["/"+f.dest+"/"+info.Name].Clone()
	f.target.mu.Unlock()
	if got := finalHeaders.Get("X-Amz-Checksum-Algorithm"); got != "CRC64NVME" {
		t.Fatalf("valid legacy checksum state was cleared: %q", got)
	}
	if got := finalHeaders.Get("X-Amz-Checksum-Crc64nvme"); got != digest {
		t.Fatalf("valid legacy checksum digest was cleared: %q", got)
	}
	wantPartFP, err := checksum.PartStateFingerprint(&checksum.PartState{
		Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(data)), Digest: rawDigest}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := finalHeaders.Get(xhttp.OpenStorReplicationPartStateFingerprint); got != wantPartFP {
		t.Fatalf("legacy part state fingerprint = %q, want %q", got, wantPartFP)
	}
	wantIdentityFP, err := checksum.UploadIdentityFingerprint(&identity)
	if err != nil {
		t.Fatal(err)
	}
	if got := finalHeaders.Get(xhttp.OpenStorReplicationUploadIdentityFingerprint); got != wantIdentityFP {
		t.Fatalf("legacy identity fingerprint = %q, want %q", got, wantIdentityFP)
	}
	_ = md5.Sum
}
