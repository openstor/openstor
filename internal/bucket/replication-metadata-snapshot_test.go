package bucket

import (
	"context"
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

func TestReplicationSnapshotMatchesCanonicalMetadata(t *testing.T) {
	now := time.Date(2026, 12, 27, 4, 5, 6, 123456789, time.UTC)
	data := []byte("canonical snapshot metadata")
	info := replicationTestSourceInfo("source-bucket", "key", data, now)
	info.UserTags = "env=prod"
	info.Expires = now.Add(48 * time.Hour)
	info.ContentEncoding = "gzip"
	info.UserDefined["cache-control"] = "max-age=60"
	info.UserDefined["content-disposition"] = "attachment"
	info.UserDefined["x-amz-meta-key"] = "value"
	info.UserDefined[objectlock.EventHoldMetadataKey] = replicationTestEventHoldOFF(t, objectlock.RetGovernance, 5, now.Add(24*time.Hour), now.Add(6*24*time.Hour), now)
	info.UserDefined[xhttp.AmzObjectLockMode] = string(objectlock.RetGovernance)
	info.UserDefined[xhttp.AmzObjectLockRetainUntilDate] = now.Add(48 * time.Hour).Format(time.RFC3339)
	info.UserDefined[xhttp.AmzObjectLockLegalHold] = string(objectlock.LegalHoldOff)
	hash := checksum.CRC64NVME.New()
	_, _ = hash.Write(data)
	rawDigest := hash.Sum(nil)
	digest := base64.StdEncoding.EncodeToString(rawDigest)
	info.UserDefined[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"` + digest + `"}`
	encodedState, err := checksum.EncodePartState(checksum.PartState{
		Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
		Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(data)), Digest: rawDigest}},
	})
	if err != nil {
		t.Fatal(err)
	}
	info.UserDefined[checksum.PartStateMetadataKey] = encodedState
	encodedIdentity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
		UploadID: "11111111-2222-3333-4444-555555555555", Bucket: info.Bucket, Object: info.Name,
		VersionID: info.VersionID, Initiated: now, StorageClass: "STANDARD", Completed: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	info.UserDefined[checksum.UploadIdentityMetadataKey] = encodedIdentity

	if err := replicationSnapshotMatches(info.Clone(), info.Clone()); err != nil {
		t.Fatalf("identical snapshot mismatch: %v", err)
	}
	statusOnly := info.Clone()
	statusOnly.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Completed.String()
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	if err := replicationSnapshotMatches(statusOnly, info.Clone()); err != nil {
		t.Fatalf("status-only change must match snapshot: %v", err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*types.ObjectInfo)
	}{
		{name: "mtime-nanoseconds", mutate: func(o *types.ObjectInfo) { o.ModTime = o.ModTime.Add(time.Nanosecond) }},
		{name: "event-hold-state", mutate: func(o *types.ObjectInfo) {
			o.UserDefined[objectlock.EventHoldMetadataKey] = replicationTestEventHoldON(t, objectlock.RetGovernance, 5, now)
		}},
		{name: "event-hold-release", mutate: func(o *types.ObjectInfo) {
			o.UserDefined[objectlock.EventHoldMetadataKey] = replicationTestEventHoldOFF(t, objectlock.RetGovernance, 5, now.Add(24*time.Hour), now.Add(6*24*time.Hour), now.Add(time.Hour))
		}},
		{name: "fixed-retention", mutate: func(o *types.ObjectInfo) {
			o.UserDefined[xhttp.AmzObjectLockRetainUntilDate] = now.Add(72 * time.Hour).Format(time.RFC3339)
		}},
		{name: "legal-hold", mutate: func(o *types.ObjectInfo) {
			o.UserDefined[xhttp.AmzObjectLockLegalHold] = string(objectlock.LegalHoldOn)
		}},
		{name: "tags", mutate: func(o *types.ObjectInfo) { o.UserTags = "env=dev" }},
		{name: "content-header", mutate: func(o *types.ObjectInfo) { o.UserDefined["cache-control"] = "no-cache" }},
		{name: "expires", mutate: func(o *types.ObjectInfo) { o.Expires = o.Expires.Add(time.Hour) }},
		{name: "checksum-metadata", mutate: func(o *types.ObjectInfo) {
			other := make([]byte, len(rawDigest))
			copy(other, rawDigest)
			other[0] ^= 0xff
			o.UserDefined[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"` + base64.StdEncoding.EncodeToString(other) + `"}`
		}},
		{name: "part-state", mutate: func(o *types.ObjectInfo) {
			other := make([]byte, len(rawDigest))
			copy(other, rawDigest)
			other[1] ^= 0xff
			encoded, encodeErr := checksum.EncodePartState(checksum.PartState{
				Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT,
				Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(data)), Digest: other}},
			})
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			o.UserDefined[checksum.PartStateMetadataKey] = encoded
		}},
		{name: "upload-identity", mutate: func(o *types.ObjectInfo) {
			encoded, encodeErr := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
				UploadID: "99999999-2222-3333-4444-555555555555", Bucket: o.Bucket, Object: o.Name,
				VersionID: o.VersionID, Initiated: now, StorageClass: "STANDARD", Completed: true,
			})
			if encodeErr != nil {
				t.Fatal(encodeErr)
			}
			o.UserDefined[checksum.UploadIdentityMetadataKey] = encoded
		}},
		{name: "user-metadata", mutate: func(o *types.ObjectInfo) { o.UserDefined["x-amz-meta-key"] = "changed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := info.Clone()
			tc.mutate(&current)
			if err := replicationSnapshotMatches(current, info.Clone()); err == nil {
				t.Fatalf("metadata change %s produced a matching snapshot", tc.name)
			}
		})
	}
}

func TestReplicationDestinationMTimeUsesNanosecondPrecision(t *testing.T) {
	now := time.Date(2026, 12, 27, 4, 5, 6, 123456789, time.UTC)
	data := []byte("destination nanosecond mtime")
	source := replicationTestSourceInfo("source-bucket", "key", data, now)
	destInfo, err := openstorgo.ToObjectInfo("dest-bucket", "key", map[string][]string{
		"ETag":                         {`"` + source.ETag + `"`},
		"Content-Length":               {fmt.Sprintf("%d", len(data))},
		"Last-Modified":                {now.Truncate(time.Second).Format(http.TimeFormat)},
		"Content-Type":                 {"text/plain"},
		"X-Amz-Meta-Key":               {"value"},
		"X-OpenStor-Replication-MTime": {now.Add(time.Nanosecond).Format(time.RFC3339Nano)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if action := getReplicationAction(source, destInfo); action != replicateAll {
		t.Fatalf("sub-second destination mtime difference action = %v, want full replication", action)
	}
}

func TestReplicationStaleMetadataSnapshotDoesNotComplete(t *testing.T) {
	target := newReplicationFakeTarget()
	target.block = make(chan struct{})
	target.started = make(chan struct{})
	f := newReplicationTestFixture(t, target)
	now := time.Date(2026, 12, 27, 4, 5, 6, 123456789, time.UTC)
	data := []byte("metadata snapshot race")
	info := replicationTestSourceInfo(f.bucket, "metadata-race.txt", data, now)
	info.UserDefined[objectlock.EventHoldMetadataKey] = replicationTestEventHoldOFF(t, objectlock.RetGovernance, 5, now.Add(24*time.Hour), now.Add(6*24*time.Hour), now)
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	f.source.setObject(info, data)

	done := make(chan struct{})
	go func() {
		defer close(done)
		f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	}()
	select {
	case <-target.started:
	case <-time.After(5 * time.Second):
		t.Fatal("replication never reached destination")
	}
	mutated := info.Clone()
	mutated.UserDefined[objectlock.EventHoldMetadataKey] = replicationTestEventHoldON(t, objectlock.RetGovernance, 5, now)
	if mutated.ETag != info.ETag || !mutated.ModTime.Equal(info.ModTime) || mutated.VersionID != info.VersionID ||
		mutated.UserDefined[checksum.UploadIdentityMetadataKey] != info.UserDefined[checksum.UploadIdentityMetadataKey] {
		t.Fatal("test mutation must preserve data identity")
	}
	f.source.setObject(mutated, data)
	close(target.block)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("replication did not finish after releasing destination")
	}
	f.updateMu.Lock()
	updated := append([]map[string]string(nil), f.updated...)
	f.updateMu.Unlock()
	for _, metadata := range updated {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("stale metadata snapshot was marked COMPLETED: %+v", metadata)
		}
	}
	current, err := f.source.GetObjectInfo(context.Background(), f.bucket, info.Name, types.ObjectOptions{VersionID: info.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	if current.UserDefined[objectlock.EventHoldMetadataKey] != mutated.UserDefined[objectlock.EventHoldMetadataKey] {
		t.Fatal("source metadata mutation was lost")
	}

	// A retry with the same source identity reconciles destination state and
	// only then marks replication completed.
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: mutated, OpType: replication.HealReplicationType}, f.source)
	f.updateMu.Lock()
	updated = append([]map[string]string(nil), f.updated...)
	f.updateMu.Unlock()
	if len(updated) == 0 || updated[len(updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("retry did not reconcile and complete: %+v", updated)
	}
}
