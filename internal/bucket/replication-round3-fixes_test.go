package bucket

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
)

func TestReplicationModernMetadataOnlyReleaseRepairsContentEncodingAndExpires(t *testing.T) {
	now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
	duration := uint64(5)
	releaseState := objectlock.EventHoldState{
		Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff,
		Duration:    objectlock.EventHoldDuration{Days: &duration},
		ExplicitMin: now.Add(24 * time.Hour), HighWater: now.Add(6 * 24 * time.Hour), ReleasedAt: now,
	}
	encodedState, err := releaseState.Encode()
	if err != nil {
		t.Fatal(err)
	}
	sourceExpires := now.Add(48 * time.Hour).Truncate(time.Second)
	destinationExpires := now.Add(96 * time.Hour).Truncate(time.Second)
	cases := []struct {
		name           string
		sourceEncoding string
		destEncoding   string
		sourceExpires  time.Time
		destExpires    time.Time
	}{
		{name: "destination-only-content-encoding", destEncoding: "gzip"},
		{name: "source-content-encoding-different", sourceEncoding: "gzip", destEncoding: "br"},
		{name: "expiry-present-source-absent-destination", sourceExpires: sourceExpires},
		{name: "expiry-absent-source-present-destination", destExpires: destinationExpires},
		{name: "expiry-different", sourceExpires: sourceExpires, destExpires: destinationExpires},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newReplicationTestFixture(t, nil)
			data := []byte("metadata-only release encoding and expiry payload")
			info := replicationTestSourceInfo(f.bucket, tc.name+".txt", data, now)
			info.ContentEncoding = tc.sourceEncoding
			info.Expires = tc.sourceExpires
			if tc.sourceEncoding != "" {
				info.UserDefined["content-encoding"] = tc.sourceEncoding
			}
			info.UserDefined[objectlock.EventHoldMetadataKey] = encodedState
			info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
			f.source.setObject(info, data)

			destHeaders := r2MatchingDestinationHeaders(info, data)
			destHeaders.Set(xhttp.AmzObjectLockMode, string(releaseState.Mode))
			destHeaders.Set(objectlock.AmzObjectLockEventHold, string(releaseState.State))
			destHeaders.Set(objectlock.AmzObjectLockEventHoldDurationDays, strconv.FormatUint(duration, 10))
			destHeaders.Set(xhttp.AmzObjectLockRetainUntilDate, releaseState.HighWater.UTC().Format(time.RFC3339))
			if tc.destEncoding != "" {
				destHeaders.Set(xhttp.ContentEncoding, tc.destEncoding)
			}
			if !tc.destExpires.IsZero() {
				destHeaders.Set(xhttp.Expires, tc.destExpires.UTC().Format(http.TimeFormat))
			}
			r2SeedDestination(f, info, data, destHeaders)

			f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.MetadataReplicationType}, f.source)
			requests := replicationTestRequests(f)
			if len(r2CopyRequests(requests)) == 0 {
				t.Fatalf("metadata-only release with divergent encoding/expiry skipped repair: %+v", requests)
			}
			if len(r2RetentionRequests(requests)) != 0 {
				t.Fatalf("matching release state unexpectedly used retention update: %+v", requests)
			}
			if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
				t.Fatalf("metadata-only release did not complete after repair: %+v", f.updated)
			}
			f.target.mu.Lock()
			finalHeaders := f.target.stored["/"+f.dest+"/"+info.Name].Clone()
			f.target.mu.Unlock()
			if got := strings.TrimSpace(finalHeaders.Get(xhttp.ContentEncoding)); got != tc.sourceEncoding {
				t.Fatalf("destination content encoding = %q, want %q", got, tc.sourceEncoding)
			}
			rawExpires := strings.TrimSpace(finalHeaders.Get(xhttp.Expires))
			if tc.sourceExpires.IsZero() {
				if rawExpires != "" {
					t.Fatalf("destination retained source-absent expiry %q", rawExpires)
				}
			} else {
				got, parseErr := time.Parse(http.TimeFormat, rawExpires)
				if parseErr != nil || !got.Equal(tc.sourceExpires) {
					t.Fatalf("destination expiry = %q (%v), want %s", rawExpires, parseErr, tc.sourceExpires)
				}
			}
		})
	}
}

func TestReplicationModernFullPutTransportsContentEncodingAndExpires(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC)
	expires := now.Add(72 * time.Hour).Truncate(time.Second)
	data := []byte("full put encoding and expiry payload")
	info := replicationTestSourceInfo(f.bucket, "encoding-expiry.txt", data, now)
	info.ContentEncoding = "gzip"
	info.Expires = expires
	info.UserDefined["content-encoding"] = "gzip"
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	f.source.setObject(info, data)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	var put *replicationCapturedRequest
	for i := range requests {
		if requests[i].Method == http.MethodPut && requests[i].Header.Get("X-Amz-Copy-Source") == "" && !requests[i].Query.Has(testReplicationRetentionQ) {
			put = &requests[i]
			break
		}
	}
	if put == nil {
		t.Fatalf("full replication PUT not issued: %+v", requests)
	}
	if got := strings.TrimSpace(put.Header.Get(xhttp.ContentEncoding)); !strings.Contains(got, "gzip") {
		t.Fatalf("full replication PUT Content-Encoding = %q, want gzip encoding", got)
	}
	gotExpires, err := time.Parse(http.TimeFormat, strings.TrimSpace(put.Header.Get(xhttp.Expires)))
	if err != nil || !gotExpires.Equal(expires) {
		t.Fatalf("full replication PUT Expires = %q (%v), want %s", put.Header.Get(xhttp.Expires), err, expires)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("full replication with encoding/expiry did not complete: %+v", f.updated)
	}
	f.target.mu.Lock()
	finalHeaders := f.target.stored["/"+f.dest+"/"+info.Name].Clone()
	f.target.mu.Unlock()
	if got := strings.TrimSpace(finalHeaders.Get(xhttp.ContentEncoding)); got != "gzip" {
		t.Fatalf("destination content encoding = %q, want gzip", got)
	}
	finalExpires, err := time.Parse(http.TimeFormat, strings.TrimSpace(finalHeaders.Get(xhttp.Expires)))
	if err != nil || !finalExpires.Equal(expires) {
		t.Fatalf("destination expiry = %q (%v), want %s", finalHeaders.Get(xhttp.Expires), err, expires)
	}
}
