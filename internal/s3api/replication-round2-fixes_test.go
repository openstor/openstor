package s3api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestReplicationMutationReplicationStatusMetadataIAM(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-status-metadata-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		putOnly := retReplicationUser(t, obj, "status-put-"+bucket, bucket, "s3:PutObject", "s3:GetObject")
		replica := retReplicationUser(t, obj, "status-replica-"+bucket, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject", "s3:AbortMultipartUpload")

		// Standard query and header user metadata remain accepted without replication authority.
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/standard?x-amz-meta-query=yes", "standard payload", putOnly, http.Header{"X-Amz-Meta-Header": {"ok"}}))
		if resp.Code != http.StatusOK {
			t.Fatalf("standard metadata PUT = %d: %s", resp.Code, resp.Body.String())
		}
		standard := retStoredObject(t, obj, bucket, "standard", "")
		if types.MetadataValueFold(standard.UserDefined, "x-amz-meta-query") != "yes" || types.MetadataValueFold(standard.UserDefined, "x-amz-meta-header") != "ok" {
			t.Fatalf("standard query/header metadata lost: %#v", standard.UserDefined)
		}
		if standard.UserDefined[xhttp.AmzBucketReplicationStatus] == "REPLICA" {
			t.Fatalf("ordinary PUT metadata gained REPLICA status: %#v", standard.UserDefined)
		}

		// Query-extracted replication status on PutObject requires ReplicateObject.
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/query-spoof?X-Amz-Replication-Status=REPLICA", "payload", putOnly, nil))
		if resp.Code != http.StatusForbidden {
			t.Fatalf("PutObject query REPLICA with PutObject only = %d, want 403: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "query-spoof", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied query REPLICA PutObject mutated storage: %v", err)
		}
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/query-authorized?X-Amz-Replication-Status=REPLICA&x-amz-meta-query=yes", "payload", replica, nil))
		if resp.Code != http.StatusOK {
			t.Fatalf("PutObject query REPLICA authorized = %d: %s", resp.Code, resp.Body.String())
		}
		authorized := retStoredObject(t, obj, bucket, "query-authorized", "")
		if authorized.UserDefined[xhttp.AmzBucketReplicationStatus] != "REPLICA" || types.MetadataValueFold(authorized.UserDefined, "x-amz-meta-query") != "yes" {
			t.Fatalf("authorized query REPLICA metadata = %#v", authorized.UserDefined)
		}

		// Header spoof remains rejected without mutation.
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/header-spoof", "payload", putOnly, http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}}))
		if resp.Code != http.StatusForbidden {
			t.Fatalf("PutObject header REPLICA with PutObject only = %d, want 403: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "header-spoof", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied header REPLICA PutObject mutated storage: %v", err)
		}

		// Query-extracted replication status on NewMultipartUpload requires ReplicateObject.
		resp = retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/mp-spoof?uploads=&X-Amz-Replication-Status=REPLICA", "", putOnly, nil))
		if resp.Code != http.StatusForbidden {
			t.Fatalf("NewMultipartUpload query REPLICA with PutObject only = %d, want 403: %s", resp.Code, resp.Body.String())
		}
		listed, err := obj.ListMultipartUploads(ctx, bucket, "mp-spoof", "", "", "", 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(listed.Uploads) != 0 {
			t.Fatalf("denied query REPLICA multipart initiation created upload: %+v", listed.Uploads)
		}
		resp = retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/mp-authorized?uploads=&X-Amz-Replication-Status=REPLICA", "", replica, nil))
		if resp.Code != http.StatusOK {
			t.Fatalf("NewMultipartUpload query REPLICA authorized = %d: %s", resp.Code, resp.Body.String())
		}
		var initResult struct {
			UploadID string `xml:"UploadId"`
		}
		if err := xml.Unmarshal(resp.Body.Bytes(), &initResult); err != nil || initResult.UploadID == "" {
			t.Fatalf("decode authorized initiation: %v %q", err, resp.Body.String())
		}
		abortResp := retServe(t, router, retRequest(t, http.MethodDelete, "http://openstor.test/"+bucket+"/mp-authorized?uploadId="+url.QueryEscape(initResult.UploadID), "", replica, nil))
		if abortResp.Code != http.StatusNoContent {
			t.Fatalf("abort authorized multipart upload = %d: %s", abortResp.Code, abortResp.Body.String())
		}

		// Query-extracted replication status on CopyObject REPLACE requires ReplicateObject.
		copyHeaders := func() http.Header {
			h := make(http.Header)
			h.Set(xhttp.AmzCopySource, "/"+bucket+"/standard")
			h.Set(xhttp.AmzMetadataDirective, "REPLACE")
			h.Set("X-Amz-Meta-Copied", "yes")
			return h
		}
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/copy-spoof?X-Amz-Replication-Status=REPLICA", "", putOnly, copyHeaders()))
		if resp.Code != http.StatusForbidden {
			t.Fatalf("CopyObject query REPLICA with PutObject only = %d, want 403: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "copy-spoof", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied query REPLICA CopyObject mutated storage: %v", err)
		}
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/copy-authorized?X-Amz-Replication-Status=REPLICA", "", replica, copyHeaders()))
		if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
			t.Fatalf("CopyObject query REPLICA authorized = %d: %s", resp.Code, resp.Body.String())
		}
		copied := retStoredObject(t, obj, bucket, "copy-authorized", "")
		if types.MetadataValueFold(copied.UserDefined, "x-amz-meta-copied") != "yes" {
			t.Fatalf("authorized query REPLICA CopyObject metadata = %#v", copied.UserDefined)
		}

		// PostPolicy form fields carrying replication status require ReplicateObject.
		fields := map[string]string{"X-Amz-Replication-Status": "REPLICA"}
		resp = retServe(t, router, postPolicyChecksumRequestWithCredentials(t, bucket, "post-spoof", []byte("post payload"), fields, putOnly))
		if resp.Code != http.StatusForbidden {
			t.Fatalf("PostPolicy form REPLICA with PutObject only = %d, want 403: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "post-spoof/upload.txt", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied PostPolicy form REPLICA mutated storage: %v", err)
		}
		standardPost := retServe(t, router, postPolicyChecksumRequestWithCredentials(t, bucket, "post-standard", []byte("post payload"), nil, putOnly))
		if standardPost.Code != http.StatusNoContent {
			t.Fatalf("standard PostPolicy metadata = %d: %s", standardPost.Code, standardPost.Body.String())
		}
		standardPostInfo := retStoredObject(t, obj, bucket, "post-standard/upload.txt", "")
		if types.MetadataValueFold(standardPostInfo.UserDefined, "x-amz-meta-uuid") != "1234" || standardPostInfo.UserDefined[xhttp.AmzBucketReplicationStatus] == "REPLICA" {
			t.Fatalf("standard PostPolicy metadata lost: %#v", standardPostInfo.UserDefined)
		}
		resp = retServe(t, router, postPolicyChecksumRequestWithCredentials(t, bucket, "post-authorized", []byte("post payload"), fields, replica))
		if resp.Code != http.StatusNoContent {
			t.Fatalf("authorized PostPolicy form REPLICA = %d: %s", resp.Code, resp.Body.String())
		}
		postInfo := retStoredObject(t, obj, bucket, "post-authorized/upload.txt", "")
		if postInfo.UserDefined[xhttp.AmzBucketReplicationStatus] != "REPLICA" || types.MetadataValueFold(postInfo.UserDefined, "x-amz-meta-uuid") != "1234" {
			t.Fatalf("authorized PostPolicy form REPLICA metadata = %#v", postInfo.UserDefined)
		}
		_ = json.Valid
	}, nil)
}

func TestReplicationRetentionExplicitMinimumAndDestinationFloors(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		bucket := "replication-retention-floors-" + strings.ToLower(backend)
		retEnableBucket(t, obj, backend, bucket)
		replica := retReplicationUser(t, obj, "ret-floors-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")
		now := time.Now().UTC().Truncate(time.Second)
		duration := func(days uint64) objectlock.EventHoldDuration { return objectlock.EventHoldDuration{Days: &days} }
		seed := func(key string, state objectlock.EventHoldState) types.ObjectInfo {
			t.Helper()
			encoded := retEncodedEventState(t, state)
			metadata := map[string]string{
				objectlock.EventHoldMetadataKey:                     encoded,
				strings.ToLower(xhttp.AmzObjectLockMode):            string(state.Mode),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): state.HighWater.UTC().Format(iso8601TimeFormat),
				"x-amz-meta-keep":                                   "yes",
			}
			return objectLockSecurityPut(t, obj, bucket, key, metadata)
		}
		update := func(key string, current types.ObjectInfo, incoming objectlock.EventHoldState) (types.ObjectInfo, objectlock.EventHoldState) {
			t.Helper()
			headers := rfixReplicaHeaders("", current.VersionID, current.ETag, current.ModTime.Format(time.RFC3339Nano), retEncodedEventState(t, incoming))
			target := "http://openstor.test/" + bucket + "/" + key + "?" + retReplicationRetentionQ + "="
			if current.VersionID != "" {
				target += "&versionId=" + url.QueryEscape(current.VersionID)
			}
			resp := retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, headers))
			if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
				t.Fatalf("retention update %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			stored := retStoredObject(t, obj, bucket, key, current.VersionID)
			state, present := retEventStateMeta(t, stored)
			if !present {
				t.Fatalf("retention update %s lost state: %#v", key, stored.UserDefined)
			}
			if stored.UserDefined["x-amz-meta-keep"] != "yes" {
				t.Fatalf("retention update %s lost unrelated metadata: %#v", key, stored.UserDefined)
			}
			return stored, state
		}

		t.Run("on-explicit-minimum-raise", func(t *testing.T) {
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(5),
				ExplicitMin: now.Add(15 * 24 * time.Hour), HighWater: now.Add(15 * 24 * time.Hour),
			}
			info := seed("on-raise", existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(5),
				ExplicitMin: now.Add(20 * 24 * time.Hour), HighWater: now.Add(50 * 24 * time.Hour),
			}
			_, state := update("on-raise", info, incoming)
			if state.State != objectlock.EventHoldOn || state.Duration.Days == nil || *state.Duration.Days != 5 {
				t.Fatalf("ON explicit update state = %+v", state)
			}
			if state.HighWater.Before(incoming.ExplicitMin.Add(-time.Second)) || state.HighWater.After(incoming.ExplicitMin.Add(time.Minute)) {
				t.Fatalf("ON explicit update high-water = %s, want %s (not stale 50d)", state.HighWater, incoming.ExplicitMin)
			}
			if state.ExplicitMin.Before(incoming.ExplicitMin.Add(-time.Second)) {
				t.Fatalf("ON explicit update explicit minimum = %s, want >= %s", state.ExplicitMin, incoming.ExplicitMin)
			}
		})

		t.Run("on-preserves-higher-destination-floor", func(t *testing.T) {
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(5),
				ExplicitMin: now.Add(25 * 24 * time.Hour), HighWater: now.Add(25 * 24 * time.Hour),
			}
			info := seed("on-preserve", existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(2),
				ExplicitMin: now.Add(5 * 24 * time.Hour), HighWater: now.Add(50 * 24 * time.Hour),
			}
			_, state := update("on-preserve", info, incoming)
			if state.Duration.Days == nil || *state.Duration.Days != 2 {
				t.Fatalf("ON preserve update duration = %+v, want 2", state.Duration)
			}
			if state.HighWater.Before(existing.HighWater.Add(-time.Second)) || state.HighWater.After(existing.HighWater.Add(time.Minute)) {
				t.Fatalf("ON preserve update shortened destination floor: before=%s after=%s", existing.HighWater, state.HighWater)
			}
			if state.ExplicitMin.Before(existing.ExplicitMin.Add(-time.Second)) {
				t.Fatalf("ON preserve update shortened explicit minimum: before=%s after=%s", existing.ExplicitMin, state.ExplicitMin)
			}
		})

		t.Run("off-preserves-higher-destination-floor", func(t *testing.T) {
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(3),
				ExplicitMin: now.Add(15 * 24 * time.Hour), HighWater: now.Add(15 * 24 * time.Hour),
			}
			info := seed("off-release", existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff, Duration: duration(3),
				ExplicitMin: now.Add(5 * 24 * time.Hour), HighWater: now.Add(40 * 24 * time.Hour), ReleasedAt: now.Add(-24 * time.Hour),
			}
			_, state := update("off-release", info, incoming)
			if state.State != objectlock.EventHoldOff {
				t.Fatalf("OFF release state = %+v", state)
			}
			if state.HighWater.Before(existing.HighWater.Add(-time.Second)) || state.HighWater.After(existing.HighWater.Add(time.Minute)) {
				t.Fatalf("OFF release shortened destination floor: before=%s after=%s", existing.HighWater, state.HighWater)
			}
			if state.ExplicitMin.Before(existing.ExplicitMin.Add(-time.Second)) {
				t.Fatalf("OFF release shortened destination explicit minimum: before=%s after=%s", existing.ExplicitMin, state.ExplicitMin)
			}
		})

		t.Run("off-existing-off-raises-explicit-minimum-and-preserves-release", func(t *testing.T) {
			releasedAt := now.Add(-2 * time.Hour)
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff, Duration: duration(3),
				ExplicitMin: now.Add(5 * 24 * time.Hour), HighWater: now.Add(5 * 24 * time.Hour), ReleasedAt: releasedAt,
			}
			info := seed("off-raise", existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff, Duration: duration(3),
				ExplicitMin: now.Add(10 * 24 * time.Hour), HighWater: now.Add(2 * 24 * time.Hour), ReleasedAt: now.Add(-24 * time.Hour),
			}
			_, state := update("off-raise", info, incoming)
			if state.State != objectlock.EventHoldOff || state.Duration.Days == nil || *state.Duration.Days != 3 {
				t.Fatalf("OFF existing raise state = %+v", state)
			}
			if state.ExplicitMin.Before(incoming.ExplicitMin.Add(-time.Second)) {
				t.Fatalf("OFF existing raise explicit minimum = %s, want >= %s", state.ExplicitMin, incoming.ExplicitMin)
			}
			if state.HighWater.Before(incoming.ExplicitMin.Add(-time.Second)) || state.HighWater.After(incoming.ExplicitMin.Add(time.Minute)) {
				t.Fatalf("OFF existing raise high-water = %s, want %s", state.HighWater, incoming.ExplicitMin)
			}
			if !state.ReleasedAt.Equal(releasedAt) {
				t.Fatalf("OFF existing raise changed release time: %s -> %s", releasedAt, state.ReleasedAt)
			}
			// A later lower explicit-minimum update must not skip or overwrite the floor.
			lower := incoming
			lower.ExplicitMin = now.Add(24 * time.Hour)
			lower.HighWater = now.Add(30 * 24 * time.Hour)
			_, retryState := update("off-raise", info, lower)
			if !retryState.HighWater.Equal(state.HighWater) || !retryState.ReleasedAt.Equal(state.ReleasedAt) {
				t.Fatalf("OFF existing lower update changed floor/release: before=%+v after=%+v", state, retryState)
			}
		})
	}, nil)
}

func TestReplicationCopyObjectRepairClearsDestinationOnlyState(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-clear-destination-state-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		body := []byte("legacy no-state repair payload")
		hasher := checksum.CRC64NVME.New()
		_, _ = hasher.Write(body)
		digest := base64.StdEncoding.EncodeToString(hasher.Sum(nil))
		finalEncoded := `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"` + digest + `"}`
		stateEncoded := `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","parts":[{"number":1,"size":` + strconv.Itoa(len(body)) + `,"digest":"` + digest + `"}]}`
		_, identityEncoded := rfixIdentityJSON(t, bucket, "legacy-clear", "", time.Date(2026, 12, 27, 4, 5, 6, 0, time.UTC), nil)
		seed, err := obj.PutObject(ctx, bucket, "legacy-clear", ifMatchBackendReader(t, string(body)), types.ObjectOptions{
			UserDefined: map[string]string{
				"content-type":                     "text/plain",
				checksum.ChecksumMetadataKey:       finalEncoded,
				checksum.PartStateMetadataKey:      stateEncoded,
				checksum.UploadIdentityMetadataKey: identityEncoded,
				"x-amz-meta-keep":                  "yes",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		headers := make(http.Header)
		headers.Set(retSourceReplicationMark, "true")
		headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
		headers.Set("X-OpenStor-Source-Etag", seed.ETag)
		headers.Set("X-OpenStor-Source-Mtime", seed.ModTime.Format(time.RFC3339Nano))
		headers.Set(xhttp.AmzCopySource, "/"+bucket+"/legacy-clear")
		headers.Set(xhttp.AmzMetadataDirective, "REPLACE")
		headers.Set("X-Amz-Meta-Repaired", "yes")
		replica := retReplicationUser(t, obj, "clear-state-repair-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/legacy-clear", "", replica, headers))
		if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
			t.Fatalf("legacy no-state CopyObject repair = %d: %s", resp.Code, resp.Body.String())
		}
		stored := retStoredObject(t, obj, bucket, "legacy-clear", "")
		for _, key := range []string{checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.LogicalPartStateMetadataKey, checksum.UploadIdentityMetadataKey} {
			if types.MetadataValueFold(stored.UserDefined, key) != "" {
				t.Fatalf("destination-only state %s survived legacy source repair: %#v", key, stored.UserDefined)
			}
		}
		if types.MetadataValueFold(stored.UserDefined, "x-amz-meta-repaired") != "yes" {
			t.Fatalf("repair lost replacement metadata: %#v", stored.UserDefined)
		}
	}, nil)
}
