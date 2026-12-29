package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func TestReplicationRetentionFixedAndEventHoldModeFloors(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		bucket := "replication-retention-round3-" + strings.ToLower(backend)
		retEnableBucket(t, obj, backend, bucket)
		replica := retReplicationUser(t, obj, "round3-retention-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")
		now := time.Now().UTC().Truncate(time.Second)
		duration := func(days uint64) objectlock.EventHoldDuration {
			return objectlock.EventHoldDuration{Days: &days}
		}
		seedFixed := func(key string, mode objectlock.RetMode, retainUntil time.Time) types.ObjectInfo {
			t.Helper()
			return objectLockSecurityPut(t, obj, bucket, key, map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            string(mode),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): retainUntil.UTC().Format(iso8601TimeFormat),
				"x-amz-meta-keep": "yes",
			})
		}
		seedEvent := func(key string, state objectlock.EventHoldState) types.ObjectInfo {
			t.Helper()
			return objectLockSecurityPut(t, obj, bucket, key, map[string]string{
				objectlock.EventHoldMetadataKey:                     retEncodedEventState(t, state),
				strings.ToLower(xhttp.AmzObjectLockMode):            string(state.Mode),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): state.HighWater.UTC().Format(iso8601TimeFormat),
				"x-amz-meta-keep":                                   "yes",
			})
		}
		update := func(t *testing.T, key string, current types.ObjectInfo, incoming objectlock.EventHoldState) (int, string) {
			t.Helper()
			headers := rfixReplicaHeaders("", current.VersionID, current.ETag, current.ModTime.Format(time.RFC3339Nano), retEncodedEventState(t, incoming))
			target := "http://openstor.test/" + bucket + "/" + key + "?" + retReplicationRetentionQ + "="
			if current.VersionID != "" {
				target += "&versionId=" + url.QueryEscape(current.VersionID)
			}
			resp := retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, headers))
			return resp.Code, resp.Body.String()
		}
		assertKeep := func(t *testing.T, key string, before types.ObjectInfo) types.ObjectInfo {
			t.Helper()
			stored := retStoredObject(t, obj, bucket, key, before.VersionID)
			if stored.UserDefined["x-amz-meta-keep"] != "yes" {
				t.Fatalf("retention update %s lost unrelated metadata: %#v", key, stored.UserDefined)
			}
			return stored
		}
		assertRejectedUnchanged := func(t *testing.T, key string, before types.ObjectInfo, code int, body string) {
			t.Helper()
			if code != http.StatusBadRequest {
				t.Fatalf("retention update %s = %d, want 400: %s", key, code, body)
			}
			stored := assertKeep(t, key, before)
			beforeRet := objectlock.GetObjectRetentionMeta(before.UserDefined)
			afterRet := objectlock.GetObjectRetentionMeta(stored.UserDefined)
			if afterRet.Mode != beforeRet.Mode || !afterRet.RetainUntilDate.Time.Equal(beforeRet.RetainUntilDate.Time) {
				t.Fatalf("rejected update %s changed fixed retention: %+v -> %+v", key, beforeRet, afterRet)
			}
			beforeState, beforePresent := retEventStateMeta(t, before)
			afterState, afterPresent := retEventStateMeta(t, stored)
			if beforePresent != afterPresent {
				t.Fatalf("rejected update %s changed event state presence: %v -> %v", key, beforePresent, afterPresent)
			}
			if beforePresent && (afterState.Mode != beforeState.Mode || afterState.State != beforeState.State ||
				!afterState.ExplicitMin.Equal(beforeState.ExplicitMin) || !afterState.HighWater.Equal(beforeState.HighWater)) {
				t.Fatalf("rejected update %s changed event state: %+v -> %+v", key, beforeState, afterState)
			}
		}

		t.Run("fixed-governance-floor-preserved-and-idempotent", func(t *testing.T) {
			key := "fixed-governance-floor"
			fixedUntil := now.Add(30 * 24 * time.Hour)
			info := seedFixed(key, objectlock.RetGovernance, fixedUntil)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(2),
				ExplicitMin: now.Add(24 * time.Hour), HighWater: now.Add(50 * 24 * time.Hour),
			}
			code, body := update(t, key, info, incoming)
			if code != http.StatusNoContent && code != http.StatusOK {
				t.Fatalf("ON update over fixed governance = %d: %s", code, body)
			}
			stored := assertKeep(t, key, info)
			state, present := retEventStateMeta(t, stored)
			if !present || state.State != objectlock.EventHoldOn || state.Mode != objectlock.RetGovernance ||
				state.Duration.Days == nil || *state.Duration.Days != 2 {
				t.Fatalf("fixed floor update state = %+v present=%v", state, present)
			}
			if state.ExplicitMin.Before(fixedUntil.Add(-time.Second)) || state.HighWater.Before(fixedUntil.Add(-time.Second)) {
				t.Fatalf("ON update shortened fixed floor %s: %+v", fixedUntil, state)
			}
			if state.HighWater.After(fixedUntil.Add(time.Minute)) {
				t.Fatalf("ON update adopted stale source high-water: %s", state.HighWater)
			}
			retention := objectlock.GetObjectRetentionMeta(stored.UserDefined)
			if retention.Mode != objectlock.RetGovernance || retention.RetainUntilDate.Time.Before(fixedUntil.Add(-time.Second)) {
				t.Fatalf("stored fixed retention shortened: %+v", retention)
			}
			// Repeating the same update must not shorten the floor or lose metadata.
			code, body = update(t, key, stored, incoming)
			if code != http.StatusNoContent && code != http.StatusOK {
				t.Fatalf("idempotent ON update over fixed governance = %d: %s", code, body)
			}
			retried := assertKeep(t, key, stored)
			retryState, _ := retEventStateMeta(t, retried)
			if retryState.HighWater.Before(state.HighWater.Add(-time.Second)) || retryState.ExplicitMin.Before(state.ExplicitMin.Add(-time.Second)) {
				t.Fatalf("idempotent fixed floor update shortened state: %+v -> %+v", state, retryState)
			}
		})

		t.Run("fixed-compliance-downgrade-rejected", func(t *testing.T) {
			key := "fixed-compliance-downgrade"
			fixedUntil := now.Add(30 * 24 * time.Hour)
			info := seedFixed(key, objectlock.RetCompliance, fixedUntil)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(2),
				ExplicitMin: now.Add(24 * time.Hour), HighWater: now.Add(40 * 24 * time.Hour),
			}
			code, body := update(t, key, info, incoming)
			assertRejectedUnchanged(t, key, info, code, body)
		})

		t.Run("event-compliance-downgrade-rejected", func(t *testing.T) {
			key := "event-compliance-downgrade"
			complianceUntil := now.Add(20 * 24 * time.Hour)
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetCompliance, State: objectlock.EventHoldOn, Duration: duration(5),
				ExplicitMin: complianceUntil, HighWater: complianceUntil,
			}
			info := seedEvent(key, existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(2),
				ExplicitMin: now.Add(24 * time.Hour), HighWater: now.Add(40 * 24 * time.Hour),
			}
			code, body := update(t, key, info, incoming)
			assertRejectedUnchanged(t, key, info, code, body)
		})

		t.Run("fixed-governance-can-strengthen-to-compliance", func(t *testing.T) {
			key := "fixed-governance-strengthen"
			fixedUntil := now.Add(30 * 24 * time.Hour)
			info := seedFixed(key, objectlock.RetGovernance, fixedUntil)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetCompliance, State: objectlock.EventHoldOn, Duration: duration(2),
				ExplicitMin: now.Add(24 * time.Hour), HighWater: now.Add(40 * 24 * time.Hour),
			}
			code, body := update(t, key, info, incoming)
			if code != http.StatusNoContent && code != http.StatusOK {
				t.Fatalf("governance-to-compliance strengthening = %d: %s", code, body)
			}
			stored := assertKeep(t, key, info)
			state, present := retEventStateMeta(t, stored)
			if !present || state.Mode != objectlock.RetCompliance || state.State != objectlock.EventHoldOn {
				t.Fatalf("strengthened fixed state = %+v present=%v", state, present)
			}
			if state.ExplicitMin.Before(fixedUntil.Add(-time.Second)) || state.HighWater.Before(fixedUntil.Add(-time.Second)) {
				t.Fatalf("strengthening shortened fixed floor %s: %+v", fixedUntil, state)
			}
			retention := objectlock.GetObjectRetentionMeta(stored.UserDefined)
			if retention.Mode != objectlock.RetCompliance || retention.RetainUntilDate.Time.Before(fixedUntil.Add(-time.Second)) {
				t.Fatalf("stored retention after strengthening = %+v", retention)
			}
		})

		t.Run("event-floor-preserved-and-strengthened", func(t *testing.T) {
			key := "event-governance-strengthen"
			existingUntil := now.Add(25 * 24 * time.Hour)
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(5),
				ExplicitMin: existingUntil, HighWater: existingUntil,
			}
			info := seedEvent(key, existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetCompliance, State: objectlock.EventHoldOn, Duration: duration(2),
				ExplicitMin: now.Add(24 * time.Hour), HighWater: now.Add(40 * 24 * time.Hour),
			}
			code, body := update(t, key, info, incoming)
			if code != http.StatusNoContent && code != http.StatusOK {
				t.Fatalf("event governance-to-compliance strengthening = %d: %s", code, body)
			}
			stored := assertKeep(t, key, info)
			state, present := retEventStateMeta(t, stored)
			if !present || state.Mode != objectlock.RetCompliance || state.State != objectlock.EventHoldOn || state.Duration.Days == nil || *state.Duration.Days != 2 {
				t.Fatalf("strengthened event state = %+v present=%v", state, present)
			}
			if state.ExplicitMin.Before(existingUntil.Add(-time.Second)) || state.HighWater.Before(existingUntil.Add(-time.Second)) {
				t.Fatalf("ON update shortened event floor %s: %+v", existingUntil, state)
			}
		})

		t.Run("off-compliance-downgrade-rejected", func(t *testing.T) {
			key := "off-compliance-downgrade"
			complianceUntil := now.Add(20 * 24 * time.Hour)
			existing := objectlock.EventHoldState{
				Mode: objectlock.RetCompliance, State: objectlock.EventHoldOn, Duration: duration(5),
				ExplicitMin: complianceUntil, HighWater: complianceUntil,
			}
			info := seedEvent(key, existing)
			incoming := objectlock.EventHoldState{
				Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff, Duration: duration(5),
				ExplicitMin: now.Add(10 * 24 * time.Hour), HighWater: now.Add(10 * 24 * time.Hour), ReleasedAt: now.Add(-time.Hour),
			}
			code, body := update(t, key, info, incoming)
			assertRejectedUnchanged(t, key, info, code, body)
		})
	}, nil)
}

func TestReplicationLegacySinglePutChecksumHeaders(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, root auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-legacy-put-checksum-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		replica := retReplicationUser(t, obj, "round3-legacy-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		now := time.Now().UTC().Truncate(time.Second)
		baseHeaders := func() http.Header {
			headers := make(http.Header)
			headers.Set(retSourceReplicationMark, "true")
			headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
			headers.Set("X-OpenStor-Source-Etag", "legacy-source-etag")
			headers.Set("X-OpenStor-Source-Mtime", now.Format(time.RFC3339Nano))
			return headers
		}
		payload := []byte("legacy no-state single put payload")

		t.Run("valid-legacy-no-state-does-not-invent-checksum", func(t *testing.T) {
			key := "legacy-valid"
			resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, string(payload), replica, baseHeaders()))
			if resp.Code != http.StatusOK {
				t.Fatalf("legacy no-state PUT = %d: %s", resp.Code, resp.Body.String())
			}
			info := retStoredObject(t, obj, bucket, key, "")
			if info.ETag != "legacy-source-etag" {
				t.Fatalf("legacy PUT etag = %q, want legacy-source-etag", info.ETag)
			}
			if _, ok, err := readObjectChecksumMetadata(info); err != nil || ok {
				t.Fatalf("legacy no-state PUT invented checksum metadata: ok=%v err=%v metadata=%v", ok, err, info.UserDefined)
			}
			for _, key := range []string{checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.LogicalPartStateMetadataKey, checksum.UploadIdentityMetadataKey} {
				if types.MetadataValueFold(info.UserDefined, key) != "" {
					t.Fatalf("legacy no-state PUT invented %s: %v", key, info.UserDefined)
				}
			}
			getResp := retServe(t, router, retRequest(t, http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", root, nil))
			if getResp.Code != http.StatusOK || !bytes.Equal(getResp.Body.Bytes(), payload) {
				t.Fatalf("legacy no-state GET = %d %q", getResp.Code, getResp.Body.Bytes())
			}
		})

		t.Run("valid-legacy-default-algorithm-does-not-invent-state", func(t *testing.T) {
			key := "legacy-valid-default-algorithm"
			headers := baseHeaders()
			headers.Set("X-Amz-Checksum-Algorithm", "CRC64NVME")
			resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, string(payload), replica, headers))
			if resp.Code != http.StatusOK {
				t.Fatalf("legacy no-state PUT with default algorithm = %d: %s", resp.Code, resp.Body.String())
			}
			info := retStoredObject(t, obj, bucket, key, "")
			if _, ok, err := readObjectChecksumMetadata(info); err != nil || ok {
				t.Fatalf("legacy default-algorithm PUT invented checksum metadata: ok=%v err=%v metadata=%v", ok, err, info.UserDefined)
			}
		})

		digest := base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4})
		for _, tc := range []struct {
			name    string
			headers map[string]string
		}{
			{name: "digest", headers: map[string]string{"X-Amz-Checksum-Crc32c": digest}},
			{name: "algorithm", headers: map[string]string{"X-Amz-Checksum-Algorithm": "SHA256"}},
			{name: "sdk-algorithm", headers: map[string]string{"X-Amz-Sdk-Checksum-Algorithm": "CRC32C"}},
			{name: "checksum-type", headers: map[string]string{"X-Amz-Checksum-Type": "FULL_OBJECT"}},
			{name: "digest-algorithm-type", headers: map[string]string{
				"X-Amz-Checksum-Crc32c": digest, "X-Amz-Checksum-Algorithm": "CRC32C", "X-Amz-Checksum-Type": "FULL_OBJECT",
			}},
		} {
			t.Run("reject-legacy-"+tc.name, func(t *testing.T) {
				key := "legacy-reject-" + tc.name
				headers := baseHeaders()
				for name, value := range tc.headers {
					headers.Set(name, value)
				}
				resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, string(payload), replica, headers))
				if resp.Code != http.StatusBadRequest {
					t.Fatalf("legacy no-state PUT with %s = %d, want 400: %s", tc.name, resp.Code, resp.Body.String())
				}
				if _, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
					t.Fatalf("rejected legacy checksum claim %s mutated storage: %v", tc.name, err)
				}
			})
		}
	}, nil)
}
