package s3api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	retSourceVersionHeader   = "X-OpenStor-Source-Version-Id"
	retSourceChecksumAlgo    = "X-OpenStor-Source-Checksum-Algorithm"
	retSourceChecksumType    = "X-OpenStor-Source-Checksum-Type"
	retSourceEventHoldHeader = "X-OpenStor-Source-Event-Hold"
	retSourceUploadIDHeader  = "X-OpenStor-Source-Upload-Identity"
	retSourceReplicationMark = "X-OpenStor-Source-Replication-Request"
	retReplicationRetentionQ = "replication-retention"
)

func retEnableBucket(t *testing.T, obj types.ObjectLayer, backend, bucket string) {
	t.Helper()
	ctx := context.Background()
	if backend == FSTestStr {
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		meta := bucketpkg.NewBucketMetadata(bucket)
		meta.ObjectLockConfigXML = []byte(eventHoldEnabledConfig)
		if err := meta.Save(ctx, obj); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Set(bucket, meta)
		return
	}
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{LockEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(eventHoldVersioningConfig)); err != nil {
		t.Fatal(err)
	}
	if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(eventHoldEnabledConfig)); err != nil {
		t.Fatal(err)
	}
}

func retSourceEventState(t *testing.T, mode objectlock.RetMode, days uint64, explicitMin, highWater time.Time) objectlock.EventHoldState {
	t.Helper()
	duration := objectlock.EventHoldDuration{Days: &days}
	if explicitMin.IsZero() && highWater.IsZero() {
		state, err := objectlock.NewEventHoldState(mode, duration, time.Time{}, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	state := objectlock.EventHoldState{
		Mode: mode, State: objectlock.EventHoldOn, Duration: duration,
		ExplicitMin: explicitMin, HighWater: highWater,
	}
	if state.HighWater.IsZero() {
		state.HighWater = time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	}
	return state
}

func retEncodedEventState(t *testing.T, state objectlock.EventHoldState) string {
	t.Helper()
	encoded, err := state.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func retReplicationUser(t *testing.T, obj types.ObjectLayer, name, bucket string, actions ...string) auth.Credentials {
	t.Helper()
	return objectLockSecurityUser(t, obj, name, bucket, actions...)
}

func retRequest(t *testing.T, method, target, body string, cred auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	return objectLockSecurityRequest(t, method, target, body, cred, headers)
}

func retServe(t *testing.T, router http.Handler, req *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func retResponseETag(resp *httptest.ResponseRecorder) string {
	for _, key := range []string{"ETag", "Etag"} {
		if values := resp.Header()[key]; len(values) != 0 {
			return strings.Trim(values[0], `"`)
		}
	}
	return ""
}

func retStoredObject(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) types.ObjectInfo {
	t.Helper()
	info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{VersionID: versionID})
	if err != nil {
		t.Fatalf("GetObjectInfo(%s/%s): %v", bucket, key, err)
	}
	return info
}

func retEventStateMeta(t *testing.T, info types.ObjectInfo) (objectlock.EventHoldState, bool) {
	t.Helper()
	state, present, err := objectlock.GetEventHoldStateMeta(info.UserDefined)
	if err != nil {
		t.Fatalf("decode stored event hold: %v", err)
	}
	return state, present
}

func TestReplicationRetentionSourceStateAuthorizationAndSpoofing(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, root auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "replication-retention-auth"
		retEnableBucket(t, obj, backend, bucket)
		now := time.Now().UTC().Truncate(time.Second)
		eventState := retEncodedEventState(t, retSourceEventState(t, objectlock.RetGovernance, 3, time.Time{}, time.Time{}))
		identity := checksum.UploadIdentity{
			UploadID: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", Bucket: "source-bucket", Object: "key",
			VersionID: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", Initiated: now, StorageClass: "STANDARD", Completed: true,
		}
		identityJSON, err := checksum.EncodeUploadIdentity(identity)
		if err != nil {
			t.Fatal(err)
		}
		validHeaders := func() http.Header {
			h := make(http.Header)
			h.Set(retSourceReplicationMark, "true")
			h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
			h.Set(retSourceChecksumAlgo, "SHA256")
			h.Set(retSourceChecksumType, "FULL_OBJECT")
			h.Set(retSourceEventHoldHeader, eventState)
			if backend != FSTestStr {
				h.Set(retSourceVersionHeader, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
			}
			h.Set("X-OpenStor-Source-Etag", "source-etag")
			h.Set("X-OpenStor-Source-Mtime", now.Format(time.RFC3339Nano))
			h.Set(retSourceUploadIDHeader, identityJSON)
			return h
		}
		putObjectOnly := retReplicationUser(t, obj, "ret-put-only", bucket, "s3:PutObject")
		putRetention := retReplicationUser(t, obj, "ret-put-retention", bucket, "s3:PutObject", "s3:PutObjectRetention")
		replica := retReplicationUser(t, obj, "ret-replica", bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")

		t.Run("ordinary-client-cannot-set-reserved-replication-state", func(t *testing.T) {
			headers := validHeaders()
			req := retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/spoofed", "payload", putObjectOnly, headers)
			resp := retServe(t, router, req)
			if resp.Code != http.StatusForbidden {
				t.Fatalf("ordinary client with replication state headers got %d, want 403: %s", resp.Code, resp.Body.String())
			}
			if _, err := obj.GetObjectInfo(context.Background(), bucket, "spoofed", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("denied spoof write created object: %v", err)
			}
		})

		t.Run("authenticated-user-without-replication-request-marker-rejected", func(t *testing.T) {
			headers := validHeaders()
			headers.Del(retSourceReplicationMark)
			req := retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/no-marker", "payload", replica, headers)
			resp := retServe(t, router, req)
			if resp.Code != http.StatusForbidden {
				t.Fatalf("missing replication request marker got %d, want 403: %s", resp.Code, resp.Body.String())
			}
			if _, err := obj.GetObjectInfo(context.Background(), bucket, "no-marker", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("missing marker request created object: %v", err)
			}
		})

		t.Run("putobject-accepts-authenticated-small-state-and-preserves-identity", func(t *testing.T) {
			headers := validHeaders()
			req := retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/replicated", "replicated payload", replica, headers)
			resp := retServe(t, router, req)
			if resp.Code != http.StatusOK {
				t.Fatalf("valid replication PUT got %d: %s", resp.Code, resp.Body.String())
			}
			info := retStoredObject(t, obj, bucket, "replicated", "")
			if info.ETag != "source-etag" {
				t.Fatalf("stored etag = %q, want source-etag", info.ETag)
			}
			if info.ReplicationStatus.String() != "REPLICA" {
				t.Fatalf("stored replication status = %q, want REPLICA", info.ReplicationStatus)
			}
			state, present := retEventStateMeta(t, info)
			if !present || state.State != objectlock.EventHoldOn || state.Mode != objectlock.RetGovernance || state.Duration.Days == nil || *state.Duration.Days != 3 {
				t.Fatalf("stored event hold state = %+v present=%v", state, present)
			}
			checksumMeta, ok, err := readObjectChecksumMetadata(info)
			if err != nil || !ok || checksumMeta.Algorithm != checksum.SHA256 || checksumMeta.Type != checksum.FULL_OBJECT {
				t.Fatalf("stored checksum = %+v ok=%v err=%v", checksumMeta, ok, err)
			}
			wantDigest := sha256.Sum256([]byte("replicated payload"))
			if checksumMeta.Digest != base64.StdEncoding.EncodeToString(wantDigest[:]) {
				t.Fatalf("stored checksum digest = %q", checksumMeta.Digest)
			}
			storedIdentityJSON := copyMetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey)
			storedIdentity, err := checksum.DecodeUploadIdentity(storedIdentityJSON)
			if err != nil {
				t.Fatalf("decode stored identity %q: %v", storedIdentityJSON, err)
			}
			if storedIdentity.UploadID != identity.UploadID || storedIdentity.Bucket != bucket || storedIdentity.Object != "replicated" || !storedIdentity.Completed {
				t.Fatalf("stored identity = %+v", storedIdentity)
			}
		})

		t.Run("new-multipart-putpart-complete-enforce-same-auth-and-preserve-completion", func(t *testing.T) {
			// Spoofed initiation with only PutObject must be rejected before upload creation.
			initHeaders := validHeaders()
			initHeaders.Set(retSourceChecksumAlgo, "SHA256")
			initHeaders.Set(retSourceChecksumType, "COMPOSITE")
			initHeaders.Del(retSourceVersionHeader) // destination unversioned/suspended explicit null not required here
			initReq := retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/multipart-rep?uploads=", "", putObjectOnly, initHeaders)
			initResp := retServe(t, router, initReq)
			if initResp.Code != http.StatusForbidden {
				t.Fatalf("spoofed multipart initiation got %d: %s", initResp.Code, initResp.Body.String())
			}

			initHeaders = validHeaders()
			initHeaders.Set(retSourceChecksumAlgo, "SHA256")
			initHeaders.Set(retSourceChecksumType, "COMPOSITE")
			initHeaders.Del(retSourceVersionHeader)
			// Give the source event hold its own time baseline.
			initHeaders.Set("X-OpenStor-Source-Mtime", now.Format(time.RFC3339Nano))
			initReq = retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/multipart-rep?uploads=", "", replica, initHeaders)
			initResp = retServe(t, router, initReq)
			if initResp.Code != http.StatusOK {
				t.Fatalf("valid multipart initiation got %d: %s", initResp.Code, initResp.Body.String())
			}
			var initResult struct {
				UploadID string `xml:"UploadId"`
			}
			if err := xml.Unmarshal(initResp.Body.Bytes(), &initResult); err != nil || initResult.UploadID == "" {
				t.Fatalf("decode initiate response %q: %v", initResp.Body.String(), err)
			}

			partBody := []byte("multipart payload")
			partSum := sha256.Sum256(partBody)
			partHeaders := validHeaders()
			partHeaders.Set(retSourceChecksumAlgo, "SHA256")
			partHeaders.Set(retSourceChecksumType, "COMPOSITE")
			partHeaders.Del(retSourceVersionHeader)
			partHeaders.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(partSum[:]))
			partURL := "http://openstor.test/" + bucket + "/multipart-rep?partNumber=1&uploadId=" + url.QueryEscape(initResult.UploadID)
			spoofPart := retRequest(t, http.MethodPut, partURL, string(partBody), putObjectOnly, partHeaders)
			spoofPartResp := retServe(t, router, spoofPart)
			if spoofPartResp.Code != http.StatusForbidden {
				t.Fatalf("spoofed PutObjectPart got %d: %s", spoofPartResp.Code, spoofPartResp.Body.String())
			}
			partReq := retRequest(t, http.MethodPut, partURL, string(partBody), replica, partHeaders)
			partResp := retServe(t, router, partReq)
			if partResp.Code != http.StatusOK {
				t.Fatalf("valid PutObjectPart got %d: %s", partResp.Code, partResp.Body.String())
			}
			partETag := retResponseETag(partResp)
			completeBody := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"%s"</ETag><ChecksumSHA256>%s</ChecksumSHA256></Part></CompleteMultipartUpload>`, partETag, base64.StdEncoding.EncodeToString(partSum[:]))
			completeURL := "http://openstor.test/" + bucket + "/multipart-rep?uploadId=" + url.QueryEscape(initResult.UploadID)
			completeHeaders := validHeaders()
			completeHeaders.Set(retSourceChecksumAlgo, "SHA256")
			completeHeaders.Set(retSourceChecksumType, "COMPOSITE")
			completeHeaders.Set(retSourceEventHoldHeader, eventState)
			completeHeaders.Set(retSourceUploadIDHeader, identityJSON)
			completeHeaders.Del(retSourceVersionHeader)
			spoofComplete := retRequest(t, http.MethodPost, completeURL, completeBody, putRetention, completeHeaders)
			spoofCompleteResp := retServe(t, router, spoofComplete)
			if spoofCompleteResp.Code != http.StatusForbidden {
				t.Fatalf("spoofed CompleteMultipartUpload got %d: %s", spoofCompleteResp.Code, spoofCompleteResp.Body.String())
			}
			completeReq := retRequest(t, http.MethodPost, completeURL, completeBody, replica, completeHeaders)
			completeResp := retServe(t, router, completeReq)
			if completeResp.Code != http.StatusOK {
				t.Fatalf("valid CompleteMultipartUpload got %d: %s", completeResp.Code, completeResp.Body.String())
			}
			info := retStoredObject(t, obj, bucket, "multipart-rep", "")
			if info.ETag != "source-etag" {
				t.Fatalf("completion ETag = %q, want preserved source-etag", info.ETag)
			}
			if info.ReplicationStatus.String() != "REPLICA" {
				t.Fatalf("completion replication status = %q, want REPLICA", info.ReplicationStatus)
			}
			if !info.ModTime.Equal(now) {
				t.Fatalf("completion ModTime = %s, want %s", info.ModTime, now)
			}
			checksumMeta, ok, err := readObjectChecksumMetadata(info)
			if err != nil || !ok || checksumMeta.Algorithm != checksum.SHA256 || checksumMeta.Type != checksum.COMPOSITE {
				t.Fatalf("completion checksum = %+v ok=%v err=%v", checksumMeta, ok, err)
			}
			wantComposite, compErr := checksum.SHA256.Composite([]checksum.PartChecksum{{Number: 1, Size: int64(len(partBody)), Digest: partSum[:]}})
			if compErr != nil {
				t.Fatal(compErr)
			}
			if checksumMeta.Digest != wantComposite {
				t.Fatalf("completion checksum digest = %q, want %q", checksumMeta.Digest, wantComposite)
			}
			state, present := retEventStateMeta(t, info)
			if !present || state.State != objectlock.EventHoldOn {
				t.Fatalf("completion lost event hold state: %+v present=%v", state, present)
			}
			storedIdentityJSON := copyMetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey)
			storedIdentity, err := checksum.DecodeUploadIdentity(storedIdentityJSON)
			if err != nil {
				t.Fatalf("decode completion identity %q: %v", storedIdentityJSON, err)
			}
			if storedIdentity.UploadID != identity.UploadID || storedIdentity.Bucket != bucket || storedIdentity.Object != "multipart-rep" || !storedIdentity.Completed {
				t.Fatalf("completion identity = %+v", storedIdentity)
			}
		})

		t.Run("dedicated-retention-update-requires-authenticated-replication", func(t *testing.T) {
			current := retStoredObject(t, obj, bucket, "multipart-rep", "")
			target := "http://openstor.test/" + bucket + "/multipart-rep?" + retReplicationRetentionQ + "="
			if current.VersionID != "" {
				target += "&versionId=" + url.QueryEscape(current.VersionID)
			}
			dedicatedHeaders := func() http.Header {
				h := validHeaders()
				h.Set(retSourceEventHoldHeader, eventState)
				h.Del(retSourceUploadIDHeader)
				if current.VersionID != "" {
					h.Set(retSourceVersionHeader, current.VersionID)
				} else {
					h.Del(retSourceVersionHeader)
				}
				return h
			}
			req := retRequest(t, http.MethodPut, target, "", putRetention, dedicatedHeaders())
			resp := retServe(t, router, req)
			if resp.Code != http.StatusForbidden {
				t.Fatalf("ordinary PutObjectRetention user reached replication-retention update: %d %s", resp.Code, resp.Body.String())
			}
			req = retRequest(t, http.MethodPut, target, "", replica, dedicatedHeaders())
			resp = retServe(t, router, req)
			if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
				t.Fatalf("valid replication-retention update got %d: %s", resp.Code, resp.Body.String())
			}
		})
		_ = root
	}, nil)
}

func TestReplicationRetentionDestinationTimeReleaseComputation(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			// FS does not support historical/versioned object-lock metadata writes.
			return
		}
		bucket := "replication-destination-release"
		retEnableBucket(t, obj, backend, bucket)
		replica := retReplicationUser(t, obj, "ret-release-replica", bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")
		cases := []struct {
			name        string
			duration    uint64
			explicitMin time.Duration
			highWater   time.Duration
			want        time.Duration
		}{
			{name: "destination-release-time-plus-duration", duration: 2, explicitMin: -24 * time.Hour, highWater: -12 * time.Hour, want: 2 * 24 * time.Hour},
			{name: "explicit-minimum-floor", duration: 2, explicitMin: 10 * 24 * time.Hour, highWater: -12 * time.Hour, want: 10 * 24 * time.Hour},
			{name: "high-water-floor", duration: 2, explicitMin: -24 * time.Hour, highWater: 15 * 24 * time.Hour, want: 15 * 24 * time.Hour},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				key := "release-" + tc.name
				now := time.Now().UTC().Truncate(time.Second)
				state := retSourceEventState(t, objectlock.RetGovernance, tc.duration, now.Add(tc.explicitMin), now.Add(tc.highWater))
				encoded := retEncodedEventState(t, state)
				metadata := map[string]string{
					types.EventHoldMetadataKey:                          encoded,
					strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetGovernance),
					strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): state.HighWater.UTC().Format(iso8601TimeFormat),
					"x-amz-meta-keep":                                   "preserved",
				}
				info := objectLockSecurityPut(t, obj, bucket, key, metadata)

				// Source release carries stale source timestamps that must not be
				// copied blindly to the destination.
				sourceReleaseAt := now.Add(-5 * 24 * time.Hour)
				sourceBogusFinal := now.Add(30 * 24 * time.Hour)
				offState := objectlock.EventHoldState{
					Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff,
					Duration:    objectlock.EventHoldDuration{Days: &tc.duration},
					ExplicitMin: now.Add(tc.explicitMin), HighWater: sourceBogusFinal, ReleasedAt: sourceReleaseAt,
				}
				offEncoded := retEncodedEventState(t, offState)
				headers := make(http.Header)
				headers.Set(retSourceReplicationMark, "true")
				headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
				headers.Set(retSourceEventHoldHeader, offEncoded)
				headers.Set("X-OpenStor-Source-Etag", info.ETag)
				headers.Set("X-OpenStor-Source-Mtime", info.ModTime.Format(time.RFC3339Nano))
				headers.Set(retSourceVersionHeader, info.VersionID)
				target := "http://openstor.test/" + bucket + "/" + key + "?" + retReplicationRetentionQ + "=&versionId=" + url.QueryEscape(info.VersionID)
				before := time.Now().UTC()
				resp := retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, headers))
				after := time.Now().UTC()
				if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
					t.Fatalf("replication-retention update status = %d: %s", resp.Code, resp.Body.String())
				}
				current := retStoredObject(t, obj, bucket, key, info.VersionID)
				released, present := retEventStateMeta(t, current)
				if !present || released.State != objectlock.EventHoldOff {
					t.Fatalf("release cleared or failed to store OFF state: %+v present=%v", released, present)
				}
				if released.Duration.Days == nil || *released.Duration.Days != tc.duration {
					t.Fatalf("release lost stored duration: %+v", released.Duration)
				}
				if !released.ReleasedAt.Equal(before) && (released.ReleasedAt.Before(before.Add(-time.Second)) || released.ReleasedAt.After(after.Add(time.Second))) {
					t.Fatalf("destination release time = %s, want between %s and %s (not source %s)", released.ReleasedAt, before, after, sourceReleaseAt)
				}
				wantFinal := now.Add(tc.want)
				if released.HighWater.Before(wantFinal.Add(-time.Minute)) || released.HighWater.After(after.Add(time.Duration(tc.want)+time.Minute)) {
					t.Fatalf("destination final date = %s, want near %s", released.HighWater, wantFinal)
				}
				if released.HighWater.After(now.Add(20 * 24 * time.Hour)) {
					t.Fatalf("destination copied stale source final timestamp %s", released.HighWater)
				}
				if current.UserDefined["x-amz-meta-keep"] != "preserved" {
					t.Fatalf("release update lost unrelated metadata: %#v", current.UserDefined)
				}
				if current.VersionID != info.VersionID || !current.ModTime.Equal(info.ModTime) {
					t.Fatalf("release update changed version identity: %q %s", current.VersionID, current.ModTime)
				}
				if got := current.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)]; got == "" {
					t.Fatalf("release update did not store static final date: %#v", current.UserDefined)
				}
				// Retry is idempotent: it must not extend or clear the destination state.
				firstReleasedAt := released.ReleasedAt
				firstHighWater := released.HighWater
				resp = retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, headers))
				if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
					t.Fatalf("retry status = %d: %s", resp.Code, resp.Body.String())
				}
				afterRetry := retStoredObject(t, obj, bucket, key, info.VersionID)
				retryState, _ := retEventStateMeta(t, afterRetry)
				if !retryState.ReleasedAt.Equal(firstReleasedAt) || !retryState.HighWater.Equal(firstHighWater) {
					t.Fatalf("retry mutated destination release state: %+v -> %+v", released, retryState)
				}
			})
		}
	}, nil)
}

func TestReplicationRetentionMultipartCompletionPreservesMTimeVersionAndETag(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, root auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket := "replication-completion-state"
		retEnableBucket(t, obj, backend, bucket)
		replica := retReplicationUser(t, obj, "ret-complete-replica", bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")
		now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
		sourceVersion := "cccccccc-cccc-cccc-cccc-cccccccccccc"
		eventState := retEncodedEventState(t, retSourceEventState(t, objectlock.RetGovernance, 4, time.Time{}, time.Time{}))
		sourceIdentity := checksum.UploadIdentity{
			UploadID: "dddddddd-dddd-dddd-dddd-dddddddddddd", Bucket: "source-bucket", Object: "key",
			VersionID: sourceVersion, Initiated: now, StorageClass: "STANDARD", Completed: true,
		}
		sourceIdentityJSON, _ := checksum.EncodeUploadIdentity(sourceIdentity)
		headers := make(http.Header)
		headers.Set(retSourceReplicationMark, "true")
		headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
		headers.Set(retSourceChecksumAlgo, "SHA256")
		headers.Set(retSourceChecksumType, "COMPOSITE")
		headers.Set(retSourceEventHoldHeader, eventState)
		headers.Set(retSourceVersionHeader, sourceVersion)
		headers.Set("X-OpenStor-Source-Etag", "preserved-source-etag")
		headers.Set("X-OpenStor-Source-Mtime", now.Format(time.RFC3339Nano))
		headers.Set(retSourceUploadIDHeader, sourceIdentityJSON)

		initURL := "http://openstor.test/" + bucket + "/completion-object?uploads=&versionId=" + url.QueryEscape(sourceVersion)
		initResp := retServe(t, router, retRequest(t, http.MethodPost, initURL, "", replica, headers))
		if initResp.Code != http.StatusOK {
			t.Fatalf("initiate multipart got %d: %s", initResp.Code, initResp.Body.String())
		}
		var initResult struct {
			UploadID string `xml:"UploadId"`
		}
		if err := xml.Unmarshal(initResp.Body.Bytes(), &initResult); err != nil || initResult.UploadID == "" {
			t.Fatalf("decode initiate response: %v %q", err, initResp.Body.String())
		}
		if got := initResp.Header().Get(xhttp.AmzVersionID); got != sourceVersion {
			t.Fatalf("initiate version = %q, want %q", got, sourceVersion)
		}
		body := []byte("completion body")
		sum := sha256.Sum256(body)
		digest := base64.StdEncoding.EncodeToString(sum[:])
		partHeaders := headers.Clone()
		partHeaders.Set("X-Amz-Checksum-Sha256", digest)
		partURL := "http://openstor.test/" + bucket + "/completion-object?partNumber=1&uploadId=" + url.QueryEscape(initResult.UploadID)
		partResp := retServe(t, router, retRequest(t, http.MethodPut, partURL, string(body), replica, partHeaders))
		if partResp.Code != http.StatusOK {
			t.Fatalf("upload part got %d: %s", partResp.Code, partResp.Body.String())
		}
		partETag := retResponseETag(partResp)
		completeBody := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"%s"</ETag><ChecksumSHA256>%s</ChecksumSHA256></Part></CompleteMultipartUpload>`, partETag, digest)
		// Completion intentionally repeats source state fields; it must not drop
		// MTime, version, replication status, ETag or upload identity.
		completeURL := "http://openstor.test/" + bucket + "/completion-object?uploadId=" + url.QueryEscape(initResult.UploadID) + "&versionId=" + url.QueryEscape(sourceVersion)
		completeResp := retServe(t, router, retRequest(t, http.MethodPost, completeURL, completeBody, replica, headers))
		if completeResp.Code != http.StatusOK {
			t.Fatalf("complete multipart got %d: %s", completeResp.Code, completeResp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "completion-object", sourceVersion)
		if info.ETag != "preserved-source-etag" {
			t.Fatalf("completion ETag = %q, want preserved-source-etag", info.ETag)
		}
		if info.VersionID != sourceVersion {
			t.Fatalf("completion VersionID = %q, want %q", info.VersionID, sourceVersion)
		}
		if !info.ModTime.Equal(now) {
			t.Fatalf("completion MTime = %s, want %s", info.ModTime, now)
		}
		if info.ReplicationStatus.String() != "REPLICA" {
			t.Fatalf("completion replication status = %q", info.ReplicationStatus)
		}
		wantComposite, compErr := checksum.SHA256.Composite([]checksum.PartChecksum{{Number: 1, Size: int64(len(body)), Digest: sum[:]}})
		if compErr != nil {
			t.Fatal(compErr)
		}
		checksumMeta, ok, err := readObjectChecksumMetadata(info)
		if err != nil || !ok || checksumMeta.Algorithm != checksum.SHA256 || checksumMeta.Type != checksum.COMPOSITE || checksumMeta.Digest != wantComposite {
			t.Fatalf("completion checksum = %+v ok=%v err=%v want digest %s", checksumMeta, ok, err, wantComposite)
		}
		state, present := retEventStateMeta(t, info)
		if !present || state.State != objectlock.EventHoldOn || state.Mode != objectlock.RetGovernance {
			t.Fatalf("completion lost replicated event hold state: %+v present=%v", state, present)
		}
		decodedIdentity, err := checksum.DecodeUploadIdentity(copyMetadataValue(info.UserDefined, checksum.UploadIdentityMetadataKey))
		if err != nil {
			t.Fatalf("completion upload identity decode: %v", err)
		}
		if decodedIdentity.UploadID != sourceIdentity.UploadID || decodedIdentity.Initiated != now || decodedIdentity.Bucket != bucket || decodedIdentity.Object != "completion-object" || !decodedIdentity.Completed {
			t.Fatalf("completion upload identity = %+v", decodedIdentity)
		}
		// Verify the stored object is still readable with the original bytes.
		getReq := retRequest(t, http.MethodGet, "http://openstor.test/"+bucket+"/completion-object?versionId="+url.QueryEscape(sourceVersion), "", root, nil)
		getResp := retServe(t, router, getReq)
		if getResp.Code != http.StatusOK || !bytes.Equal(getResp.Body.Bytes(), body) {
			t.Fatalf("GET replicated completion = %d %q", getResp.Code, getResp.Body.Bytes())
		}
		_ = io.Discard
	}, nil)
}

func TestReplicationRetentionSSES3DestinationSuccess(t *testing.T) {
	os.Setenv("OPENSTOR_KMS_MASTER_KEY", "replication-test-key:6368616e676520746869732070617373776f726420746f206120736563726574")
	t.Cleanup(func() { os.Setenv("OPENSTOR_KMS_MASTER_KEY", "") })
	var err error
	GlobalKMS, err = crypto.NewKMSFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { GlobalKMS = nil })
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, root auth.Credentials, t *testing.T) {
		bucket := "replication-sse-s3-destination"
		if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		replica := retReplicationUser(t, obj, "ret-sse-replica", bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		now := time.Now().UTC().Truncate(time.Second)
		headers := make(http.Header)
		headers.Set(retSourceReplicationMark, "true")
		headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
		headers.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		headers.Set(retSourceChecksumAlgo, "SHA256")
		headers.Set(retSourceChecksumType, "FULL_OBJECT")
		headers.Set("X-OpenStor-Source-Etag", "sse-source-etag")
		headers.Set("X-OpenStor-Source-Mtime", now.Format(time.RFC3339Nano))
		payload := "encrypted replicated payload"
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/sse", payload, replica, headers))
		if resp.Code != http.StatusOK {
			t.Fatalf("SSE-S3 replication PUT got %d: %s", resp.Code, resp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "sse", "")
		sum := sha256.Sum256([]byte(payload))
		checksumMeta, ok, err := readObjectChecksumMetadata(info)
		if err != nil || !ok || checksumMeta.Digest != base64.StdEncoding.EncodeToString(sum[:]) {
			t.Fatalf("SSE-S3 checksum state = %+v ok=%v err=%v", checksumMeta, ok, err)
		}
		getResp := retServe(t, router, retRequest(t, http.MethodGet, "http://openstor.test/"+bucket+"/sse", "", root, nil))
		if getResp.Code != http.StatusOK || getResp.Body.String() != payload {
			t.Fatalf("SSE-S3 GET got %d %q", getResp.Code, getResp.Body.String())
		}
		_ = json.Valid
	}, nil)
}

var _ = xl.ErasureServerPools{}
