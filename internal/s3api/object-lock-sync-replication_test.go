// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type syncReplicationLayer struct {
	types.ObjectLayer
	mu             sync.Mutex
	acquired       int
	unlocked       int
	doubleUnlocks  int
	failMetadata   bool
	concurrentMode bool
	concurrentErr  error
	concurrentOnce sync.Once
}

func (l *syncReplicationLayer) UnwrapObjectLayer() types.ObjectLayer { return l.ObjectLayer }

func (l *syncReplicationLayer) counts() (acquired, unlocked, doubleUnlocks int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.acquired, l.unlocked, l.doubleUnlocks
}

func (l *syncReplicationLayer) concurrentError() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.concurrentErr
}

func (l *syncReplicationLayer) NewObjectNSLock(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectNSLock, error) {
	locker, err := l.ObjectLayer.NewObjectNSLock(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}
	return &syncReplicationTrackingLock{ObjectNSLock: locker, owner: l}, nil
}

func (l *syncReplicationLayer) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	l.mu.Lock()
	fail := l.failMetadata
	l.mu.Unlock()
	if fail {
		return types.ObjectInfo{}, errors.New("injected metadata commit failure")
	}
	return l.ObjectLayer.PutObjectMetadata(ctx, bucket, object, opts)
}

func (l *syncReplicationLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	if !opts.NoLock && l.concurrentMode {
		l.concurrentOnce.Do(func() {
			updateCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			defer cancel()
			_, err := l.ObjectLayer.PutObjectMetadata(updateCtx, bucket, object, types.ObjectOptions{
				VersionID:   opts.VersionID,
				UserDefined: map[string]string{"x-amz-meta-concurrent": "present"},
			})
			l.mu.Lock()
			l.concurrentErr = err
			l.mu.Unlock()
		})
	}
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

type syncReplicationTrackingLock struct {
	types.ObjectNSLock
	owner    *syncReplicationLayer
	mu       sync.Mutex
	held     bool
	released bool
}

func (l *syncReplicationTrackingLock) GetLock(ctx context.Context, timeout *storagelock.DynamicTimeout) (context.Context, error) {
	ctx, err := l.ObjectNSLock.GetLock(ctx, timeout)
	if err == nil {
		l.mu.Lock()
		l.held = true
		l.mu.Unlock()
		l.owner.mu.Lock()
		l.owner.acquired++
		l.owner.mu.Unlock()
	}
	return ctx, err
}

func (l *syncReplicationTrackingLock) Unlock() {
	l.mu.Lock()
	if !l.held || l.released {
		l.owner.mu.Lock()
		l.owner.doubleUnlocks++
		l.owner.mu.Unlock()
		l.mu.Unlock()
		return
	}
	l.released = true
	l.mu.Unlock()
	l.owner.mu.Lock()
	l.owner.unlocked++
	l.owner.mu.Unlock()
	l.ObjectNSLock.Unlock()
}

type syncReplicationTarget struct {
	mu          sync.Mutex
	destBucket  string
	status      int
	objectHeads int
	lastHeaders http.Header
	headerFn    func(versionID string) (http.Header, error)
}

func (t *syncReplicationTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	bucket, object := splitSyncTargetPath(r.URL.Path)
	if r.Method == http.MethodHead && (object == "" || bucket != t.destBucket) {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodHead || object == "" {
		t.mu.Lock()
		t.objectHeads++
		t.mu.Unlock()
		http.Error(w, "unexpected replication target request", http.StatusNotImplemented)
		return
	}
	t.mu.Lock()
	t.objectHeads++
	status := t.status
	headerFn := t.headerFn
	t.mu.Unlock()
	if status != 0 && status != http.StatusOK {
		w.WriteHeader(status)
		return
	}
	headers, err := headerFn(r.URL.Query().Get("versionId"))
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	for key, values := range headers {
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}
	t.mu.Lock()
	t.lastHeaders = headers.Clone()
	t.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func splitSyncTargetPath(path string) (string, string) {
	trimmed := strings.TrimPrefix(path, "/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], parts[1]
}

func syncTargetHeaders(info types.ObjectInfo) http.Header {
	headers := make(http.Header)
	headers.Set("ETag", `"`+strings.Trim(info.ETag, `"`)+`"`)
	headers.Set("Content-Length", strconv.FormatInt(info.Size, 10))
	headers.Set("X-Amz-Version-Id", info.VersionID)
	headers.Set("X-Amz-Replication-Status", replication.Replica.String())
	if !info.ModTime.IsZero() {
		headers.Set("Last-Modified", info.ModTime.UTC().Format(http.TimeFormat))
		headers.Set(xhttp.OpenStorReplicationMTime, info.ModTime.UTC().Format(time.RFC3339Nano))
	}
	if info.ContentType != "" {
		headers.Set("Content-Type", info.ContentType)
	}
	if info.ContentEncoding != "" {
		headers.Set("Content-Encoding", info.ContentEncoding)
	}
	if !info.Expires.IsZero() {
		headers.Set("Expires", info.Expires.UTC().Format(http.TimeFormat))
	}
	if info.UserTags != "" {
		headers.Set("X-Amz-Tagging", info.UserTags)
	}
	var checksumMetadata, partState, uploadIdentity, eventHold string
	for key, value := range info.UserDefined {
		lower := strings.ToLower(key)
		switch lower {
		case strings.ToLower(checksum.ChecksumMetadataKey):
			checksumMetadata = value
			continue
		case strings.ToLower(checksum.PartStateMetadataKey):
			partState = value
			continue
		case strings.ToLower(checksum.UploadIdentityMetadataKey):
			uploadIdentity = value
			continue
		case strings.ToLower(objectlock.EventHoldMetadataKey):
			eventHold = value
			continue
		}
		if strings.HasPrefix(lower, types.ReservedMetadataPrefixLower) {
			continue
		}
		headers.Set(key, value)
	}
	if eventHold != "" {
		state, err := objectlock.DecodeEventHoldState(eventHold)
		if err == nil {
			headers.Set(xhttp.AmzObjectLockMode, string(state.Mode))
			headers.Set(objectlock.AmzObjectLockEventHold, string(state.State))
			if state.Duration.Days != nil {
				headers.Set(objectlock.AmzObjectLockEventHoldDurationDays, strconv.FormatUint(*state.Duration.Days, 10))
			}
			if state.Duration.Years != nil {
				headers.Set(objectlock.AmzObjectLockEventHoldDurationYears, strconv.FormatUint(*state.Duration.Years, 10))
			}
			if !state.HighWater.IsZero() {
				headers.Set(xhttp.AmzObjectLockRetainUntilDate, state.HighWater.UTC().Format(time.RFC3339Nano))
			}
		}
	}
	if checksumMetadata != "" {
		metadata, err := checksum.DecodeChecksumMetadata(checksumMetadata)
		if err == nil {
			headers.Set("X-Amz-Checksum-Algorithm", metadata.Algorithm.String())
			headers.Set("X-Amz-Checksum-Type", metadata.Type.String())
			headers.Set(metadata.Algorithm.Header(), metadata.Digest)
		}
	}
	if partState != "" {
		state, err := checksum.DecodePartState(partState)
		if err == nil {
			if fingerprint, fpErr := checksum.PartStateFingerprint(&state); fpErr == nil {
				headers.Set(xhttp.OpenStorReplicationPartStateFingerprint, fingerprint)
			}
		}
	}
	if uploadIdentity != "" {
		identity, err := checksum.DecodeUploadIdentity(uploadIdentity)
		if err == nil {
			if fingerprint, fpErr := checksum.UploadIdentityFingerprint(&identity); fpErr == nil {
				headers.Set(xhttp.OpenStorReplicationUploadIdentityFingerprint, fingerprint)
			}
		}
	}
	return headers
}

func newSyncReplicationHandler(t *testing.T, layer *syncReplicationLayer) *Handler {
	t.Helper()
	original := serverState.bucket
	if original == nil {
		t.Fatal("bucket system is not initialized")
	}
	deps := *original.Deps()
	originalUpdate := deps.UpdateReplicationMetadata
	deps.ObjectLayer = nil
	deps.ObjectLayerFunc = func() types.ObjectLayer { return layer }
	deps.UpdateReplicationMetadata = func(ctx context.Context, api types.ObjectLayer, bucket, object string, oi types.ObjectInfo, isObjectReplication bool) error {
		if unwrapper, ok := api.(interface{ UnwrapObjectLayer() types.ObjectLayer }); ok {
			api = unwrapper.UnwrapObjectLayer()
		}
		if originalUpdate == nil {
			return nil
		}
		return originalUpdate(ctx, api, bucket, object, oi, isObjectReplication)
	}
	sys, err := bucketpkg.NewSys(GlobalContext, deps)
	if err != nil {
		t.Fatal(err)
	}
	sys.Metadata = original.Metadata
	sys.Policy = original.Policy
	sys.Versioning = original.Versioning
	sys.ObjectLock = original.ObjectLock
	sys.SSEConfig = original.SSEConfig
	sys.Quota = original.Quota
	sys.Targets = original.Targets
	sys.Lifecycle = original.Lifecycle
	sys.Replication = original.Replication
	sys.ReplicationStats = original.ReplicationStats
	sys.Expiry = original.Expiry
	sys.Transition = original.Transition
	sys.TransitionConcurrent = original.TransitionConcurrent
	api := testHandlerWithObjectAPI(func() types.ObjectLayer { return layer })
	api.Bucket = sys
	return api
}

func setupSyncReplicationBucket(t *testing.T, obj types.ObjectLayer, bucket, destBucket string) string {
	t.Helper()
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{LockEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(eventHoldVersioningConfig)); err != nil {
		t.Fatal(err)
	}
	if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(eventHoldEnabledConfig)); err != nil {
		t.Fatal(err)
	}
	roleARN := "arn:openstor:replication::acct:" + destBucket
	replicationXML := fmt.Sprintf(`<ReplicationConfiguration><Role>%s</Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Disabled</Status></DeleteReplication><Filter><Prefix></Prefix></Filter><Destination><Bucket>arn:aws:s3:::%s</Bucket></Destination></Rule></ReplicationConfiguration>`, roleARN, destBucket)
	if err := globalBucketMetadataSys.Update(bucket, bucketReplicationConfig, []byte(replicationXML)); err != nil {
		t.Fatal(err)
	}
	return roleARN
}

func installSyncReplicationTarget(t *testing.T, obj types.ObjectLayer, bucket, destBucket, roleARN string, target *syncReplicationTarget) {
	t.Helper()
	server := httptest.NewServer(target)
	t.Cleanup(func() {
		globalBucketTargetSys.UpdateAllTargets(bucket, nil)
		server.Close()
	})
	target.destBucket = destBucket
	globalBucketTargetSys.UpdateAllTargets(bucket, &admin.BucketTargets{Targets: []admin.BucketTarget{{
		Arn: roleARN, Type: admin.ReplicationService, SourceBucket: bucket, TargetBucket: destBucket,
		Endpoint: server.URL, Credentials: &auth.Credentials{AccessKey: "target", SecretKey: "targetsecret"},
		ReplicationSync: true, Secure: false, Region: "us-east-1",
	}}})
}

func syncTestRequestWithTimeout(t *testing.T, request *http.Request) *http.Request {
	t.Helper()
	ctx, cancel := context.WithTimeout(request.Context(), 4*time.Second)
	t.Cleanup(cancel)
	return request.WithContext(ctx)
}

type syncMetadataHandlerCase struct {
	name        string
	body        string
	successCode int
	newRequest  func(t *testing.T, bucket, key, body string, cred auth.Credentials) *http.Request
	assertState func(t *testing.T, info types.ObjectInfo)
}

func syncMetadataHandlerCases() []syncMetadataHandlerCase {
	return []syncMetadataHandlerCase{
		{
			name:        "legal-hold",
			body:        `<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`,
			successCode: http.StatusOK,
			newRequest: func(t *testing.T, bucket, key, body string, cred auth.Credentials) *http.Request {
				return objectLockReviewLegalHoldRequest(t, bucket, key, body, cred)
			},
			assertState: func(t *testing.T, info types.ObjectInfo) {
				if got := objectlock.GetObjectLegalHoldMeta(info.UserDefined); got.Status != objectlock.LegalHoldOn {
					t.Fatalf("source legal hold = %+v metadata=%#v", got, info.UserDefined)
				}
			},
		},
		{
			name:        "event-hold-retention",
			body:        `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><EventHold>ON</EventHold><EventHoldDuration><Days>5</Days></EventHoldDuration></Retention>`,
			successCode: http.StatusNoContent,
			newRequest: func(t *testing.T, bucket, key, body string, cred auth.Credentials) *http.Request {
				target := "http://openstor.test/" + bucket + "/" + key + "?retention="
				request := objectLockSecurityRequest(t, http.MethodPut, target, body, cred, nil)
				return setURLVarsOnRequest(request, map[string]string{"bucket": bucket, "object": key})
			},
			assertState: func(t *testing.T, info types.ObjectInfo) {
				state, ok, err := objectlock.GetEventHoldStateMeta(info.UserDefined)
				if err != nil || !ok || state.State != objectlock.EventHoldOn || state.Mode != objectlock.RetGovernance ||
					state.Duration.Days == nil || *state.Duration.Days != 5 {
					t.Fatalf("source event hold = %+v present=%v err=%v metadata=%#v", state, ok, err, info.UserDefined)
				}
			},
		},
	}
}

func assertSyncTargetState(t *testing.T, tc syncMetadataHandlerCase, headers http.Header) {
	t.Helper()
	switch tc.name {
	case "legal-hold":
		if got := headers.Get(xhttp.AmzObjectLockLegalHold); got != string(objectlock.LegalHoldOn) {
			t.Fatalf("destination legal hold headers = %#v", headers)
		}
	case "event-hold-retention":
		if got := headers.Get(objectlock.AmzObjectLockEventHold); got != string(objectlock.EventHoldOn) ||
			headers.Get(objectlock.AmzObjectLockEventHoldDurationDays) != "5" ||
			headers.Get(xhttp.AmzObjectLockMode) != string(objectlock.RetGovernance) {
			t.Fatalf("destination event hold headers = %#v", headers)
		}
	default:
		t.Fatalf("unknown handler case %q", tc.name)
	}
}

func assertNoLockViolations(t *testing.T, layer *syncReplicationLayer, wantAcquired int) {
	t.Helper()
	acquired, unlocked, doubleUnlocks := layer.counts()
	if doubleUnlocks != 0 {
		t.Fatalf("object metadata lock double-unlocked %d times", doubleUnlocks)
	}
	if acquired != unlocked {
		t.Fatalf("object metadata lock balanced=%d acquired unlocked=%d", acquired, unlocked)
	}
	if wantAcquired >= 0 && acquired != wantAcquired {
		t.Fatalf("object metadata lock acquisitions = %d, want %d", acquired, wantAcquired)
	}
}

func TestObjectLockMetadataHandlersSynchronousReplication(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, _ http.Handler, root auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		bucket := "sync-replication-object-lock"
		destBucket := "sync-replication-destination"
		roleARN := setupSyncReplicationBucket(t, obj, bucket, destBucket)

		for _, tc := range syncMetadataHandlerCases() {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				newTarget := func(t *testing.T, key string, status int, headerFn func(string) (http.Header, error)) *syncReplicationTarget {
					t.Helper()
					if headerFn == nil {
						headerFn = func(versionID string) (http.Header, error) {
							info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: versionID, Versioned: true, NoLock: true})
							if err != nil {
								return nil, err
							}
							return syncTargetHeaders(info), nil
						}
					}
					target := &syncReplicationTarget{status: status, headerFn: headerFn}
					installSyncReplicationTarget(t, obj, bucket, destBucket, roleARN, target)
					return target
				}

				t.Run("synchronous-success", func(t *testing.T) {
					key := tc.name + "-sync-success"
					objectLockSecurityPut(t, obj, bucket, key, map[string]string{"x-amz-meta-base": "keep"})
					target := newTarget(t, key, http.StatusOK, nil)
					layer := &syncReplicationLayer{ObjectLayer: obj}
					api := newSyncReplicationHandler(t, layer)
					response := httptest.NewRecorder()
					apiRequest := tc.newRequest(t, bucket, key, tc.body, root)
					if tc.name == "legal-hold" {
						api.PutObjectLegalHoldHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					} else {
						api.PutObjectRetentionHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					}
					if response.Code != tc.successCode {
						t.Fatalf("handler status = %d, want %d: %s", response.Code, tc.successCode, response.Body.String())
					}
					info := objectLockSecurityGet(t, obj, bucket, key, "")
					tc.assertState(t, info)
					if info.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
						t.Fatalf("source replication status = %q, want COMPLETED: %#v", info.UserDefined[xhttp.AmzBucketReplicationStatus], info.UserDefined)
					}
					target.mu.Lock()
					heads := target.objectHeads
					headers := target.lastHeaders.Clone()
					target.mu.Unlock()
					if heads == 0 {
						t.Fatal("synchronous replication never contacted destination")
					}
					assertSyncTargetState(t, tc, headers)
					assertNoLockViolations(t, layer, 2)
				})

				t.Run("commit-error-releases-lock-without-replication", func(t *testing.T) {
					key := tc.name + "-commit-error"
					objectLockSecurityPut(t, obj, bucket, key, map[string]string{"x-amz-meta-base": "keep"})
					target := newTarget(t, key, http.StatusOK, nil)
					layer := &syncReplicationLayer{ObjectLayer: obj, failMetadata: true}
					api := newSyncReplicationHandler(t, layer)
					response := httptest.NewRecorder()
					apiRequest := tc.newRequest(t, bucket, key, tc.body, root)
					if tc.name == "legal-hold" {
						api.PutObjectLegalHoldHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					} else {
						api.PutObjectRetentionHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					}
					if response.Code == tc.successCode || response.Code < http.StatusInternalServerError {
						t.Fatalf("metadata commit error status = %d: %s", response.Code, response.Body.String())
					}
					info := objectLockSecurityGet(t, obj, bucket, key, "")
					state, present, _ := objectlock.GetEventHoldStateMeta(info.UserDefined)
					if legal := objectlock.GetObjectLegalHoldMeta(info.UserDefined); legal.Status == objectlock.LegalHoldOn || present || state.State == objectlock.EventHoldOn {
						t.Fatalf("failed commit mutated lock metadata: %#v", info.UserDefined)
					}
					target.mu.Lock()
					heads := target.objectHeads
					target.mu.Unlock()
					if heads != 0 {
						t.Fatalf("failed metadata commit still contacted replication target %d times", heads)
					}
					assertNoLockViolations(t, layer, 1)
				})

				t.Run("replication-error-releases-lock", func(t *testing.T) {
					key := tc.name + "-replication-error"
					objectLockSecurityPut(t, obj, bucket, key, map[string]string{"x-amz-meta-base": "keep"})
					target := &syncReplicationTarget{status: http.StatusInternalServerError, headerFn: func(string) (http.Header, error) {
						return nil, errors.New("unexpected header call")
					}}
					installSyncReplicationTarget(t, obj, bucket, destBucket, roleARN, target)
					layer := &syncReplicationLayer{ObjectLayer: obj}
					api := newSyncReplicationHandler(t, layer)
					response := httptest.NewRecorder()
					apiRequest := tc.newRequest(t, bucket, key, tc.body, root)
					if tc.name == "legal-hold" {
						api.PutObjectLegalHoldHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					} else {
						api.PutObjectRetentionHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					}
					if response.Code != tc.successCode {
						t.Fatalf("handler status with replication failure = %d, want %d: %s", response.Code, tc.successCode, response.Body.String())
					}
					info := objectLockSecurityGet(t, obj, bucket, key, "")
					tc.assertState(t, info)
					if got := info.UserDefined[xhttp.AmzBucketReplicationStatus]; got != replication.Pending.String() {
						t.Fatalf("source status after failed sync replication = %q, want PENDING", got)
					}
					target.mu.Lock()
					heads := target.objectHeads
					target.mu.Unlock()
					if heads == 0 {
						t.Fatal("synchronous replication did not reach failing destination")
					}
					assertNoLockViolations(t, layer, 1)
				})

				t.Run("concurrent-metadata-change-after-unlock", func(t *testing.T) {
					key := tc.name + "-concurrent-metadata"
					objectLockSecurityPut(t, obj, bucket, key, map[string]string{"x-amz-meta-base": "keep"})
					target := newTarget(t, key, http.StatusOK, nil)
					layer := &syncReplicationLayer{ObjectLayer: obj, concurrentMode: true}
					api := newSyncReplicationHandler(t, layer)
					response := httptest.NewRecorder()
					apiRequest := tc.newRequest(t, bucket, key, tc.body, root)
					if tc.name == "legal-hold" {
						api.PutObjectLegalHoldHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					} else {
						api.PutObjectRetentionHandler(response, syncTestRequestWithTimeout(t, apiRequest))
					}
					if response.Code != tc.successCode {
						t.Fatalf("handler status = %d, want %d: %s", response.Code, tc.successCode, response.Body.String())
					}
					if err := layer.concurrentError(); err != nil {
						t.Fatalf("concurrent metadata update after unlock failed: %v", err)
					}
					info := objectLockSecurityGet(t, obj, bucket, key, "")
					tc.assertState(t, info)
					if info.UserDefined["x-amz-meta-concurrent"] != "present" {
						t.Fatalf("concurrent metadata update was lost: %#v", info.UserDefined)
					}
					if info.UserDefined[xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
						t.Fatalf("source replication status = %q, want COMPLETED: %#v", info.UserDefined[xhttp.AmzBucketReplicationStatus], info.UserDefined)
					}
					target.mu.Lock()
					headers := target.lastHeaders.Clone()
					target.mu.Unlock()
					assertSyncTargetState(t, tc, headers)
					if headers.Get("X-Amz-Meta-Concurrent") != "present" {
						t.Fatalf("destination missed concurrent metadata change: %#v", headers)
					}
					assertNoLockViolations(t, layer, 2)
				})
			})
		}
	}, nil)
}
