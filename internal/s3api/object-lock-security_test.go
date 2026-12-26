// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

func objectLockSecurityUser(t *testing.T, obj types.ObjectLayer, name, bucket string, actions ...string) auth.Credentials {
	t.Helper()
	if len(actions) == 0 {
		actions = []string{"s3:GetObject"}
	}
	encodedActions, err := json.Marshal(actions)
	if err != nil {
		t.Fatal(err)
	}
	document := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":%s,"Resource":["arn:aws:s3:::%s/*"]}]}`, encodedActions, bucket)
	return consoleReviewUser(t, obj, name, document)
}

func objectLockSecurityRequest(t *testing.T, method, target, body string, credentials auth.Credentials, headers http.Header) *http.Request {
	t.Helper()
	if headers == nil {
		headers = make(http.Header)
	}
	if body != "" {
		digest := md5.Sum([]byte(body))
		headers.Set(xhttp.ContentMD5, base64.StdEncoding.EncodeToString(digest[:]))
	}
	return conditionalMatchRequest(t, "v4", method, target, body, credentials, headers)
}

func objectLockSecurityRetentionRequest(t *testing.T, bucket, object, versionID, body string, credentials auth.Credentials, bypass bool) *http.Request {
	t.Helper()
	target := "http://openstor.test/" + bucket + "/" + object + "?retention="
	if versionID != "" {
		target += "&versionId=" + url.QueryEscape(versionID)
	}
	headers := make(http.Header)
	if bypass {
		headers.Set(xhttp.AmzObjectLockBypassGovernance, "true")
	}
	request := objectLockSecurityRequest(t, http.MethodPut, target, body, credentials, headers)
	return setURLVarsOnRequest(request, map[string]string{"bucket": bucket, "object": object})
}

func objectLockSecurityPut(t *testing.T, obj types.ObjectLayer, bucket, key string, metadata map[string]string) types.ObjectInfo {
	t.Helper()
	_, versioned := obj.(*xl.ErasureServerPools)
	info, err := obj.PutObject(context.Background(), bucket, key, ifMatchBackendReader(t, "locked data"), types.ObjectOptions{
		Versioned:   versioned,
		UserDefined: metadata,
	})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func objectLockSecurityGet(t *testing.T, obj types.ObjectLayer, bucket, key, versionID string) types.ObjectInfo {
	t.Helper()
	_, versioned := obj.(*xl.ErasureServerPools)
	info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{VersionID: versionID, Versioned: versioned})
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func objectLockSecurityErrorCode(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var errorResponse APIErrorResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &errorResponse); err != nil {
		t.Fatalf("decode S3 error response %q: %v", response.Body.String(), err)
	}
	return errorResponse.Code
}

func TestPutObjectRetentionAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		lockBucket := "lock-retention-auth"
		if err := obj.MakeBucketWithLocation(ctx, lockBucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}
		api := currentHandler()
		future := time.Now().UTC().Add(365 * 24 * time.Hour).Truncate(time.Second)
		later := future.Add(24 * time.Hour)
		emptyRetention := `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></Retention>`

		t.Run("governance-clear-requires-retention-and-bypass", func(t *testing.T) {
			cases := []struct {
				name       string
				actions    []string
				wantStatus int
			}{
				{name: "neither-permission", actions: nil, wantStatus: http.StatusForbidden},
				{name: "bypass-only", actions: []string{"s3:BypassGovernanceRetention"}, wantStatus: http.StatusForbidden},
				{name: "retention-only", actions: []string{"s3:PutObjectRetention"}, wantStatus: http.StatusForbidden},
				{name: "both-permissions", actions: []string{"s3:PutObjectRetention", "s3:BypassGovernanceRetention"}, wantStatus: http.StatusNoContent},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					key := "governance-clear-" + tc.name
					storedDate := future.Format(iso8601TimeFormat)
					info := objectLockSecurityPut(t, obj, lockBucket, key, map[string]string{
						strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetGovernance),
						strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): storedDate,
						"x-amz-meta-preserve":                               "unchanged",
					})
					user := objectLockSecurityUser(t, obj, "lock-"+tc.name, lockBucket, tc.actions...)
					response := httptest.NewRecorder()
					api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, key, info.VersionID, emptyRetention, user, true))
					if response.Code != tc.wantStatus {
						t.Fatalf("status = %d, want %d: %s", response.Code, tc.wantStatus, response.Body.String())
					}
					current := objectLockSecurityGet(t, obj, lockBucket, key, info.VersionID)
					modeKey := strings.ToLower(xhttp.AmzObjectLockMode)
					dateKey := strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)
					if tc.wantStatus == http.StatusNoContent {
						if _, ok := current.UserDefined[modeKey]; ok {
							t.Fatalf("cleared mode key remains: %#v", current.UserDefined)
						}
						if _, ok := current.UserDefined[dateKey]; ok {
							t.Fatalf("cleared date key remains: %#v", current.UserDefined)
						}
					} else if current.UserDefined[modeKey] != string(objectlock.RetGovernance) || current.UserDefined[dateKey] != storedDate {
						t.Fatalf("denied clear mutated retention: %#v", current.UserDefined)
					}
					if current.UserDefined["x-amz-meta-preserve"] != "unchanged" {
						t.Fatalf("unrelated metadata changed: %#v", current.UserDefined)
					}
				})
			}
		})

		t.Run("new-compliance-retention-cannot-use-bypass-as-retention-permission", func(t *testing.T) {
			body := `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>` + future.Format(time.RFC3339) + `</RetainUntilDate></Retention>`
			for _, tc := range []struct {
				name       string
				actions    []string
				wantStatus int
			}{
				{name: "bypass-only", actions: []string{"s3:BypassGovernanceRetention"}, wantStatus: http.StatusForbidden},
				{name: "retention-only", actions: []string{"s3:PutObjectRetention"}, wantStatus: http.StatusNoContent},
			} {
				t.Run(tc.name, func(t *testing.T) {
					key := "new-compliance-" + tc.name
					info := objectLockSecurityPut(t, obj, lockBucket, key, map[string]string{"x-amz-meta-preserve": "unchanged"})
					user := objectLockSecurityUser(t, obj, "compliance-"+tc.name, lockBucket, tc.actions...)
					response := httptest.NewRecorder()
					api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, key, info.VersionID, body, user, true))
					if response.Code != tc.wantStatus {
						t.Fatalf("status = %d, want %d: %s", response.Code, tc.wantStatus, response.Body.String())
					}
					current := objectLockSecurityGet(t, obj, lockBucket, key, info.VersionID)
					mode, modeExists := current.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]
					if tc.wantStatus == http.StatusNoContent {
						if mode != string(objectlock.RetCompliance) {
							t.Fatalf("allowed retention was not stored: %#v", current.UserDefined)
						}
					} else if modeExists {
						t.Fatalf("bypass-only request stored compliance retention: %#v", current.UserDefined)
					}
				})
			}
		})

		t.Run("governance-extension-still-requires-only-retention", func(t *testing.T) {
			key := "governance-extension"
			info := objectLockSecurityPut(t, obj, lockBucket, key, map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetGovernance),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): future.Format(iso8601TimeFormat),
			})
			user := objectLockSecurityUser(t, obj, "governance-extension-user", lockBucket, "s3:PutObjectRetention")
			body := `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>` + later.Format(time.RFC3339) + `</RetainUntilDate></Retention>`
			response := httptest.NewRecorder()
			api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, key, info.VersionID, body, user, false))
			if response.Code != http.StatusNoContent {
				t.Fatalf("valid governance extension denied: %d %s", response.Code, response.Body.String())
			}
		})

		t.Run("active-compliance-clear-remains-locked-with-both-permissions", func(t *testing.T) {
			key := "compliance-clear-denied"
			storedDate := future.Format(iso8601TimeFormat)
			info := objectLockSecurityPut(t, obj, lockBucket, key, map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetCompliance),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): storedDate,
			})
			user := objectLockSecurityUser(t, obj, "compliance-clear-user", lockBucket, "s3:PutObjectRetention", "s3:BypassGovernanceRetention")
			response := httptest.NewRecorder()
			api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, key, info.VersionID, emptyRetention, user, true))
			wantError := api.errorCodes().ToAPIErr(ErrObjectLocked)
			if response.Code != wantError.HTTPStatusCode || objectLockSecurityErrorCode(t, response) != wantError.Code {
				t.Fatalf("active compliance clear was not rejected as ObjectLocked: %d %s", response.Code, response.Body.String())
			}
			current := objectLockSecurityGet(t, obj, lockBucket, key, info.VersionID)
			if current.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] != string(objectlock.RetCompliance) || current.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] != storedDate {
				t.Fatalf("rejected compliance clear mutated object: %#v", current.UserDefined)
			}
		})
	}, nil)
}

func TestCheckPutObjectLockAllowedLegalHold(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		bucket = "lock-legal-hold"
		if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}
		api := currentHandler()
		for _, tc := range []struct {
			name           string
			status         string
			holdPermErr    APIErrorCode
			wantCode       APIErrorCode
			wantHoldStatus objectlock.LegalHoldStatus
		}{
			{name: "permission-enforced", status: "ON", holdPermErr: ErrAccessDenied, wantCode: ErrAccessDenied},
			{name: "parse-error-propagated", status: "invalid", holdPermErr: ErrNone, wantCode: ErrUnknownWORMModeDirective},
			{name: "valid-and-allowed", status: "ON", holdPermErr: ErrNone, wantCode: ErrNone, wantHoldStatus: objectlock.LegalHoldOn},
		} {
			t.Run(tc.name, func(t *testing.T) {
				request := httptest.NewRequest(http.MethodPut, "http://openstor.test/"+bucket+"/object", nil)
				request.Header.Set(xhttp.AmzObjectLockLegalHold, tc.status)
				ctx := api.newContext(request, httptest.NewRecorder(), "PutObject")
				_, _, hold, gotCode := api.checkPutObjectLockAllowed(ctx, request, bucket, "object", obj.GetObjectInfo, ErrNone, tc.holdPermErr)
				if gotCode != tc.wantCode || tc.wantCode == ErrNone && hold.Status != tc.wantHoldStatus {
					t.Fatalf("checkPutObjectLockAllowed = code %v hold %q, want code %v hold %q", gotCode, hold.Status, tc.wantCode, tc.wantHoldStatus)
				}
			})
		}
	}, nil)
}

func TestPutObjectRetentionDefaultsAndEventOnlyAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		defaultBucket := "lock-default-retention"
		eventBucket := "lock-event-only"
		for _, name := range []string{defaultBucket, eventBucket} {
			if err := obj.MakeBucketWithLocation(ctx, name, types.BucketOptions{LockEnabled: true}); err != nil {
				t.Fatal(err)
			}
		}
		defaultConfig := []byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
		if err := globalBucketMetadataSys.Update(defaultBucket, objectLockConfig, defaultConfig); err != nil {
			t.Fatal(err)
		}
		denied := objectLockSecurityUser(t, obj, "default-retention-denied", defaultBucket, "s3:PutObject")
		allowed := objectLockSecurityUser(t, obj, "default-retention-allowed", defaultBucket, "s3:PutObjectRetention")
		eventDenied := objectLockSecurityUser(t, obj, "event-retention-denied", eventBucket, "s3:PutObject")
		eventAllowed := objectLockSecurityUser(t, obj, "event-retention-allowed", eventBucket, "s3:PutObjectRetention")
		api := currentHandler()
		for _, tc := range []struct {
			name     string
			bucket   string
			user     auth.Credentials
			headers  http.Header
			wantCode APIErrorCode
		}{
			{name: "inherited-default-denied", bucket: defaultBucket, user: denied, wantCode: ErrAccessDenied},
			{name: "inherited-default-allowed", bucket: defaultBucket, user: allowed, wantCode: ErrNone},
			{name: "event-only-header-denied", bucket: eventBucket, user: eventDenied, headers: http.Header{"X-Amz-Object-Lock-Event-Hold": []string{"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": []string{"1"}, xhttp.AmzObjectLockMode: []string{"GOVERNANCE"}}, wantCode: ErrAccessDenied},
			{name: "event-only-header-allowed", bucket: eventBucket, user: eventAllowed, headers: http.Header{"X-Amz-Object-Lock-Event-Hold": []string{"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": []string{"1"}, xhttp.AmzObjectLockMode: []string{"GOVERNANCE"}}, wantCode: ErrNone},
			{name: "event-only-header-missing-mode", bucket: eventBucket, user: eventAllowed, headers: http.Header{"X-Amz-Object-Lock-Event-Hold": []string{"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": []string{"1"}}, wantCode: ErrInvalidRequest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+tc.bucket+"/object", "data", tc.user, tc.headers)
				ctx := api.newContext(request, httptest.NewRecorder(), "PutObject")
				if gotCode := api.isPutActionAllowed(ctx, api.getRequestAuthType(request), tc.bucket, "object", request, iampolicy.PutObjectRetentionAction); gotCode != tc.wantCode {
					t.Fatalf("isPutActionAllowed = %v, want %v", gotCode, tc.wantCode)
				}
			})
		}
	}, nil)
}

func TestObjectLockPutObjectMetadataDeletionAndRoundTrip(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		t.Run(backend+"/replace-delete-and-persist", func(t *testing.T) {
			info := objectLockSecurityPut(t, obj, bucket, "metadata-delete", map[string]string{
				"x-amz-meta-remove":  "old",
				"x-amz-meta-replace": "old",
				"x-amz-meta-keep":    "preserved",
			})
			returned, err := obj.PutObjectMetadata(ctx, bucket, "metadata-delete", types.ObjectOptions{
				VersionID: info.VersionID,
				UserDefined: map[string]string{
					"x-amz-meta-remove":  "",
					"x-amz-meta-replace": "new",
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			for name, current := range map[string]types.ObjectInfo{"returned": returned, "read-from-storage": objectLockSecurityGet(t, obj, bucket, "metadata-delete", info.VersionID)} {
				if _, ok := current.UserDefined["x-amz-meta-remove"]; ok {
					t.Fatalf("%s still contains deleted key: %#v", name, current.UserDefined)
				}
				if current.UserDefined["x-amz-meta-replace"] != "new" || current.UserDefined["x-amz-meta-keep"] != "preserved" {
					t.Fatalf("%s replacement/preservation failed: %#v", name, current.UserDefined)
				}
			}
		})
	}, nil)
}

func TestObjectLockRetentionProtocolErrorsAndTimestamp(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		api := currentHandler()
		if backend == FSTestStr {
			t.Run("unsupported-topology-returns-s3-xml", func(t *testing.T) {
				body := `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`
				request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"?object-lock=", body, root, nil)
				request = setURLVarsOnRequest(request, map[string]string{"bucket": bucket})
				response := httptest.NewRecorder()
				api.PutBucketObjectLockConfigHandler(response, request)
				if response.Code != http.StatusNotImplemented || !strings.Contains(response.Header().Get(xhttp.ContentType), "application/xml") {
					t.Fatalf("unsupported topology response = %d %q %s", response.Code, response.Header().Get(xhttp.ContentType), response.Body.String())
				}
				if got := objectLockSecurityErrorCode(t, response); got != api.errorCodes().ToAPIErr(ErrNotImplemented).Code {
					t.Fatalf("unsupported topology code = %q: %s", got, response.Body.String())
				}
			})
			return
		}

		lockBucket := "lock-retention-protocol"
		if err := obj.MakeBucketWithLocation(context.Background(), lockBucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name     string
			body     string
			wantCode APIErrorCode
		}{
			{name: "invalid-date", body: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>not-a-date</RetainUntilDate></Retention>`, wantCode: ErrInvalidRetentionDate},
			{name: "past-date", body: `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2000-01-02T15:04:05Z</RetainUntilDate></Retention>`, wantCode: ErrPastObjectLockRetainDate},
			{name: "unknown-mode", body: `<Retention><Mode>INVALID</Mode><RetainUntilDate>2045-01-02T15:04:05Z</RetainUntilDate></Retention>`, wantCode: ErrUnknownWORMModeDirective},
			{name: "malformed-xml", body: `<Retention>`, wantCode: ErrMalformedXML},
		} {
			t.Run(tc.name, func(t *testing.T) {
				key := "retention-error-" + tc.name
				info := objectLockSecurityPut(t, obj, lockBucket, key, map[string]string{"x-amz-meta-preserve": "unchanged"})
				response := httptest.NewRecorder()
				api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, key, info.VersionID, tc.body, root, false))
				wantError := api.errorCodes().ToAPIErr(tc.wantCode)
				var gotError APIErrorResponse
				if err := xml.Unmarshal(response.Body.Bytes(), &gotError); err != nil {
					t.Fatalf("decode error response: %v", err)
				}
				descriptionMatches := tc.wantCode == ErrMalformedXML || gotError.Message == wantError.Description
				if response.Code != wantError.HTTPStatusCode || gotError.Code != wantError.Code || !descriptionMatches {
					t.Fatalf("response = %d %s, want %d code %q description %q", response.Code, response.Body.String(), wantError.HTTPStatusCode, wantError.Code, wantError.Description)
				}
				current := objectLockSecurityGet(t, obj, lockBucket, key, info.VersionID)
				if _, ok := current.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]; ok || current.UserDefined["x-amz-meta-preserve"] != "unchanged" {
					t.Fatalf("rejected retention mutated metadata: %#v", current.UserDefined)
				}
			})
		}

		t.Run("stored-timestamp-uses-common-s3-format", func(t *testing.T) {
			info := objectLockSecurityPut(t, obj, lockBucket, "retention-timestamp", nil)
			body := `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2045-03-04T05:06:07.123Z</RetainUntilDate></Retention>`
			response := httptest.NewRecorder()
			api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, "retention-timestamp", info.VersionID, body, root, false))
			if response.Code != http.StatusNoContent {
				t.Fatalf("valid retention failed: %d %s", response.Code, response.Body.String())
			}
			current := objectLockSecurityGet(t, obj, lockBucket, "retention-timestamp", info.VersionID)
			if got, want := current.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)], "2045-03-04T05:06:07.123Z"; got != want {
				t.Fatalf("stored retention timestamp = %q, want %q", got, want)
			}
		})
	}, nil)
}

type objectLockSecurityTrackingLayer struct {
	types.ObjectLayer
	active       atomic.Int32
	handlerLocks atomic.Int32
	getUnderLock atomic.Bool
	putUnderLock atomic.Bool
	getNoLock    atomic.Bool
	putNoLock    atomic.Bool
	mu           sync.Mutex
	getVersionID string
	putVersionID string
}

func (l *objectLockSecurityTrackingLayer) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	return &objectLockSecurityTrackingLocker{locker: l.ObjectLayer.NewNSLock(bucket, objects...), owner: l}
}

func (l *objectLockSecurityTrackingLayer) NewObjectNSLock(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectNSLock, error) {
	locker, err := l.ObjectLayer.NewObjectNSLock(ctx, bucket, object, opts)
	if err != nil {
		return nil, err
	}
	return &objectLockSecurityTrackingLocker{locker: locker, owner: l, revalidator: locker}, nil
}

func (l *objectLockSecurityTrackingLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	l.getNoLock.Store(opts.NoLock)
	if l.active.Load() > 0 {
		l.getUnderLock.Store(true)
	}
	l.mu.Lock()
	l.getVersionID = opts.VersionID
	l.mu.Unlock()
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

func (l *objectLockSecurityTrackingLayer) PutObjectMetadata(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	l.putNoLock.Store(opts.NoLock)
	if l.active.Load() > 0 {
		l.putUnderLock.Store(true)
	}
	l.mu.Lock()
	l.putVersionID = opts.VersionID
	l.mu.Unlock()
	return l.ObjectLayer.PutObjectMetadata(ctx, bucket, object, opts)
}

type objectLockSecurityTrackingLocker struct {
	locker      storagelock.RWLocker
	owner       *objectLockSecurityTrackingLayer
	revalidator types.ObjectNSLock
	held        bool
}

func (l *objectLockSecurityTrackingLocker) Revalidate(ctx context.Context) error {
	if l.revalidator == nil {
		return nil
	}
	return l.revalidator.Revalidate(ctx)
}

func (l *objectLockSecurityTrackingLocker) GetLock(ctx context.Context, timeout *storagelock.DynamicTimeout) (context.Context, error) {
	ctx, err := l.locker.GetLock(ctx, timeout)
	if err == nil {
		l.held = true
		l.owner.active.Add(1)
		l.owner.handlerLocks.Add(1)
	}
	return ctx, err
}

func (l *objectLockSecurityTrackingLocker) Unlock() {
	if l.held {
		l.owner.active.Add(-1)
		l.held = false
	}
	l.locker.Unlock()
}

func (l *objectLockSecurityTrackingLocker) GetRLock(ctx context.Context, timeout *storagelock.DynamicTimeout) (context.Context, error) {
	return l.locker.GetRLock(ctx, timeout)
}

func (l *objectLockSecurityTrackingLocker) RUnlock() { l.locker.RUnlock() }

func TestPutObjectRetentionAtomicity(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		lockBucket := "lock-retention-atomic"
		if err := obj.MakeBucketWithLocation(context.Background(), lockBucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}
		first := objectLockSecurityPut(t, obj, lockBucket, "versioned", map[string]string{"x-amz-meta-generation": "first"})
		second := objectLockSecurityPut(t, obj, lockBucket, "versioned", map[string]string{"x-amz-meta-generation": "second"})
		if first.VersionID == "" || second.VersionID == "" || first.VersionID == second.VersionID {
			t.Fatalf("test requires distinct versions: first=%q second=%q", first.VersionID, second.VersionID)
		}
		tracker := &objectLockSecurityTrackingLayer{ObjectLayer: obj}
		api := testHandlerWithObjectAPI(func() types.ObjectLayer { return tracker })
		body := `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2045-03-04T05:06:07.123Z</RetainUntilDate></Retention>`
		response := httptest.NewRecorder()
		api.PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, lockBucket, "versioned", first.VersionID, body, root, false))
		if response.Code != http.StatusNoContent {
			t.Fatalf("retention update failed: %d %s", response.Code, response.Body.String())
		}
		if tracker.handlerLocks.Load() == 0 || !tracker.getUnderLock.Load() || !tracker.putUnderLock.Load() {
			t.Fatalf("retention read/write not covered by handler NewNSLock: locks=%d get=%v put=%v", tracker.handlerLocks.Load(), tracker.getUnderLock.Load(), tracker.putUnderLock.Load())
		}
		if !tracker.getNoLock.Load() || !tracker.putNoLock.Load() {
			t.Fatalf("lower layers reacquired retention lock: get NoLock=%v put NoLock=%v", tracker.getNoLock.Load(), tracker.putNoLock.Load())
		}
		tracker.mu.Lock()
		getVersionID, putVersionID := tracker.getVersionID, tracker.putVersionID
		tracker.mu.Unlock()
		if getVersionID != first.VersionID || putVersionID != first.VersionID {
			t.Fatalf("retention selected wrong version: get=%q put=%q want=%q", getVersionID, putVersionID, first.VersionID)
		}
		firstAfter := objectLockSecurityGet(t, obj, lockBucket, "versioned", first.VersionID)
		secondAfter := objectLockSecurityGet(t, obj, lockBucket, "versioned", second.VersionID)
		if firstAfter.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] != string(objectlock.RetGovernance) || firstAfter.UserDefined["x-amz-meta-generation"] != "first" {
			t.Fatalf("selected version was not updated atomically: %#v", firstAfter.UserDefined)
		}
		if _, ok := secondAfter.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]; ok || secondAfter.UserDefined["x-amz-meta-generation"] != "second" {
			t.Fatalf("unselected version mutated: %#v", secondAfter.UserDefined)
		}
	}, nil)
}
