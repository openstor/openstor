// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

const objectLockReviewEnabledConfig = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`

func objectLockReviewEnableLock(t *testing.T, obj types.ObjectLayer, backend, bucket string) {
	t.Helper()
	if backend != FSTestStr {
		if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}
		return
	}
	meta := bucketpkg.NewBucketMetadata(bucket)
	meta.ObjectLockConfigXML = []byte(objectLockReviewEnabledConfig)
	meta.VersioningConfigXML = bucketpkg.EnabledBucketVersioningConfig()
	if err := meta.Save(context.Background(), obj); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
}

func objectLockReviewLegalHoldRequest(t *testing.T, bucket, object, body string, credentials auth.Credentials) *http.Request {
	t.Helper()
	request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+object+"?legal-hold=", body, credentials, nil)
	return setURLVarsOnRequest(request, map[string]string{"bucket": bucket, "object": object})
}

func objectLockReviewAssertMissing(t *testing.T, obj types.ObjectLayer, bucket, object string) {
	t.Helper()
	_, err := obj.GetObjectInfo(context.Background(), bucket, object, types.ObjectOptions{Versioned: true})
	if !types.IsErrObjectNotFound(err) {
		t.Fatalf("denied write created or exposed object %q: info error=%v", object, err)
	}
}

func TestPutObjectRetentionReplicationDefaultAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		bucket := "lock-replication-default"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}
		defaultConfig := []byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`)
		if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, defaultConfig); err != nil {
			t.Fatal(err)
		}
		replicaUser := objectLockSecurityUser(t, obj, "replica-default-allowed", bucket, "s3:PutObject", "s3:ReplicateObject")
		spoofedReplicaUser := objectLockSecurityUser(t, obj, "replica-default-denied", bucket, "s3:PutObject")
		ordinaryDenied := objectLockSecurityUser(t, obj, "ordinary-default-denied", bucket, "s3:PutObject")
		ordinaryAllowed := objectLockSecurityUser(t, obj, "ordinary-default-allowed", bucket, "s3:PutObject", "s3:PutObjectRetention")
		api := currentHandler()

		put := func(t *testing.T, key string, user auth.Credentials, replica bool, wantStatus int) {
			t.Helper()
			headers := make(http.Header)
			if replica {
				headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
			}
			request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "replication data", user, headers)
			request = setURLVarsOnRequest(request, map[string]string{"bucket": bucket, "object": key})
			response := httptest.NewRecorder()
			api.PutObjectHandler(response, request)
			if response.Code != wantStatus {
				t.Fatalf("PutObject status = %d, want %d: %s", response.Code, wantStatus, response.Body.String())
			}
		}

		t.Run("valid-non-root-replica-skips-inherited-default-precheck", func(t *testing.T) {
			headers := http.Header{xhttp.AmzBucketReplicationStatus: []string{"REPLICA"}}
			request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/replica-precheck", "replication data", replicaUser, headers)
			ctx := api.newContext(request, httptest.NewRecorder(), "PutObject")
			if got := api.isPutActionAllowed(ctx, api.getRequestAuthType(request), bucket, "replica-precheck", request, iampolicy.PutObjectRetentionAction); got != ErrNone {
				t.Fatalf("valid replica inherited-default precheck = %v, want %v", got, ErrNone)
			}
		})

		t.Run("replica-precheck-still-requires-replicate-object", func(t *testing.T) {
			headers := http.Header{xhttp.AmzBucketReplicationStatus: []string{"REPLICA"}}
			request := objectLockSecurityRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/spoofed-precheck", "replication data", spoofedReplicaUser, headers)
			ctx := api.newContext(request, httptest.NewRecorder(), "PutObject")
			if got := api.isPutActionAllowed(ctx, api.getRequestAuthType(request), bucket, "spoofed-precheck", request, iampolicy.PutObjectRetentionAction); got != ErrAccessDenied {
				t.Fatalf("unauthorized replica inherited-default precheck = %v, want %v", got, ErrAccessDenied)
			}
		})

		t.Run("real-handler-valid-non-root-replica-does-not-inherit-destination-default", func(t *testing.T) {
			key := "valid-replica"
			put(t, key, replicaUser, true, http.StatusOK)
			current := objectLockSecurityGet(t, obj, bucket, key, "")
			if retention := objectlock.GetObjectRetentionMeta(current.UserDefined); retention.Mode.Valid() || !retention.RetainUntilDate.IsZero() {
				t.Fatalf("replica inherited destination default retention: %#v", current.UserDefined)
			}
		})

		t.Run("replica-header-does-not-open-ordinary-client-writes", func(t *testing.T) {
			key := "spoofed-replica"
			put(t, key, spoofedReplicaUser, true, http.StatusForbidden)
			objectLockReviewAssertMissing(t, obj, bucket, key)
		})

		t.Run("ordinary-default-inherited-denied", func(t *testing.T) {
			key := "ordinary-denied"
			put(t, key, ordinaryDenied, false, http.StatusForbidden)
			objectLockReviewAssertMissing(t, obj, bucket, key)
		})

		t.Run("ordinary-default-inherited-allowed", func(t *testing.T) {
			key := "ordinary-allowed"
			put(t, key, ordinaryAllowed, false, http.StatusOK)
			current := objectLockSecurityGet(t, obj, bucket, key, "")
			retention := objectlock.GetObjectRetentionMeta(current.UserDefined)
			if retention.Mode != objectlock.RetGovernance || retention.RetainUntilDate.IsZero() {
				t.Fatalf("ordinary write did not inherit authorized default retention: %#v", current.UserDefined)
			}
		})
	}, nil)
}

func TestObjectLockXLPartialMetadataPreservesUntouchedEmpty(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		key := "metadata-partial-empty"
		reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
		info := objectLockSecurityPut(t, obj, bucket, key, map[string]string{
			"x-amz-meta-empty":   "",
			"x-amz-meta-remove":  "old",
			"x-amz-meta-replace": "old",
			"x-amz-meta-keep":    "preserved",
			reservedMarker:       "",
		})
		returned, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{
			VersionID: info.VersionID,
			UserDefined: map[string]string{
				"x-amz-meta-remove":  "",
				"x-amz-meta-replace": "new",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		for name, current := range map[string]types.ObjectInfo{
			"returned":   returned,
			"fresh-read": objectLockSecurityGet(t, obj, bucket, key, info.VersionID),
		} {
			if value, ok := current.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
				t.Fatalf("%s lost untouched empty user metadata: %#v", name, current.UserDefined)
			}
			if value, ok := current.UserDefined[reservedMarker]; !ok || value != "" {
				t.Fatalf("%s lost meaningful reserved empty marker: %#v", name, current.UserDefined)
			}
			if _, ok := current.UserDefined["x-amz-meta-remove"]; ok {
				t.Fatalf("%s retained explicitly deleted metadata: %#v", name, current.UserDefined)
			}
			if current.UserDefined["x-amz-meta-replace"] != "new" || current.UserDefined["x-amz-meta-keep"] != "preserved" {
				t.Fatalf("%s changed unrelated or replacement metadata: %#v", name, current.UserDefined)
			}
		}

		beforeMTime := objectLockSecurityGet(t, obj, bucket, key, info.VersionID)
		wantMTime := beforeMTime.ModTime.Add(2 * time.Second).UTC()
		mtimeReturned, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{VersionID: info.VersionID, MTime: wantMTime})
		if err != nil {
			t.Fatal(err)
		}
		for name, current := range map[string]types.ObjectInfo{
			"mtime-returned":   mtimeReturned,
			"mtime-fresh-read": objectLockSecurityGet(t, obj, bucket, key, info.VersionID),
		} {
			if !current.ModTime.Equal(wantMTime) {
				t.Fatalf("%s ModTime = %s, want %s", name, current.ModTime, wantMTime)
			}
			if value, ok := current.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
				t.Fatalf("%s lost empty user metadata during MTime-only update: %#v", name, current.UserDefined)
			}
			if value, ok := current.UserDefined[reservedMarker]; !ok || value != "" {
				t.Fatalf("%s lost reserved empty marker during MTime-only update: %#v", name, current.UserDefined)
			}
		}
	}, nil)
}

func TestObjectLockFSHandlerSnapshotPreservesEmptyMetadata(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		if backend != FSTestStr {
			return
		}
		objectLockReviewEnableLock(t, obj, backend, bucket)
		key := "retention-snapshot-empty"
		reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
		objectLockSecurityPut(t, obj, bucket, key, map[string]string{
			"x-amz-meta-empty": "",
			"x-amz-meta-keep":  "preserved",
			reservedMarker:     "",
		})
		body := `<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2045-03-04T05:06:07.123Z</RetainUntilDate></Retention>`
		response := httptest.NewRecorder()
		currentHandler().PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, bucket, key, "", body, root, false))
		if response.Code != http.StatusNoContent {
			t.Fatalf("authorized retention update failed: %d %s", response.Code, response.Body.String())
		}
		current := objectLockSecurityGet(t, obj, bucket, key, "")
		if value, ok := current.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
			t.Fatalf("handler full-snapshot update deleted untouched empty metadata: %#v", current.UserDefined)
		}
		if value, ok := current.UserDefined[reservedMarker]; !ok || value != "" {
			t.Fatalf("handler deleted meaningful reserved empty marker: %#v", current.UserDefined)
		}
		if current.UserDefined["x-amz-meta-keep"] != "preserved" || current.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] != string(objectlock.RetGovernance) {
			t.Fatalf("handler changed unrelated metadata or did not store retention: %#v", current.UserDefined)
		}
	}, nil)
}

func TestObjectLockTransitionRestoreSnapshotPreservesEmptyMetadata(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		key := "restore-snapshot-empty"
		reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
		info := objectLockSecurityPut(t, obj, bucket, key, map[string]string{
			"x-amz-meta-empty": "",
			"x-amz-meta-keep":  "preserved",
			reservedMarker:     "",
		})
		complete, err := obj.PutObjectMetadata(ctx, bucket, key, types.ObjectOptions{
			VersionID: info.VersionID, TransitionStatus: lifecycle.TransitionComplete, TransitionedObject: transitionStorageReference(),
		})
		if err != nil {
			t.Fatal(err)
		}
		returned, alreadyRestored, err := currentHandler().beginTransitionRestore(ctx, obj, bucket, key, complete, 1)
		if err != nil {
			t.Fatal(err)
		}
		if alreadyRestored {
			t.Fatal("new restore reservation reported an existing restore")
		}
		for name, current := range map[string]types.ObjectInfo{
			"returned":   returned,
			"fresh-read": objectLockSecurityGet(t, obj, bucket, key, info.VersionID),
		} {
			if value, ok := current.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
				t.Fatalf("%s lost untouched empty user metadata during restore reservation: %#v", name, current.UserDefined)
			}
			if value, ok := current.UserDefined[reservedMarker]; !ok || value != "" {
				t.Fatalf("%s lost reserved empty marker during restore reservation: %#v", name, current.UserDefined)
			}
			if current.UserDefined["x-amz-meta-keep"] != "preserved" || !current.RestoreOngoing {
				t.Fatalf("%s changed unrelated metadata or did not reserve restore: %#v ongoing=%v", name, current.UserDefined, current.RestoreOngoing)
			}
		}
	}, nil)
}

func TestPutObjectRetentionClearDeletesCaseVariants(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		t.Run(backend, func(t *testing.T) {
			if backend != FSTestStr {
				bucket = "lock-clear-case-variants"
			}
			objectLockReviewEnableLock(t, obj, backend, bucket)
			key := "retention-clear-case-variants"
			modeCanonical := xhttp.AmzObjectLockMode
			modeMixed := "x-aMz-ObJeCt-lOcK-MoDe"
			dateCanonical := xhttp.AmzObjectLockRetainUntilDate
			dateMixed := "x-aMz-ObJeCt-lOcK-rEtAiN-uNtIl-DaTe"
			holdCanonical := xhttp.AmzObjectLockLegalHold
			holdMixed := "x-aMz-ObJeCt-lOcK-lEgAl-hOlD"
			storedDate := "2045-03-04T05:06:07.123Z"
			info := objectLockSecurityPut(t, obj, bucket, key, map[string]string{
				modeCanonical:     string(objectlock.RetGovernance),
				modeMixed:         string(objectlock.RetGovernance),
				dateCanonical:     storedDate,
				dateMixed:         storedDate,
				holdCanonical:     string(objectlock.LegalHoldOn),
				holdMixed:         string(objectlock.LegalHoldOn),
				"x-amz-meta-keep": "preserved",
			})
			user := objectLockSecurityUser(t, obj, "clear-case-variants", bucket, "s3:PutObjectRetention", "s3:BypassGovernanceRetention")
			emptyRetention := `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></Retention>`
			response := httptest.NewRecorder()
			currentHandler().PutObjectRetentionHandler(response, objectLockSecurityRetentionRequest(t, bucket, key, info.VersionID, emptyRetention, user, true))
			if response.Code != http.StatusNoContent {
				t.Fatalf("authorized case-variant retention clear failed: %d %s", response.Code, response.Body.String())
			}
			current := objectLockSecurityGet(t, obj, bucket, key, info.VersionID)
			for existing := range current.UserDefined {
				if strings.EqualFold(existing, xhttp.AmzObjectLockMode) || strings.EqualFold(existing, xhttp.AmzObjectLockRetainUntilDate) {
					t.Fatalf("retention key %q survived authorized clear: %#v", existing, current.UserDefined)
				}
			}
			if retention := objectlock.GetObjectRetentionMeta(current.UserDefined); retention.Mode.Valid() || !retention.RetainUntilDate.IsZero() {
				t.Fatalf("old retention returned after clear: %#v", current.UserDefined)
			}
			if hold := objectlock.GetObjectLegalHoldMeta(current.UserDefined); hold.Status != objectlock.LegalHoldOn || current.UserDefined[holdCanonical] != "ON" || current.UserDefined[holdMixed] != "ON" {
				t.Fatalf("retention clear mutated unrelated legal hold: %#v", current.UserDefined)
			}
			if current.UserDefined["x-amz-meta-keep"] != "preserved" {
				t.Fatalf("retention clear mutated unrelated user metadata: %#v", current.UserDefined)
			}
		})
	}, nil)
}

func TestPutObjectLegalHoldUpdateDeletesCaseVariants(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		t.Run(backend, func(t *testing.T) {
			if backend != FSTestStr {
				bucket = "lock-hold-case-variants"
			}
			objectLockReviewEnableLock(t, obj, backend, bucket)
			key := "legal-hold-case-variants"
			holdCanonical := xhttp.AmzObjectLockLegalHold
			holdMixed := "x-aMz-ObJeCt-lOcK-lEgAl-hOlD"
			reservedMarker := types.ReservedMetadataPrefixLower + "encrypted-multipart"
			info := objectLockSecurityPut(t, obj, bucket, key, map[string]string{
				holdCanonical:      string(objectlock.LegalHoldOn),
				holdMixed:          string(objectlock.LegalHoldOn),
				"x-amz-meta-empty": "",
				"x-amz-meta-keep":  "preserved",
				reservedMarker:     "",
			})
			user := objectLockSecurityUser(t, obj, "hold-case-variants", bucket, "s3:PutObjectLegalHold")
			body := `<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>OFF</Status></LegalHold>`
			response := httptest.NewRecorder()
			currentHandler().PutObjectLegalHoldHandler(response, objectLockReviewLegalHoldRequest(t, bucket, key, body, user))
			if response.Code != http.StatusOK {
				t.Fatalf("authorized legal-hold update failed: %d %s", response.Code, response.Body.String())
			}
			current := objectLockSecurityGet(t, obj, bucket, key, info.VersionID)
			lowerHold := strings.ToLower(xhttp.AmzObjectLockLegalHold)
			for existing := range current.UserDefined {
				if strings.EqualFold(existing, xhttp.AmzObjectLockLegalHold) && existing != lowerHold {
					t.Fatalf("old legal-hold key %q survived update: %#v", existing, current.UserDefined)
				}
			}
			if current.UserDefined[lowerHold] != string(objectlock.LegalHoldOff) || objectlock.GetObjectLegalHoldMeta(current.UserDefined).Status != objectlock.LegalHoldOff {
				t.Fatalf("old legal hold returned after OFF update: %#v", current.UserDefined)
			}
			if value, ok := current.UserDefined["x-amz-meta-empty"]; !ok || value != "" {
				t.Fatalf("legal-hold update deleted untouched empty user metadata: %#v", current.UserDefined)
			}
			if value, ok := current.UserDefined[reservedMarker]; !ok || value != "" {
				t.Fatalf("legal-hold update deleted reserved empty marker: %#v", current.UserDefined)
			}
			if current.UserDefined["x-amz-meta-keep"] != "preserved" {
				t.Fatalf("legal-hold update mutated unrelated user metadata: %#v", current.UserDefined)
			}
		})
	}, nil)
}
