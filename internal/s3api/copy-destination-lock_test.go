// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

const copyDestinationDefaultObjectLockConfig = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`

func setupCopyDestinationObjectLockBucket(t *testing.T, obj types.ObjectLayer, backend, bucket, config string) {
	t.Helper()
	ctx := context.Background()
	if backend == FSTestStr {
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		meta := bucketpkg.NewBucketMetadata(bucket)
		meta.ObjectLockConfigXML = []byte(config)
		meta.VersioningConfigXML = bucketpkg.EnabledBucketVersioningConfig()
		if err := meta.Save(ctx, obj); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Set(bucket, meta)
		return
	}
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{LockEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if config != objectLockReviewEnabledConfig {
		if err := globalBucketMetadataSys.Update(bucket, objectLockConfig, []byte(config)); err != nil {
			t.Fatal(err)
		}
	}
}

func getCopyDestinationLockXML(t *testing.T, router http.Handler, credentials auth.Credentials, bucket, key, query string) (int, []byte) {
	t.Helper()
	target := "http://openstor.test/" + bucket + "/" + key + "?" + query + "="
	request := conditionalMatchRequest(t, "v4", http.MethodGet, target, "", credentials, nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response.Code, response.Body.Bytes()
}

func deleteCopyDestinationVersion(t *testing.T, router http.Handler, credentials auth.Credentials, bucket, key, versionID string) *httptest.ResponseRecorder {
	t.Helper()
	target := "http://openstor.test/" + bucket + "/" + key + "?versionId=" + url.QueryEscape(versionID)
	request := conditionalMatchRequest(t, "v4", http.MethodDelete, target, "", credentials, nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestCopyDestinationObjectLockPreserved(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		_, versioned := obj.(*xl.ErasureServerPools)
		put := func(bucket, key, body string, metadata map[string]string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{Versioned: versioned, UserDefined: metadata})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		verifyRetentionAndHold := func(t *testing.T, bucket, key string, wantMode objectlock.RetMode, wantDate time.Time, wantHold objectlock.LegalHoldStatus) types.ObjectInfo {
			t.Helper()
			info, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			retention := objectlock.GetObjectRetentionMeta(info.UserDefined)
			if retention.Mode != wantMode || !retention.RetainUntilDate.Equal(wantDate) {
				t.Fatalf("%s/%s retention = %+v, want mode=%s date=%s: %#v", bucket, key, retention, wantMode, wantDate, info.UserDefined)
			}
			hold := objectlock.GetObjectLegalHoldMeta(info.UserDefined)
			if hold.Status != wantHold {
				t.Fatalf("%s/%s legal hold = %+v, want %s: %#v", bucket, key, hold, wantHold, info.UserDefined)
			}

			status, body := getCopyDestinationLockXML(t, router, credentials, bucket, key, "retention")
			if status != http.StatusOK {
				t.Fatalf("%s/%s fresh GET retention = %d: %s", bucket, key, status, body)
			}
			var gotRetention objectlock.ObjectRetention
			if err := xml.Unmarshal(body, &gotRetention); err != nil {
				t.Fatalf("%s/%s decode retention %q: %v", bucket, key, body, err)
			}
			if gotRetention.Mode != wantMode || !gotRetention.RetainUntilDate.Equal(wantDate) {
				t.Fatalf("%s/%s fresh GET retention = %+v, want mode=%s date=%s", bucket, key, gotRetention, wantMode, wantDate)
			}
			status, body = getCopyDestinationLockXML(t, router, credentials, bucket, key, "legal-hold")
			if wantHold != "" {
				if status != http.StatusOK {
					t.Fatalf("%s/%s fresh GET legal-hold = %d: %s", bucket, key, status, body)
				}
				var gotHold objectlock.ObjectLegalHold
				if err := xml.Unmarshal(body, &gotHold); err != nil {
					t.Fatalf("%s/%s decode legal-hold %q: %v", bucket, key, body, err)
				}
				if gotHold.Status != wantHold {
					t.Fatalf("%s/%s fresh GET legal-hold = %+v, want %s", bucket, key, gotHold, wantHold)
				}
			} else {
				var errorResponse APIErrorResponse
				if err := xml.Unmarshal(body, &errorResponse); err != nil || errorResponse.Code != "NoSuchObjectLockConfiguration" {
					t.Fatalf("%s/%s fresh GET legal-hold without hold = %d: %s, want NoSuchObjectLockConfiguration", bucket, key, status, body)
				}
			}
			return info
		}

		t.Run(backend+"/explicit-lock-headers-replace-source-state", func(t *testing.T) {
			bucket := "copy-lock-explicit-" + strings.ToLower(backend)
			setupCopyDestinationObjectLockBucket(t, obj, backend, bucket, objectLockReviewEnabledConfig)
			body := "copy destination object lock explicit payload"
			sourceRetain := types.UTCNow().Add(24 * time.Hour).Truncate(time.Second)
			source := put(bucket, "source", body, map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetGovernance),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): sourceRetain.Format(iso8601TimeFormat),
				strings.ToLower(xhttp.AmzObjectLockLegalHold):       string(objectlock.LegalHoldOff),
			})
			destinationRetain := types.UTCNow().Add(48 * time.Hour).Truncate(time.Second)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/destination", map[string]string{
				xhttp.AmzCopySource:                "/" + bucket + "/source",
				xhttp.AmzObjectLockMode:            string(objectlock.RetCompliance),
				xhttp.AmzObjectLockRetainUntilDate: destinationRetain.Format(iso8601TimeFormat),
				xhttp.AmzObjectLockLegalHold:       string(objectlock.LegalHoldOn),
				xhttp.AmzMetadataDirective:         "REPLACE",
				"X-Amz-Meta-Destination-Copy-Test": "explicit-lock",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("explicit destination lock copy = %d: %s", response.Code, response.Body.String())
			}
			destination := verifyRetentionAndHold(t, bucket, "destination", objectlock.RetCompliance, destinationRetain, objectlock.LegalHoldOn)
			ifMatchBackendContents(t, obj, bucket, "destination", body)
			sourceAfter, err := obj.GetObjectInfo(ctx, bucket, "source", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if sourceAfter.ETag != source.ETag {
				t.Fatalf("cross-copy changed source validator: %q -> %q", source.ETag, sourceAfter.ETag)
			}
			sourceRetention := objectlock.GetObjectRetentionMeta(sourceAfter.UserDefined)
			if sourceRetention.Mode != objectlock.RetGovernance || objectlock.GetObjectLegalHoldMeta(sourceAfter.UserDefined).Status != objectlock.LegalHoldOff {
				t.Fatalf("cross-copy changed source lock state: %#v", sourceAfter.UserDefined)
			}

			versionID := destination.VersionID
			if versionID == "" {
				versionID = types.NullVersionID
			}
			denied := deleteCopyDestinationVersion(t, router, credentials, bucket, "destination", versionID)
			wantError := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked)
			if denied.Code != wantError.HTTPStatusCode || objectLockSecurityErrorCode(t, denied) != wantError.Code {
				t.Fatalf("fresh explicit-lock delete = %d %s, want %s", denied.Code, denied.Body.String(), wantError.Code)
			}
			ifMatchBackendContents(t, obj, bucket, "destination", body)
		})

		t.Run(backend+"/bucket-default-retention-with-source-lock-not-leaked", func(t *testing.T) {
			bucket := "copy-lock-default-" + strings.ToLower(backend)
			setupCopyDestinationObjectLockBucket(t, obj, backend, bucket, copyDestinationDefaultObjectLockConfig)
			body := "copy destination default retention payload"
			put(bucket, "source", body, map[string]string{
				strings.ToLower(xhttp.AmzObjectLockLegalHold):       "ON",
				strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetGovernance),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): types.UTCNow().Add(72 * time.Hour).Format(iso8601TimeFormat),
			})
			before := types.UTCNow().Truncate(time.Second)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/default-copy", map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/source",
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("default-lock destination copy = %d: %s", response.Code, response.Body.String())
			}
			destination, err := obj.GetObjectInfo(ctx, bucket, "default-copy", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			retention := objectlock.GetObjectRetentionMeta(destination.UserDefined)
			if retention.Mode != objectlock.RetCompliance {
				t.Fatalf("default-lock copy retention mode = %q, want COMPLIANCE: %#v", retention.Mode, destination.UserDefined)
			}
			if !retention.RetainUntilDate.After(before) || retention.RetainUntilDate.After(before.Add(48*time.Hour)) {
				t.Fatalf("default-lock copy retention date = %s, want inherited near now", retention.RetainUntilDate)
			}
			if hold := objectlock.GetObjectLegalHoldMeta(destination.UserDefined); hold.Status != "" {
				t.Fatalf("default-lock copy leaked source legal hold: %#v", destination.UserDefined)
			}
			verifyRetentionAndHold(t, bucket, "default-copy", objectlock.RetCompliance, retention.RetainUntilDate.Time, "")
			ifMatchBackendContents(t, obj, bucket, "default-copy", body)

			versionID := destination.VersionID
			if versionID == "" {
				versionID = types.NullVersionID
			}
			denied := deleteCopyDestinationVersion(t, router, credentials, bucket, "default-copy", versionID)
			wantError := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked)
			if denied.Code != wantError.HTTPStatusCode || objectLockSecurityErrorCode(t, denied) != wantError.Code {
				t.Fatalf("fresh default-lock delete = %d %s, want %s", denied.Code, denied.Body.String(), wantError.Code)
			}
			ifMatchBackendContents(t, obj, bucket, "default-copy", body)
		})
	}, nil)
}
