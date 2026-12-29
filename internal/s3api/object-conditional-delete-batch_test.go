// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/event"
)

func conditionalDeleteBatchRequest(t *testing.T, credentials auth.Credentials, bucket, body string) *http.Request {
	t.Helper()
	return objectLockSecurityRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"?delete=", body, credentials, nil)
}

func decodeConditionalDeleteBatch(t *testing.T, response *httptest.ResponseRecorder) DeleteObjectsResponse {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("DeleteObjects status = %d: %s", response.Code, response.Body.String())
	}
	var result DeleteObjectsResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode DeleteResult: %v: %s", err, response.Body.String())
	}
	for _, deleted := range result.DeletedObjects {
		if deleted.ObjectName == "" {
			t.Fatalf("DeleteResult contains a zero-value Deleted entry: %s", response.Body.String())
		}
	}
	return result
}

func deleteItemXML(key, etag, versionID string) string {
	var item strings.Builder
	item.WriteString("<Object><Key>")
	item.WriteString(key)
	item.WriteString("</Key>")
	if etag != "" {
		item.WriteString("<ETag>")
		item.WriteString(etag)
		item.WriteString("</ETag>")
	}
	if versionID != "" {
		item.WriteString("<VersionId>")
		item.WriteString(versionID)
		item.WriteString("</VersionId>")
	}
	item.WriteString("</Object>")
	return item.String()
}

func TestDeleteObjectsConditionalBatch(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		put := func(key, body string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		putTagg := func(key, body, tags string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: tags}})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}

		t.Run(backend+"/independent-entries-and-absent", func(t *testing.T) {
			matched := put("batch-matched", "delete me")
			stale := put("batch-stale", "keep stale")
			wildcard := put("batch-wildcard", "delete wildcard")
			body := "<Delete>" +
				deleteItemXML("batch-matched", `"`+matched.ETag+`"`, "") +
				deleteItemXML("batch-stale", `"stale"`, "") +
				deleteItemXML("batch-wildcard", "*", "") +
				deleteItemXML("batch-missing-conditional", "*", "") +
				deleteItemXML("batch-missing-unconditional", "", "") +
				"</Delete>"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
			result := decodeConditionalDeleteBatch(t, response)
			deleted := map[string]bool{}
			for _, item := range result.DeletedObjects {
				deleted[item.ObjectName] = true
			}
			if len(deleted) != 3 || !deleted["batch-matched"] || !deleted["batch-wildcard"] || !deleted["batch-missing-unconditional"] {
				t.Fatalf("Deleted = %+v, want matched, wildcard and unconditional missing", result.DeletedObjects)
			}
			errorsByKey := map[string]string{}
			for _, item := range result.Errors {
				errorsByKey[item.Key] = item.Code
			}
			if errorsByKey["batch-stale"] != "PreconditionFailed" || errorsByKey["batch-missing-conditional"] != "NoSuchKey" || len(result.Errors) != 2 {
				t.Fatalf("Errors = %+v, want stale 412 and absent conditional 404", result.Errors)
			}
			if _, err := obj.GetObjectInfo(ctx, bucket, "batch-matched", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("matched conditional object remains: %v", err)
			}
			ifMatchBackendContents(t, obj, bucket, "batch-stale", "keep stale")
			if stale.ETag == "" || wildcard.ETag == "" {
				t.Fatal("fixture ETags missing")
			}
		})

		t.Run(backend+"/exact-duplicates-mirror-results", func(t *testing.T) {
			info := put("batch-duplicate", "delete once")
			item := deleteItemXML("batch-duplicate", `"`+info.ETag+`"`, "")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, "<Delete>"+item+item+"</Delete>"))
			result := decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 2 || len(result.Errors) != 0 {
				t.Fatalf("duplicate DeleteResult = %+v, want both original indices mirrored", result)
			}
			for _, deleted := range result.DeletedObjects {
				if deleted.ObjectName != "batch-duplicate" {
					t.Fatalf("duplicate mirrored wrong key: %+v", deleted)
				}
			}
			if _, err := obj.GetObjectInfo(ctx, bucket, "batch-duplicate", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("duplicate conditional delete did not execute: %v", err)
			}
		})

		t.Run(backend+"/conflicting-duplicates-no-mutation", func(t *testing.T) {
			info := put("batch-conflict", "keep conflict")
			bodies := []string{
				"<Delete>" + deleteItemXML("batch-conflict", `"`+info.ETag+`"`, "") + deleteItemXML("batch-conflict", `"other"`, "") + "</Delete>",
				"<Delete>" + deleteItemXML("batch-conflict", "", "") + deleteItemXML("batch-conflict", `"`+info.ETag+`"`, "") + "</Delete>",
			}
			for index, body := range bodies {
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
				if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
					t.Fatalf("conflict %d response = %d %s, want InvalidRequest", index, response.Code, response.Body.String())
				}
				ifMatchBackendContents(t, obj, bucket, "batch-conflict", "keep conflict")
			}
		})

		t.Run(backend+"/etag-version-rejected-before-mutation", func(t *testing.T) {
			first := put("batch-version-first", "keep first")
			second := put("batch-version-second", "keep second")
			body := "<Delete>" + deleteItemXML("batch-version-first", "", "") + deleteItemXML("batch-version-second", `"`+second.ETag+`"`, "null") + "</Delete>"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
			if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
				t.Fatalf("ETag+VersionId response = %d %s, want InvalidRequest", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "batch-version-first", "keep first")
			ifMatchBackendContents(t, obj, bucket, "batch-version-second", "keep second")
			if first.ETag == "" {
				t.Fatal("fixture ETag missing")
			}
		})

		t.Run(backend+"/unsupported-validators-no-mutation", func(t *testing.T) {
			info := put("batch-validators", "keep validators")
			for _, etag := range []string{`W/"` + info.ETag + `"`, `"` + info.ETag + `", "other"`} {
				body := "<Delete>" + deleteItemXML("batch-validators", etag, "") + "</Delete>"
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
				if response.Code != http.StatusNotImplemented {
					t.Fatalf("validator %q response = %d %s, want NotImplemented", etag, response.Code, response.Body.String())
				}
				ifMatchBackendContents(t, obj, bucket, "batch-validators", "keep validators")
			}
		})

		if backend == ErasureTestStr {
			t.Run(backend+"/delete-marker-precondition-failed", func(t *testing.T) {
				versioned := "cond-delete-marker-" + strings.ToLower(backend)
				if err := obj.MakeBucketWithLocation(ctx, versioned, types.BucketOptions{VersioningEnabled: true}); err != nil {
					t.Fatal(err)
				}
				stored, err := obj.PutObject(ctx, versioned, "key", ifMatchBackendReader(t, "history"), types.ObjectOptions{Versioned: true})
				if err != nil {
					t.Fatal(err)
				}
				marker, err := obj.DeleteObject(ctx, versioned, "key", types.ObjectOptions{Versioned: true})
				if err != nil || !marker.DeleteMarker {
					t.Fatalf("create delete marker: %+v %v", marker, err)
				}
				body := "<Delete>" + deleteItemXML("key", `"`+stored.ETag+`"`, "") + "</Delete>"
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, versioned, body))
				result := decodeConditionalDeleteBatch(t, response)
				if len(result.Errors) != 1 || result.Errors[0].Key != "key" || result.Errors[0].Code != "PreconditionFailed" || len(result.DeletedObjects) != 0 {
					t.Fatalf("delete marker conditional result = %+v, want per-item PreconditionFailed", result)
				}
				retained, err := obj.GetObjectInfo(ctx, versioned, "key", types.ObjectOptions{VersionID: stored.VersionID})
				if err != nil || retained.ETag != stored.ETag {
					t.Fatalf("conditional delete marker damaged history: %+v %v", retained, err)
				}
				current, err := obj.GetObjectInfo(ctx, versioned, "key", types.ObjectOptions{})
				if err == nil && !current.DeleteMarker {
					t.Fatalf("current version is no longer a delete marker: %+v", current)
				}
			})
		}

		t.Run(backend+"/stored-tag-authorization", func(t *testing.T) {
			prod := putTagg("batch-tag-prod", "delete prod", "environment=prod")
			dev := putTagg("batch-tag-dev", "keep dev", "environment=dev")
			user := consoleReviewUser(t, obj, "conditional-batch-tags-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`)
			body := "<Delete>" + deleteItemXML("batch-tag-prod", `"`+prod.ETag+`"`, "") + deleteItemXML("batch-tag-dev", `"`+dev.ETag+`"`, "") + "</Delete>"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, user, bucket, body))
			result := decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 0 || len(result.Errors) != 1 || result.Errors[0].Key != "batch-tag-dev" || result.Errors[0].Code != "AccessDenied" {
				t.Fatalf("tagged denied batch result = %+v, want whole-batch denial with dev AccessDenied", result)
			}
			ifMatchBackendContents(t, obj, bucket, "batch-tag-prod", "delete prod")
			ifMatchBackendContents(t, obj, bucket, "batch-tag-dev", "keep dev")
			allowedBody := "<Delete>" + deleteItemXML("batch-tag-prod", `"`+prod.ETag+`"`, "") + "</Delete>"
			response = httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, user, bucket, allowedBody))
			result = decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 1 || result.DeletedObjects[0].ObjectName != "batch-tag-prod" || len(result.Errors) != 0 {
				t.Fatalf("tagged allowed batch result = %+v, want prod deleted", result)
			}
			if _, err := obj.GetObjectInfo(ctx, bucket, "batch-tag-prod", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("authorized tagged object remains: %v", err)
			}

			putTagg("batch-wild-prod", "delete wildcard", "environment=prod")
			putTagg("batch-wild-dev", "keep wildcard", "environment=dev")
			deleteOnly := consoleReviewUser(t, obj, "conditional-batch-delete-only-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`)
			body = "<Delete>" + deleteItemXML("batch-wild-prod", "*", "") + deleteItemXML("batch-wild-dev", "*", "") + "</Delete>"
			response = httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, deleteOnly, bucket, body))
			result = decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 0 || len(result.Errors) != 1 || result.Errors[0].Key != "batch-wild-dev" || result.Errors[0].Code != "AccessDenied" {
				t.Fatalf("wildcard denied result = %+v, want whole-batch denial with dev AccessDenied", result)
			}
			ifMatchBackendContents(t, obj, bucket, "batch-wild-prod", "delete wildcard")
			ifMatchBackendContents(t, obj, bucket, "batch-wild-dev", "keep wildcard")
			allowedWildcard := "<Delete>" + deleteItemXML("batch-wild-prod", "*", "") + "</Delete>"
			response = httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, deleteOnly, bucket, allowedWildcard))
			result = decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 1 || result.DeletedObjects[0].ObjectName != "batch-wild-prod" || len(result.Errors) != 0 {
				t.Fatalf("wildcard delete-only allowed result = %+v, want prod deleted with delete permission", result)
			}
			if _, err := obj.GetObjectInfo(ctx, bucket, "batch-wild-prod", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("authorized wildcard object remains: %v", err)
			}
		})

		t.Run(backend+"/replication-config-fails-closed", func(t *testing.T) {
			info := put("batch-replicated", "keep replicated")
			meta, err := globalBucketMetadataSys.GetConfig(bucket)
			if err != nil {
				t.Fatal(err)
			}
			defer globalBucketMetadataSys.Set(bucket, meta)
			configured := meta
			*testBucketField[*replication.Config](&configured, "replicationConfig") = &replication.Config{}
			globalBucketMetadataSys.Set(bucket, configured)
			body := "<Delete>" + deleteItemXML("batch-replicated", `"`+info.ETag+`"`, "") + "</Delete>"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
			if response.Code != http.StatusNotImplemented {
				t.Fatalf("replication conditional batch = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "batch-replicated", "keep replicated")
		})
	}, nil)
}

func TestDeleteObjectsStorageConditions(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, _ TestErrHandler) {
		t.Run(instance, func(t *testing.T) {
			ctx := context.Background()
			const bucket = "delete-storage-conditions"
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			put := func(key, body string) types.ObjectInfo {
				t.Helper()
				info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				return info
			}
			stale := put("stale", "keep stale")
			matched := put("matched", "delete matched")
			_, errs := obj.DeleteObjects(ctx, bucket, []types.ObjectToDelete{
				{ObjectName: "stale", ObjectIfMatchCondition: &types.ObjectIfMatchCondition{ETag: "wrong"}},
				{ObjectName: "matched", ObjectIfMatchCondition: &types.ObjectIfMatchCondition{ETag: matched.ETag}},
				{ObjectName: "absent", ObjectIfMatchCondition: &types.ObjectIfMatchCondition{Any: true}},
			}, types.ObjectOptions{})
			if len(errs) != 3 || !types.IsErrPreconditionFailed(errs[0]) || errs[1] != nil || !types.IsErrObjectNotFound(errs[2]) {
				t.Fatalf("storage conditional delete errors = %v, want 412, nil, 404", errs)
			}
			ifMatchBackendContents(t, obj, bucket, "stale", "keep stale")
			if _, err := obj.GetObjectInfo(ctx, bucket, "matched", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("matched conditional storage delete left object: %v", err)
			}
			if stale.ETag == "" {
				t.Fatal("fixture ETag missing")
			}
		})
	})
}

func TestDeleteObjectsPreflightFailuresExcludeMutation(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		t.Run(backend+"/locked-version-per-item", func(t *testing.T) {
			lockBucket := "batch-lock-" + strings.ToLower(backend)
			if backend == FSTestStr {
				if err := obj.MakeBucketWithLocation(ctx, lockBucket, types.BucketOptions{}); err != nil {
					t.Fatal(err)
				}
				meta := bucketpkg.NewBucketMetadata(lockBucket)
				meta.ObjectLockConfigXML = []byte(objectLockReviewEnabledConfig)
				meta.VersioningConfigXML = bucketpkg.EnabledBucketVersioningConfig()
				if err := meta.Save(ctx, obj); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Set(lockBucket, meta)
			} else {
				if err := obj.MakeBucketWithLocation(ctx, lockBucket, types.BucketOptions{LockEnabled: true, VersioningEnabled: true}); err != nil {
					t.Fatal(err)
				}
				if err := globalBucketMetadataSys.Update(lockBucket, bucketVersioningConfig, []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)); err != nil {
					t.Fatal(err)
				}
			}
			versioned := backend != FSTestStr
			valid, err := obj.PutObject(ctx, lockBucket, "valid", ifMatchBackendReader(t, "delete valid"), types.ObjectOptions{Versioned: versioned})
			if err != nil {
				t.Fatal(err)
			}
			metadata := map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            "COMPLIANCE",
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): types.UTCNow().Add(24 * time.Hour).Format(iso8601TimeFormat),
				strings.ToLower(xhttp.AmzObjectLockLegalHold):       "ON",
			}
			locked, err := obj.PutObject(ctx, lockBucket, "locked", ifMatchBackendReader(t, "protected version"), types.ObjectOptions{Versioned: versioned, UserDefined: metadata})
			if err != nil {
				t.Fatal(err)
			}
			if backend == FSTestStr {
				if _, err = obj.PutObjectMetadata(ctx, lockBucket, "locked", types.ObjectOptions{UserDefined: metadata}); err != nil {
					t.Fatal(err)
				}
				locked, err = obj.GetObjectInfo(ctx, lockBucket, "locked", types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				// FS has no historical versions; explicitly selecting null still
				// reaches Object Lock preflight for the locked current object.
				locked.VersionID = types.NullVersionID
			}
			events := subscribeModernDeleteEvents(t, lockBucket)
			body := "<Delete>" + deleteItemXML("locked", "", locked.VersionID) + deleteItemXML("valid", "", "") + "</Delete>"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, lockBucket, body))
			result := decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 1 || result.DeletedObjects[0].ObjectName != "valid" {
				t.Fatalf("Deleted = %+v, want only valid entry", result.DeletedObjects)
			}
			wantLockCode := currentHandler().errorCodes().ToAPIErr(ErrObjectLocked).Code
			if len(result.Errors) != 1 || result.Errors[0].Key != "locked" || result.Errors[0].Code != wantLockCode {
				t.Fatalf("Errors = %+v, want only locked %s", result.Errors, wantLockCode)
			}
			retainedOpts := types.ObjectOptions{VersionID: locked.VersionID}
			if backend == FSTestStr {
				retainedOpts.VersionID = ""
			}
			retained, err := obj.GetObjectInfo(ctx, lockBucket, "locked", retainedOpts)
			if err != nil || retained.ETag != locked.ETag {
				t.Fatalf("locked version was mutated: %+v / %v", retained, err)
			}
			if _, err := obj.GetObjectInfo(ctx, lockBucket, "valid", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("valid batch entry was not deleted: %v", err)
			}
			if valid.ETag == "" || locked.VersionID == "" {
				t.Fatal("fixture identity missing")
			}
			wantEvent := event.ObjectRemovedDeleteMarkerCreated
			if backend == FSTestStr {
				wantEvent = event.ObjectRemovedDelete
			}
			assertModernDeleteEvents(t, events, []string{"valid"}, []event.Name{wantEvent})
		})

		t.Run(backend+"/invalid-version-per-item", func(t *testing.T) {
			put := func(key, body string) types.ObjectInfo {
				t.Helper()
				info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				return info
			}
			put("invalid-version", "keep invalid")
			put("valid-with-invalid", "delete valid")
			events := subscribeModernDeleteEvents(t, bucket)
			body := "<Delete>" + deleteItemXML("invalid-version", "", "not-a-uuid") + deleteItemXML("valid-with-invalid", "", "") + "</Delete>"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
			result := decodeConditionalDeleteBatch(t, response)
			if len(result.DeletedObjects) != 1 || result.DeletedObjects[0].ObjectName != "valid-with-invalid" {
				t.Fatalf("Deleted = %+v, want only valid entry", result.DeletedObjects)
			}
			if len(result.Errors) != 1 || result.Errors[0].Key != "invalid-version" || result.Errors[0].Code != "NoSuchVersion" {
				t.Fatalf("Errors = %+v, want only invalid version", result.Errors)
			}
			ifMatchBackendContents(t, obj, bucket, "invalid-version", "keep invalid")
			if _, err := obj.GetObjectInfo(ctx, bucket, "valid-with-invalid", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("valid entry was not deleted: %v", err)
			}
			assertModernDeleteEvents(t, events, []string{"valid-with-invalid"}, []event.Name{event.ObjectRemovedDelete})
		})
	}, nil)
}

func TestDeleteObjectsRejectsPresentEmptyETag(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		put := func(key, body string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		for _, test := range []struct {
			name  string
			entry string
		}{
			{name: "empty", entry: "<Object><Key>present-empty</Key><ETag></ETag></Object>"},
			{name: "whitespace", entry: "<Object><Key>present-empty</Key><ETag> \t </ETag></Object>"},
			{name: "self-closing", entry: "<Object><Key>present-empty</Key><ETag/></Object>"},
			{name: "empty-with-version", entry: "<Object><Key>present-empty</Key><ETag></ETag><VersionId>null</VersionId></Object>"},
		} {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				present := put("present-empty", "must remain")
				other := put("other-valid", "also remains")
				body := "<Delete>" + test.entry + "<Object><Key>other-valid</Key></Object></Delete>"
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
				if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
					t.Fatalf("present empty ETag response = %d %s, want InvalidRequest", response.Code, response.Body.String())
				}
				ifMatchBackendContents(t, obj, bucket, "present-empty", "must remain")
				ifMatchBackendContents(t, obj, bucket, "other-valid", "also remains")
				if present.ETag == "" || other.ETag == "" {
					t.Fatal("fixture ETag missing")
				}
			})
		}
		if backend == ErasureTestStr {
			t.Run(backend+"/replication-still-fails-closed", func(t *testing.T) {
				info := put("replicated-empty-etag", "must remain replicated")
				meta, err := globalBucketMetadataSys.GetConfig(bucket)
				if err != nil {
					t.Fatal(err)
				}
				defer globalBucketMetadataSys.Set(bucket, meta)
				configured := meta
				*testBucketField[*replication.Config](&configured, "replicationConfig") = &replication.Config{}
				globalBucketMetadataSys.Set(bucket, configured)
				body := "<Delete><Object><Key>replicated-empty-etag</Key><ETag></ETag></Object></Delete>"
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalDeleteBatchRequest(t, credentials, bucket, body))
				if response.Code != http.StatusBadRequest || objectLockSecurityErrorCode(t, response) != "InvalidRequest" {
					t.Fatalf("replication empty ETag response = %d %s, want InvalidRequest", response.Code, response.Body.String())
				}
				ifMatchBackendContents(t, obj, bucket, "replicated-empty-etag", "must remain replicated")
				if info.ETag == "" {
					t.Fatal("fixture ETag missing")
				}
			})
		}
	}, nil)
}

type deleteBatchTagRaceLayer struct {
	types.ObjectLayer
	targetKey string
	newTags   string
	mutated   bool
	mutateErr error
}

func (l *deleteBatchTagRaceLayer) DeleteObjects(ctx context.Context, bucket string, objects []types.ObjectToDelete, opts types.ObjectOptions) ([]types.DeletedObject, []error) {
	if !l.mutated {
		l.mutated = true
		_, l.mutateErr = l.ObjectLayer.PutObjectTags(ctx, bucket, l.targetKey, l.newTags, types.ObjectOptions{})
	}
	if l.mutateErr != nil {
		errs := make([]error, len(objects))
		for i := range errs {
			errs[i] = l.mutateErr
		}
		return make([]types.DeletedObject, len(objects)), errs
	}
	return l.ObjectLayer.DeleteObjects(ctx, bucket, objects, opts)
}

func TestDeleteObjectsLockedReauthorizationAbortsWholeBatch(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		put := func(key, tags string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, "keep race "+key), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: tags}})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		first := put("race-first", "environment=prod")
		second := put("race-second", "environment=prod")
		user := consoleReviewUser(t, obj, "delete-batch-reauth-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`)
		body := "<Delete>" + deleteItemXML("race-first", `"`+first.ETag+`"`, "") + deleteItemXML("race-second", `"`+second.ETag+`"`, "") + "</Delete>"
		wrapper := &deleteBatchTagRaceLayer{ObjectLayer: obj, targetKey: "race-second", newTags: "environment=dev"}
		api := testHandlerWithObjectAPI(func() types.ObjectLayer { return wrapper })
		events := subscribeModernDeleteEvents(t, bucket)
		request := setURLVarsOnRequest(conditionalDeleteBatchRequest(t, user, bucket, body), map[string]string{"bucket": bucket})
		response := httptest.NewRecorder()
		api.DeleteMultipleObjectsHandler(response, request)
		result := decodeConditionalDeleteBatch(t, response)
		if len(result.DeletedObjects) != 0 {
			t.Fatalf("aborted batch reported deleted entries: %+v", result.DeletedObjects)
		}
		if len(result.Errors) != 1 || result.Errors[0].Key != "race-second" || result.Errors[0].Code != "AccessDenied" {
			t.Fatalf("aborted batch errors = %+v, want only race-second AccessDenied", result.Errors)
		}
		ifMatchBackendContents(t, obj, bucket, "race-first", "keep race race-first")
		ifMatchBackendContents(t, obj, bucket, "race-second", "keep race race-second")
		assertModernDeleteEvents(t, events, nil, nil)
	}, nil)
}
