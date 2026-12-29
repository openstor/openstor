// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy/condition"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/event"
)

func TestModernActionsDeleteMultipleVersionAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		for _, setup := range []struct {
			name, bucket, versioning string
			opts                     types.ObjectOptions
		}{
			{name: "uuid", bucket: "modern-bulk-delete-version", opts: types.ObjectOptions{Versioned: true}},
			{name: "null", bucket: "modern-bulk-delete-null", versioning: `<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`, opts: types.ObjectOptions{VersionSuspended: true}},
		} {
			if err := obj.MakeBucketWithLocation(ctx, setup.bucket, types.BucketOptions{VersioningEnabled: setup.name == "uuid"}); err != nil {
				t.Fatal(err)
			}
			if setup.versioning != "" {
				if err := globalBucketMetadataSys.Update(setup.bucket, bucketVersioningConfig, []byte(setup.versioning)); err != nil {
					t.Fatal(err)
				}
			}

			for _, test := range []struct {
				name, document string
				selectVersion  bool
				wantDeleted    bool
			}{
				{name: "delete-only-current-allowed", document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`, wantDeleted: true},
				{name: "version-only-current-denied", document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`},
				{name: "delete-only-version-denied", selectVersion: true, document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`},
				{name: "version-delete-allowed", selectVersion: true, wantDeleted: true, document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`},
				{name: "explicit-version-deny", selectVersion: true, document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]},{"Effect":"Deny","Action":["s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`},
			} {
				t.Run(setup.name+"/"+test.name, func(t *testing.T) {
					key := setup.name + "-" + test.name
					stored, err := obj.PutObject(ctx, setup.bucket, key, ifMatchBackendReader(t, "preserve denied bulk purge"), setup.opts)
					if err != nil {
						t.Fatal(err)
					}
					versionID := stored.VersionID
					if setup.name == "null" {
						versionID = types.NullVersionID
					}
					selectedVersionID := ""
					if test.selectVersion {
						selectedVersionID = versionID
					}
					versionXML := ""
					if test.selectVersion {
						versionXML = "<VersionId>" + versionID + "</VersionId>"
					}
					body := `<Delete><Object><Key>` + key + `</Key>` + versionXML + `</Object></Delete>`
					user := consoleReviewUser(t, obj, "modern-bulk-"+setup.name+"-"+test.name, test.document)
					request := objectLockSecurityRequest(t, http.MethodPost, "http://openstor.test/"+setup.bucket+"?delete=", body, user, nil)
					response := httptest.NewRecorder()
					router.ServeHTTP(response, request)
					if response.Code != http.StatusOK {
						t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
					}
					var result DeleteObjectsResponse
					if err := xml.Unmarshal(response.Body.Bytes(), &result); err != nil {
						t.Fatalf("decode DeleteResult: %v: %s", err, response.Body.String())
					}
					if test.wantDeleted {
						if len(result.DeletedObjects) != 1 || len(result.Errors) != 0 || result.DeletedObjects[0].ObjectName != key {
							t.Fatalf("DeleteResult = %+v, want only Deleted %q", result, key)
						}
					} else {
						if len(result.DeletedObjects) != 0 || len(result.Errors) != 1 || result.Errors[0].Key != key || result.Errors[0].Code != "AccessDenied" {
							t.Fatalf("DeleteResult = %+v, want only AccessDenied for %q", result, key)
						}
					}

					lookupOpts := types.ObjectOptions{VersionID: selectedVersionID}
					current, lookupErr := obj.GetObjectInfo(ctx, setup.bucket, key, lookupOpts)
					switch {
					case test.wantDeleted && test.selectVersion:
						if !types.IsErrVersionNotFound(lookupErr) && !types.IsErrObjectNotFound(lookupErr) {
							t.Fatalf("authorized bulk purge left version behind: %+v, %v", current, lookupErr)
						}
					case !test.wantDeleted:
						if lookupErr != nil || current.ETag != stored.ETag {
							t.Fatalf("denied bulk delete mutated object: %+v, %v", current, lookupErr)
						}
					}
				})
			}
		}
	}, nil)
}

func TestModernActionsDeleteMultipleLateDenyPreservesVersionAndIndices(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		bucket := "modern-bulk-late-deny"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{VersioningEnabled: true}); err != nil {
			t.Fatal(err)
		}
		if _, err := obj.PutObject(ctx, bucket, "first-current", ifMatchBackendReader(t, "current"), types.ObjectOptions{Versioned: true}); err != nil {
			t.Fatal(err)
		}
		denied, err := obj.PutObject(ctx, bucket, "second-version", ifMatchBackendReader(t, "denied"), types.ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		user := objectLockSecurityUser(t, obj, "modern-bulk-late-deny-user", bucket, "s3:DeleteObject")
		body := fmt.Sprintf(`<Delete><Object><Key>first-current</Key></Object><Object><Key>second-version</Key><VersionId>%s</VersionId></Object></Delete>`, denied.VersionID)
		request := objectLockSecurityRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"?delete=", body, user, nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
		}
		var result DeleteObjectsResponse
		if err := xml.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.DeletedObjects) != 0 || len(result.Errors) != 1 || result.Errors[0].Key != "second-version" || result.Errors[0].Code != "AccessDenied" {
			t.Fatalf("DeleteResult = %+v, want only the denied second entry without mutation", result)
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "first-current", types.ObjectOptions{}); err != nil {
			t.Fatalf("later authorization denial mutated earlier current entry: %v", err)
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "second-version", types.ObjectOptions{VersionID: denied.VersionID}); err != nil {
			t.Fatalf("denied version was mutated: %v", err)
		}
	}, nil)
}

func serveModernDeleteBatch(t *testing.T, router http.Handler, bucket, body string, user auth.Credentials, headers http.Header) DeleteObjectsResponse {
	t.Helper()
	request := objectLockSecurityRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"?delete=", body, user, headers)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", response.Code, response.Body.String())
	}
	var result DeleteObjectsResponse
	if err := xml.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatalf("decode DeleteResult: %v: %s", err, response.Body.String())
	}
	return result
}

func subscribeModernDeleteEvents(t *testing.T, bucket string) chan interface{} {
	t.Helper()
	events := make(chan interface{}, 16)
	done := make(chan struct{})
	globalHTTPListen.Subscribe(events, done, func(value interface{}) bool {
		ev, ok := value.(event.Event)
		return ok && ev.S3.Bucket.Name == bucket && (ev.EventName == event.ObjectRemovedDelete || ev.EventName == event.ObjectRemovedDeleteMarkerCreated)
	})
	t.Cleanup(func() { close(done) })
	return events
}

func assertModernDeleteEvents(t *testing.T, events chan interface{}, wantKeys []string, wantNames []event.Name) {
	t.Helper()
	var got []event.Event
	for {
		select {
		case value := <-events:
			got = append(got, value.(event.Event))
		default:
			if len(got) != len(wantKeys) {
				t.Fatalf("delete events = %+v, want keys %v and names %v", got, wantKeys, wantNames)
			}
			for i := range got {
				if got[i].S3.Object.Key != wantKeys[i] || got[i].EventName != wantNames[i] {
					t.Fatalf("delete events = %+v, want keys %v and names %v", got, wantKeys, wantNames)
				}
			}
			return
		}
	}
}

func assertModernDeleteBatchResult(t *testing.T, result DeleteObjectsResponse, firstKey, secondKey, secondVersion string, denied bool) {
	t.Helper()
	if denied {
		if len(result.DeletedObjects) != 0 || len(result.Errors) != 1 || result.Errors[0].Key != secondKey || result.Errors[0].VersionID != secondVersion || result.Errors[0].Code != "AccessDenied" {
			t.Fatalf("DeleteResult = %+v, want only request-indexed AccessDenied for %q version %q", result, secondKey, secondVersion)
		}
		return
	}
	if len(result.Errors) != 0 || len(result.DeletedObjects) != 2 || result.DeletedObjects[0].ObjectName != firstKey || result.DeletedObjects[1].ObjectName != secondKey {
		t.Fatalf("DeleteResult = %+v, want Deleted entries for %q and %q", result, firstKey, secondKey)
	}
}

func TestModernActionsDeleteMultipleLateReplicateDeleteDeny(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		bucket := "modern-bulk-late-replicate-deny"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{VersioningEnabled: true}); err != nil {
			t.Fatal(err)
		}
		versioningData := []byte(`<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)
		if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, versioningData); err != nil {
			t.Fatal(err)
		}
		replicationData := []byte(`<ReplicationConfiguration><Role>arn:aws:iam::AcctID:role/role-name</Role><Rule><Status>Enabled</Status><Priority>1</Priority><DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Enabled</Status></DeleteReplication><Prefix>replicated/</Prefix><Destination><Bucket>arn:aws:s3:::destinationbucket</Bucket></Destination></Rule></ReplicationConfiguration>`)
		if err := globalBucketMetadataSys.Update(bucket, bucketReplicationConfig, replicationData); err != nil {
			t.Fatal(err)
		}

		for _, explicitDeny := range []bool{true, false} {
			name := "version-conditioned-allow"
			if explicitDeny {
				name = "explicit-deny"
			}
			t.Run(name, func(t *testing.T) {
				firstKey := "first-" + name
				secondKey := "replicated/second-" + name
				first, err := obj.PutObject(ctx, bucket, firstKey, ifMatchBackendReader(t, "preserve on denial"), types.ObjectOptions{Versioned: true})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = obj.PutObject(ctx, bucket, secondKey, ifMatchBackendReader(t, "delete marker base"), types.ObjectOptions{Versioned: true}); err != nil {
					t.Fatal(err)
				}
				marker, err := obj.DeleteObject(ctx, bucket, secondKey, types.ObjectOptions{Versioned: true})
				if err != nil || !marker.DeleteMarker || marker.VersionID == "" {
					t.Fatalf("create replicated delete marker: %+v, %v", marker, err)
				}

				secondaryStatement := fmt.Sprintf(`{"Effect":"Allow","Action":["s3:ReplicateDelete"],"Resource":["arn:aws:s3:::%s/%s"],"Condition":{"StringEquals":{"s3:versionid":%q}}}`, bucket, secondKey, marker.VersionID)
				if explicitDeny {
					secondaryStatement = fmt.Sprintf(`{"Effect":"Allow","Action":["s3:ReplicateDelete"],"Resource":["arn:aws:s3:::%s/*"]},{"Effect":"Deny","Action":["s3:ReplicateDelete"],"Resource":["arn:aws:s3:::%s/%s"]}`, bucket, bucket, secondKey)
				}
				document := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::%s/*"]},%s]}`, bucket, secondaryStatement)
				user := consoleReviewUser(t, obj, "modern-bulk-replicate-"+name, document)
				body := fmt.Sprintf(`<Delete><Object><Key>%s</Key></Object><Object><Key>%s</Key><VersionId>%s</VersionId></Object></Delete>`, firstKey, secondKey, marker.VersionID)
				events := subscribeModernDeleteEvents(t, bucket)
				result := serveModernDeleteBatch(t, router, bucket, body, user, nil)
				assertModernDeleteBatchResult(t, result, firstKey, secondKey, marker.VersionID, explicitDeny)

				if explicitDeny {
					current, lookupErr := obj.GetObjectInfo(ctx, bucket, firstKey, types.ObjectOptions{})
					if lookupErr != nil || current.ETag != first.ETag {
						t.Fatalf("later ReplicateDelete denial mutated earlier entry: %+v, %v", current, lookupErr)
					}
					current, markerErr := obj.GetObjectInfo(ctx, bucket, secondKey, types.ObjectOptions{VersionID: marker.VersionID})
					if current.VersionID != marker.VersionID || !current.DeleteMarker || !current.VersionPurgeStatus.Empty() {
						t.Fatalf("denied replicated delete marker was mutated: %+v, %v", current, markerErr)
					}
					assertModernDeleteEvents(t, events, nil, nil)
					return
				}
				if _, lookupErr := obj.GetObjectInfo(ctx, bucket, firstKey, types.ObjectOptions{}); !types.IsErrObjectNotFound(lookupErr) {
					t.Fatalf("allowed control did not delete earlier entry: %v", lookupErr)
				}
				assertModernDeleteEvents(t, events, []string{firstKey, secondKey}, []event.Name{event.ObjectRemovedDeleteMarkerCreated, event.ObjectRemovedDelete})
			})
		}
	}, nil)
}

func TestModernActionsDeleteMultipleLateRetentionDeny(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		bucket := "modern-bulk-late-retention-deny"
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{LockEnabled: true}); err != nil {
			t.Fatal(err)
		}

		for _, explicitDeny := range []bool{true, false} {
			name := "version-conditioned-allow"
			if explicitDeny {
				name = "explicit-deny"
			}
			t.Run(name, func(t *testing.T) {
				firstKey := "first-" + name
				secondKey := "second-" + name
				first, err := obj.PutObject(ctx, bucket, firstKey, ifMatchBackendReader(t, "preserve on denial"), types.ObjectOptions{Versioned: true})
				if err != nil {
					t.Fatal(err)
				}
				locked, err := obj.PutObject(ctx, bucket, secondKey, ifMatchBackendReader(t, "governance data"), types.ObjectOptions{
					Versioned: true,
					UserDefined: map[string]string{
						strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetGovernance),
						strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): time.Now().UTC().Add(24 * time.Hour).Format(iso8601TimeFormat),
					},
				})
				if err != nil {
					t.Fatal(err)
				}

				secondaryStatement := fmt.Sprintf(`{"Effect":"Allow","Action":["s3:BypassGovernanceRetention"],"Resource":["arn:aws:s3:::%s/%s"],"Condition":{"StringEquals":{"s3:versionid":%q}}}`, bucket, secondKey, locked.VersionID)
				if explicitDeny {
					secondaryStatement = fmt.Sprintf(`{"Effect":"Allow","Action":["s3:BypassGovernanceRetention"],"Resource":["arn:aws:s3:::%s/*"]},{"Effect":"Deny","Action":["s3:BypassGovernanceRetention"],"Resource":["arn:aws:s3:::%s/%s"]}`, bucket, bucket, secondKey)
				}
				document := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::%s/*"]},%s]}`, bucket, secondaryStatement)
				user := consoleReviewUser(t, obj, "modern-bulk-retention-"+name, document)
				body := fmt.Sprintf(`<Delete><Object><Key>%s</Key></Object><Object><Key>%s</Key><VersionId>%s</VersionId></Object></Delete>`, firstKey, secondKey, locked.VersionID)
				events := subscribeModernDeleteEvents(t, bucket)
				result := serveModernDeleteBatch(t, router, bucket, body, user, http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}})
				assertModernDeleteBatchResult(t, result, firstKey, secondKey, locked.VersionID, explicitDeny)

				if explicitDeny {
					current, lookupErr := obj.GetObjectInfo(ctx, bucket, firstKey, types.ObjectOptions{})
					if lookupErr != nil || current.ETag != first.ETag {
						t.Fatalf("later BypassGovernanceRetention denial mutated earlier entry: %+v, %v", current, lookupErr)
					}
					current, lookupErr = obj.GetObjectInfo(ctx, bucket, secondKey, types.ObjectOptions{VersionID: locked.VersionID})
					if lookupErr != nil || current.ETag != locked.ETag {
						t.Fatalf("denied governance version was mutated: %+v, %v", current, lookupErr)
					}
					assertModernDeleteEvents(t, events, nil, nil)
					return
				}
				if _, lookupErr := obj.GetObjectInfo(ctx, bucket, firstKey, types.ObjectOptions{}); !types.IsErrObjectNotFound(lookupErr) {
					t.Fatalf("allowed control did not delete earlier entry: %v", lookupErr)
				}
				if _, lookupErr := obj.GetObjectInfo(ctx, bucket, secondKey, types.ObjectOptions{VersionID: locked.VersionID}); !types.IsErrVersionNotFound(lookupErr) && !types.IsErrObjectNotFound(lookupErr) {
					t.Fatalf("allowed control did not delete governance version: %v", lookupErr)
				}
				assertModernDeleteEvents(t, events, []string{firstKey, secondKey}, []event.Name{event.ObjectRemovedDeleteMarkerCreated, event.ObjectRemovedDelete})
			})
		}
	}, nil)
}

func TestGetPartModernActionsQuerySelection(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		for _, test := range []struct {
			name, actions, wantVersion string
			want                       APIErrorCode
		}{
			{name: "query-null-requires-version-read", actions: `"s3:GetObjectVersion","s3:GetIncompleteUpload"`, wantVersion: "null"},
			{name: "query-null-rejects-current-read", actions: `"s3:GetObject","s3:GetIncompleteUpload"`, wantVersion: "null", want: ErrAccessDenied},
		} {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[` + test.actions + `],"Resource":["arn:aws:s3:::` + bucket + `/*"]}]}`
				user := consoleReviewUser(t, obj, "modern-getpart-query-"+backend+"-"+test.name, document)
				r := conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/key?part=&partNumber=1&uploadId=upload&versionId=null", "", user, nil)
				if got := api.checkGetPartAuthType(context.Background(), r, bucket, "key", "null", false, true, "", nil); got != test.want {
					t.Fatalf("authorization = %v, want %v", got, test.want)
				}
				values := getConditionValues(api.withGetPartVersion(r, "null", false), "", user.AccessKey, nil)
				if got := values[condition.S3VersionID.Name()]; len(got) != 1 || got[0] != test.wantVersion {
					t.Fatalf("resolved versionid = %q, want %q", got, test.wantVersion)
				}
			})
		}

		t.Run(backend+"/conflicting-query-does-not-replace-resolved-condition", func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://openstor.test/"+bucket+"/key?part=&partNumber=1&uploadId=upload&versionId=conflicting-query", nil)
			resolved := api.withGetPartVersion(r, "null", false)
			if !api.objectReadVersionSelected(resolved) {
				t.Fatal("explicit query selection did not upgrade to version read authorization")
			}
			values := getConditionValues(resolved, "", "user", nil)
			if got := values[condition.S3VersionID.Name()]; len(got) != 1 || got[0] != "null" {
				t.Fatalf("resolved versionid = %q, want authoritative null", got)
			}
		})
	}, nil)
}

func TestGetObjectAttributesRequestTagPolicyRejected(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		t.Run(backend+"/spoofable-policy-cannot-be-constructed-or-used", func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectAttributes"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:RequestObjectTag/environment":"prod"}}}]}`
			if _, err := iampolicy.ParseConfig(strings.NewReader(document)); err != nil {
				return
			}
			user := consoleReviewUser(t, obj, "modern-attributes-request-tag-"+backend, document)
			r := conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/key?attributes=", "", user, http.Header{xhttp.AmzObjectTagging: {"environment=prod"}})
			if got := api.checkObjectAttributesAuthType(context.Background(), r, bucket, "key", "", nil); got != ErrAccessDenied {
				t.Fatalf("client-supplied request tags authorized attributes read = %v, want AccessDenied", got)
			}
		})

		t.Run(backend+"/stored-existing-tags-remain-authoritative", func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectAttributes"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`
			user := consoleReviewUser(t, obj, "modern-attributes-existing-tag-"+backend, document)
			r := conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/key?attributes=", "", user, http.Header{xhttp.AmzObjectTagging: {"environment=dev"}})
			if got := api.checkObjectAttributesAuthType(context.Background(), r, bucket, "key", "environment=prod", nil); got != ErrNone {
				t.Fatalf("stored existing tags did not authorize attributes read = %v", got)
			}
		})
	}, nil)
}

func TestModernConditionEventHoldMalformedNeverAuthorizes(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		for _, test := range []struct {
			name, conditionDocument string
			headers                 http.Header
		}{
			{
				name:              "string-equals-missing-mode",
				conditionDocument: `"StringEquals":{"s3:object-lock-event-hold":"ON"}`,
				headers:           http.Header{amzObjectLockEventHold: {"ON"}, amzObjectLockEventHoldDurationDays: {"1"}},
			},
			{
				name:              "string-not-equals-missing-mode",
				conditionDocument: `"StringNotEquals":{"s3:object-lock-event-hold":"OFF"}`,
				headers:           http.Header{amzObjectLockEventHold: {"ON"}, amzObjectLockEventHoldDurationDays: {"1"}},
			},
			{
				name:              "numeric-not-equals-missing-mode",
				conditionDocument: `"NumericNotEquals":{"s3:object-lock-event-hold-duration-days":365}`,
				headers:           http.Header{amzObjectLockEventHold: {"ON"}, amzObjectLockEventHoldDurationDays: {"1"}},
			},
			{
				name:              "null-invalid-state",
				conditionDocument: `"Null":{"s3:object-lock-event-hold":"true"}`,
				headers:           http.Header{amzObjectLockEventHold: {"INVALID"}, amzObjectLockEventHoldDurationDays: {"1"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}},
			},
		} {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{` + test.conditionDocument + `}}]}`
				user := consoleReviewUser(t, obj, "modern-event-condition-"+backend+"-"+test.name, document)
				r := conditionalMatchRequest(t, "v4", http.MethodPut, "http://openstor.test/"+bucket+"/key", "", user, test.headers)
				if got := api.isPutActionAllowed(context.Background(), api.getRequestAuthType(r), bucket, "key", r, iampolicy.PutObjectRetentionAction); got != ErrInvalidRequest {
					t.Fatalf("malformed event hold authorization = %v, want InvalidRequest", got)
				}
			})
		}

		t.Run(backend+"/if-exists-operators-remain-rejected", func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEqualsIfExists":{"s3:object-lock-event-hold":"ON"}}}]}`
			if _, err := iampolicy.ParseConfig(strings.NewReader(document)); err == nil {
				t.Fatal("unsupported IfExists condition was accepted")
			}
		})

		t.Run(backend+"/valid-off-conditions-still-allow", func(t *testing.T) {
			document := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::` + bucket + `/*"],"Condition":{"StringEquals":{"s3:object-lock-event-hold":"OFF"},"Null":{"s3:object-lock-event-hold-duration-days":"true"}}}]}`
			user := consoleReviewUser(t, obj, "modern-event-valid-off-"+backend, document)
			r := conditionalMatchRequest(t, "v4", http.MethodPut, "http://openstor.test/"+bucket+"/key", "", user, http.Header{amzObjectLockEventHold: {"OFF"}})
			if got := api.isPutActionAllowed(context.Background(), api.getRequestAuthType(r), bucket, "key", r, iampolicy.PutObjectRetentionAction); got != ErrNone {
				t.Fatalf("valid OFF authorization = %v, want None", got)
			}
		})
	}, nil)
}
