// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/policyeval"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy/condition"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

func TestModernConditionHeadersAreAuthoritative(t *testing.T) {
	t.Run("standard-headers", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPut, "http://openstor.test/bucket/key?if-match=query&if-none-match=query", nil)
		r.Header.Set("If-Match", `"current"`)
		r.Header.Set("If-None-Match", "*")
		r.Header.Set("X-Amz-If-Match", "spoofed")
		r.Header.Set("X-Amz-If-None-Match", "spoofed")
		values := getConditionValues(r, "", "user", map[string]interface{}{
			"if-match": "claim", "if-none-match": "claim",
		})
		if got, want := values[condition.S3IfMatch.Name()], []string{`"current"`}; !reflect.DeepEqual(got, want) {
			t.Fatalf("if-match = %q, want %q (all values: %#v)", got, want, values)
		}
		if got, want := values[condition.S3IfNoneMatch.Name()], []string{"*"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("if-none-match = %q, want %q (all values: %#v)", got, want, values)
		}
	})

	t.Run("lookalikes-cannot-inject", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodDelete, "http://openstor.test/bucket/key?if-match=allowed&if-none-match=allowed", nil)
		r.Header.Set("X-Amz-If-Match", "allowed")
		r.Header.Set("X-Amz-If-None-Match", "allowed")
		values := getConditionValues(r, "", "user", map[string]interface{}{
			"if-match": "allowed", "if-none-match": "allowed",
		})
		if got := values[condition.S3IfMatch.Name()]; got != nil {
			t.Fatalf("caller injected if-match: %q", got)
		}
		if got := values[condition.S3IfNoneMatch.Name()]; got != nil {
			t.Fatalf("caller injected if-none-match: %q", got)
		}
	})
}

func modernDeleteItemDocument(t *testing.T, bucket string, allow, deny []string, conditionDocument string, anonymous bool) string {
	t.Helper()
	marshalActions := func(actions []string) string {
		encoded, err := json.Marshal(actions)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	principal := ""
	if anonymous {
		principal = `"Principal":"*",`
	}
	condition := ""
	if conditionDocument != "" {
		condition = `,"Condition":{` + conditionDocument + `}`
	}
	document := `{"Version":"2012-10-17","Statement":[`
	first := true
	appendStatements := func(effect string, actions []string) {
		for _, action := range actions {
			actionCondition := condition
			if action == "s3:GetObject" {
				actionCondition = ""
			}
			if !first {
				document += ","
			}
			first = false
			document += `{"Effect":"` + effect + `",` + principal + `"Action":` + marshalActions([]string{action}) + `,"Resource":["arn:aws:s3:::` + bucket + `/*"]` + actionCondition + `}`
		}
	}
	appendStatements("Allow", allow)
	appendStatements("Deny", deny)
	return document + `]}`
}

func modernWithListBucket(document, bucket string, anonymous bool) string {
	principal := ""
	if anonymous {
		principal = `"Principal":"*",`
	}
	return strings.TrimSuffix(document, `]}`) + `,{"Effect":"Allow",` + principal + `"Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::` + bucket + `"]}]}`
}

func TestGetObjectAttributesModernActions(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		const version = "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb"
		tests := []struct {
			name, versionID string
			allow, deny     []string
			condition       string
			want            APIErrorCode
		}{
			{name: "current-both", allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}},
			{name: "current-missing-attributes", allow: []string{"s3:GetObject"}, want: ErrAccessDenied},
			{name: "current-missing-read", allow: []string{"s3:GetObjectAttributes"}, want: ErrAccessDenied},
			{name: "current-version-actions-do-not-substitute", allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, want: ErrAccessDenied},
			{name: "uuid-both", versionID: version, allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}},
			{name: "uuid-missing-attributes", versionID: version, allow: []string{"s3:GetObjectVersion"}, want: ErrAccessDenied},
			{name: "uuid-current-actions-rejected", versionID: version, allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, want: ErrAccessDenied},
			{name: "uuid-mixed-read-rejected", versionID: version, allow: []string{"s3:GetObject", "s3:GetObjectVersionAttributes"}, want: ErrAccessDenied},
			{name: "null-both", versionID: "null", allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}},
			{name: "null-missing-version-attributes", versionID: "null", allow: []string{"s3:GetObjectVersion", "s3:GetObjectAttributes"}, want: ErrAccessDenied},
			{name: "null-version-condition", versionID: "null", allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, condition: `"StringEquals":{"s3:versionid":"null"}`},
			{name: "uuid-null-condition-denied", versionID: version, allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, condition: `"StringEquals":{"s3:versionid":"null"}`, want: ErrAccessDenied},
			{name: "explicit-current-attributes-deny", allow: []string{"s3:GetObject", "s3:GetObjectAttributes"}, deny: []string{"s3:GetObjectAttributes"}, want: ErrAccessDenied},
			{name: "explicit-version-attributes-deny", versionID: "null", allow: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, deny: []string{"s3:GetObjectVersionAttributes"}, want: ErrAccessDenied},
		}
		for _, anonymous := range []bool{false, true} {
			for index, test := range tests {
				name := fmt.Sprintf("%s/iam/%s", backend, test.name)
				if anonymous {
					name = fmt.Sprintf("%s/anonymous/%s", backend, test.name)
				}
				t.Run(name, func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, test.allow, test.deny, test.condition, anonymous)
					target := "http://openstor.test/" + bucket + "/key?attributes="
					if test.versionID != "" {
						target += "&versionId=" + test.versionID
					}
					var r *http.Request
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						r = httptest.NewRequest(http.MethodGet, target, nil)
					} else {
						user := consoleReviewUser(t, obj, fmt.Sprintf("modern-attrs-%s-%d-%t", backend, index, anonymous), document)
						r = conditionalMatchRequest(t, "v4", http.MethodGet, target, "", user, nil)
					}
					if got := api.checkObjectAttributesAuthType(context.Background(), r, bucket, "key", "", nil); got != test.want {
						t.Fatalf("authorization = %v, want %v", got, test.want)
					}
				})
			}
		}
	}, nil)
}

func TestGetObjectAttributesModernActionsMissingKey(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		lookupErr := error(types.ObjectNotFound{Bucket: bucket, Object: "missing"})
		for _, anonymous := range []bool{false, true} {
			for _, test := range []struct {
				name, versionID string
				listBucket      bool
				want            APIErrorCode
			}{
				{name: "without-list", want: ErrAccessDenied},
				{name: "with-list", listBucket: true, want: ErrNoSuchKey},
				{name: "null-with-list", versionID: "null", listBucket: true, want: ErrNoSuchKey},
			} {
				t.Run(fmt.Sprintf("%s/anonymous-%t/%s", backend, anonymous, test.name), func(t *testing.T) {
					actions := []string{"s3:GetObject", "s3:GetObjectAttributes"}
					if test.versionID != "" {
						actions = []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}
					}
					document := modernDeleteItemDocument(t, bucket, actions, nil, "", anonymous)
					if test.listBucket {
						document = modernWithListBucket(document, bucket, anonymous)
					}
					target := "http://openstor.test/" + bucket + "/missing?attributes="
					if test.versionID != "" {
						target += "&versionId=" + test.versionID
					}
					var r *http.Request
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						r = httptest.NewRequest(http.MethodGet, target, nil)
					} else {
						user := consoleReviewUser(t, obj, fmt.Sprintf("modern-attrs-missing-%s-%t-%s", backend, anonymous, test.name), document)
						r = conditionalMatchRequest(t, "v4", http.MethodGet, target, "", user, nil)
					}
					if got := api.checkObjectAttributesAuthType(context.Background(), r, bucket, "missing", "", lookupErr); got != test.want {
						t.Fatalf("missing-key authorization = %v, want %v", got, test.want)
					}
				})
			}
		}
	}, nil)
}

func TestGetPartModernActionsResolvedVersionCondition(t *testing.T) {
	api := currentHandler()
	r := httptest.NewRequest(http.MethodGet, "http://openstor.test/bucket/key?part=&partNumber=1&uploadId=upload&versionId=outer", nil)
	resolved := api.withGetPartVersion(r, "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb", true)
	values := getConditionValues(resolved, "", "user", nil)
	if got := values[condition.S3VersionID.Name()]; len(got) != 1 || got[0] != "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb" {
		t.Fatalf("resolved versionid = %q", got)
	}
	if r.Header.Get("X-Amz-Version-Id") != "" || resolved.Header.Get("X-Amz-Version-Id") != "" {
		t.Fatal("authorization injected a client-visible version header")
	}
}

func TestGetPartModernActions(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		const version = "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb"
		tests := []struct {
			name, resolvedVersionID, queryVersion string
			versionedUpload, inProgress           bool
			allow, deny                           []string
			condition                             string
			want                                  APIErrorCode
		}{
			{name: "completed-current", allow: []string{"s3:GetObject"}},
			{name: "completed-current-incomplete-does-not-substitute", allow: []string{"s3:GetIncompleteUpload"}, want: ErrAccessDenied},
			{name: "completed-version", resolvedVersionID: version, versionedUpload: true, allow: []string{"s3:GetObjectVersion"}},
			{name: "completed-version-current-denied", resolvedVersionID: version, versionedUpload: true, allow: []string{"s3:GetObject"}, want: ErrAccessDenied},
			{name: "completed-null", resolvedVersionID: "null", versionedUpload: true, allow: []string{"s3:GetObjectVersion"}},
			{name: "progress-current-missing-incomplete", inProgress: true, allow: []string{"s3:GetObject"}, want: ErrAccessDenied},
			{name: "progress-current-missing-read", inProgress: true, allow: []string{"s3:GetIncompleteUpload"}, want: ErrAccessDenied},
			{name: "progress-current-both", inProgress: true, allow: []string{"s3:GetObject", "s3:GetIncompleteUpload"}},
			{name: "progress-version-missing-incomplete", resolvedVersionID: version, versionedUpload: true, inProgress: true, allow: []string{"s3:GetObjectVersion"}, want: ErrAccessDenied},
			{name: "progress-version-wrong-read", resolvedVersionID: version, versionedUpload: true, inProgress: true, allow: []string{"s3:GetObject", "s3:GetIncompleteUpload"}, want: ErrAccessDenied},
			{name: "progress-version-both", resolvedVersionID: version, versionedUpload: true, inProgress: true, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}},
			{name: "progress-null-both", resolvedVersionID: "null", versionedUpload: true, inProgress: true, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, condition: `"StringEquals":{"s3:versionid":"null"}`},
			{name: "progress-version-condition-denied", resolvedVersionID: version, versionedUpload: true, inProgress: true, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, condition: `"StringEquals":{"s3:versionid":"null"}`, want: ErrAccessDenied},
			{name: "explicit-incomplete-deny", resolvedVersionID: version, versionedUpload: true, inProgress: true, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, deny: []string{"s3:GetIncompleteUpload"}, want: ErrAccessDenied},
			{name: "explicit-version-read-deny", resolvedVersionID: version, versionedUpload: true, inProgress: true, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, deny: []string{"s3:GetObjectVersion"}, want: ErrAccessDenied},
			{name: "request-selected-null", resolvedVersionID: "null", queryVersion: "null", inProgress: true, allow: []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}},
			{name: "request-selected-null-current-rejected", resolvedVersionID: "null", queryVersion: "null", inProgress: true, allow: []string{"s3:GetObject", "s3:GetIncompleteUpload"}, want: ErrAccessDenied},
		}
		for _, anonymous := range []bool{false, true} {
			for index, test := range tests {
				t.Run(fmt.Sprintf("%s/anonymous-%t/%s", backend, anonymous, test.name), func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, test.allow, test.deny, test.condition, anonymous)
					target := "http://openstor.test/" + bucket + "/key?part=&partNumber=1&uploadId=upload"
					if test.queryVersion != "" {
						target += "&versionId=" + test.queryVersion
					}
					var r *http.Request
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						r = httptest.NewRequest(http.MethodGet, target, nil)
					} else {
						user := consoleReviewUser(t, obj, fmt.Sprintf("modern-getpart-%s-%d-%t", backend, index, anonymous), document)
						r = conditionalMatchRequest(t, "v4", http.MethodGet, target, "", user, nil)
					}
					if got := api.checkGetPartAuthType(context.Background(), r, bucket, "key", test.resolvedVersionID, test.versionedUpload, test.inProgress, "", nil); got != test.want {
						t.Fatalf("authorization = %v, want %v", got, test.want)
					}
				})
			}
		}

		for _, anonymous := range []bool{false, true} {
			for _, listBucket := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/missing/anonymous-%t/list-%t", backend, anonymous, listBucket), func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, []string{"s3:GetObjectVersion", "s3:GetIncompleteUpload"}, nil, "", anonymous)
					if listBucket {
						document = modernWithListBucket(document, bucket, anonymous)
					}
					target := "http://openstor.test/" + bucket + "/missing?part=&partNumber=1&uploadId=upload"
					var r *http.Request
					if anonymous {
						if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
							t.Fatal(err)
						}
						r = httptest.NewRequest(http.MethodGet, target, nil)
					} else {
						user := consoleReviewUser(t, obj, fmt.Sprintf("modern-getpart-missing-%s-%t-%t", backend, anonymous, listBucket), document)
						r = conditionalMatchRequest(t, "v4", http.MethodGet, target, "", user, nil)
					}
					want := ErrAccessDenied
					if listBucket {
						want = ErrNoSuchKey
					}
					lookupErr := error(types.ObjectNotFound{Bucket: bucket, Object: "missing"})
					if got := api.checkGetPartAuthType(context.Background(), r, bucket, "missing", version, true, true, "", lookupErr); got != want {
						t.Fatalf("missing-key authorization = %v, want %v", got, want)
					}
				})
			}
		}
	}, nil)
}

func TestModernConditionDeleteObjectItemOverrides(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://openstor.test/bucket?delete=&versionId=outer", nil)
	r.Header.Set("If-Match", "outer")
	r.Header.Set("If-None-Match", "outer-none")
	for _, test := range []struct {
		name, versionID, etag string
		wantVersion           string
		wantETag              []string
	}{
		{name: "first-item", etag: "one", wantETag: []string{"one"}},
		{name: "second-item", etag: "two", wantETag: []string{"two"}},
		{name: "current-item-suppresses-outer-values"},
		{name: "null-version", versionID: "null", wantVersion: "null"},
		{name: "uuid-version", versionID: "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb", wantVersion: "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb"},
	} {
		t.Run(test.name, func(t *testing.T) {
			item := withDeleteObjectConditions(r, test.versionID, test.etag)
			values := getConditionValues(item, "", "user", nil)
			if got := values[condition.S3IfMatch.Name()]; !reflect.DeepEqual(got, test.wantETag) {
				t.Fatalf("if-match = %q, want %q", got, test.wantETag)
			}
			if got := values[condition.S3IfNoneMatch.Name()]; got != nil {
				t.Fatalf("batch item inherited If-None-Match: %q", got)
			}
			if got := values[condition.S3VersionID.Name()]; len(got) != 1 || got[0] != test.wantVersion {
				t.Fatalf("versionid = %q, want [%q]", got, test.wantVersion)
			}
		})
	}
}

func TestModernActionsDeleteObjectItemAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		const version = "7d6c3a3d-0c1f-4db4-b594-42d2c84d20bb"
		tests := []struct {
			name, versionID, etag string
			allow, deny           []string
			condition             string
			want                  APIErrorCode
		}{
			{name: "strong-allowed", etag: "one", allow: []string{"s3:GetObject", "s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`},
			{name: "strong-item-value-is-authoritative", etag: "two", allow: []string{"s3:GetObject", "s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`, want: ErrAccessDenied},
			{name: "strong-requires-get", etag: "one", allow: []string{"s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`, want: ErrAccessDenied},
			{name: "strong-requires-delete", etag: "one", allow: []string{"s3:GetObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`, want: ErrAccessDenied},
			{name: "wildcard-requires-only-delete", etag: "*", allow: []string{"s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"*"}`},
			{name: "wildcard-does-not-satisfy-strong-policy", etag: "*", allow: []string{"s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`, want: ErrAccessDenied},
			{name: "explicit-get-deny", etag: "one", allow: []string{"s3:GetObject", "s3:DeleteObject"}, deny: []string{"s3:GetObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`, want: ErrAccessDenied},
			{name: "uuid-rejects-delete-only", versionID: version, allow: []string{"s3:DeleteObject"}, want: ErrAccessDenied},
			{name: "uuid-allows-version-delete", versionID: version, allow: []string{"s3:DeleteObjectVersion"}},
			{name: "uuid-version-condition", versionID: version, allow: []string{"s3:DeleteObjectVersion"}, condition: `"StringEquals":{"s3:versionid":"null"}`, want: ErrAccessDenied},
			{name: "null-rejects-delete-only", versionID: "null", allow: []string{"s3:DeleteObject"}, want: ErrAccessDenied},
			{name: "null-allows-version-delete", versionID: "null", allow: []string{"s3:DeleteObjectVersion"}, condition: `"StringEquals":{"s3:versionid":"null"}`},
			{name: "explicit-version-etag-rejected", versionID: "null", etag: "one", allow: []string{"s3:GetObject", "s3:DeleteObject", "s3:DeleteObjectVersion"}, want: ErrInvalidRequest},
			{name: "explicit-version-deny", versionID: version, allow: []string{"s3:DeleteObject", "s3:DeleteObjectVersion"}, deny: []string{"s3:DeleteObjectVersion"}, want: ErrAccessDenied},
		}
		for index, test := range tests {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				document := modernDeleteItemDocument(t, bucket, test.allow, test.deny, test.condition, false)
				user := consoleReviewUser(t, obj, fmt.Sprintf("modern-item-%s-%d", backend, index), document)
				target := "http://openstor.test/" + bucket + "?delete=&versionId=outer"
				r := conditionalMatchRequest(t, "v4", http.MethodPost, target, "", user, http.Header{"If-Match": {"outer"}, "If-None-Match": {"outer-none"}})
				if got := api.checkDeleteObjectItemAuthType(context.Background(), r, bucket, "key", test.versionID, test.etag, ""); got != test.want {
					t.Fatalf("authorization = %v, want %v", got, test.want)
				}
			})
		}

		t.Run(backend+"/anonymous-bucket-policy", func(t *testing.T) {
			for _, test := range []struct {
				name, etag  string
				allow, deny []string
				condition   string
				want        APIErrorCode
			}{
				{name: "strong-allowed", etag: "one", allow: []string{"s3:GetObject", "s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`},
				{name: "wrong-item-denied", etag: "two", allow: []string{"s3:GetObject", "s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"one"}`, want: ErrAccessDenied},
				{name: "wildcard-delete-only", etag: "*", allow: []string{"s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"*"}`},
				{name: "explicit-delete-deny", etag: "*", allow: []string{"s3:DeleteObject"}, deny: []string{"s3:DeleteObject"}, condition: `"StringEquals":{"s3:if-match":"*"}`, want: ErrAccessDenied},
			} {
				t.Run(test.name, func(t *testing.T) {
					document := modernDeleteItemDocument(t, bucket, test.allow, test.deny, test.condition, true)
					if err := globalBucketMetadataSys.Update(bucket, bucketPolicyConfig, []byte(document)); err != nil {
						t.Fatal(err)
					}
					r := httptest.NewRequest(http.MethodPost, "http://openstor.test/"+bucket+"?delete=", nil)
					if got := api.checkDeleteObjectItemAuthType(context.Background(), r, bucket, "key", "", test.etag, ""); got != test.want {
						t.Fatalf("anonymous authorization = %v, want %v", got, test.want)
					}
				})
			}
		})
	}, nil)
}

func TestModernActionsDeleteVersionAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		for _, setup := range []struct {
			name, bucket, versioning string
			opts                     types.ObjectOptions
		}{
			{name: "uuid", bucket: "modern-delete-version", opts: types.ObjectOptions{Versioned: true}},
			{name: "null", bucket: "modern-delete-null", versioning: `<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`, opts: types.ObjectOptions{VersionSuspended: true}},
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
				want           int
			}{
				{name: "delete-only-denied", document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`, want: http.StatusForbidden},
				{name: "version-delete-allowed", document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`, want: http.StatusNoContent},
				{name: "explicit-version-deny", document: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]},{"Effect":"Deny","Action":["s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` + setup.bucket + `/*"]}]}`, want: http.StatusForbidden},
			} {
				t.Run(setup.name+"/"+test.name, func(t *testing.T) {
					key := setup.name + "-" + test.name
					stored, err := obj.PutObject(ctx, setup.bucket, key, ifMatchBackendReader(t, "preserve denied purge"), setup.opts)
					if err != nil {
						t.Fatal(err)
					}
					versionID := stored.VersionID
					if setup.name == "null" {
						versionID = types.NullVersionID
					}
					user := consoleReviewUser(t, obj, key, test.document)
					request := conditionalMatchRequest(t, "v4", http.MethodDelete, "http://openstor.test/"+setup.bucket+"/"+key+"?versionId="+versionID, "", user, nil)
					response := httptest.NewRecorder()
					router.ServeHTTP(response, request)
					if response.Code != test.want {
						t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body.String())
					}
					current, lookupErr := obj.GetObjectInfo(ctx, setup.bucket, key, types.ObjectOptions{VersionID: versionID})
					if test.want == http.StatusNoContent {
						if !types.IsErrVersionNotFound(lookupErr) && !types.IsErrObjectNotFound(lookupErr) {
							t.Fatalf("authorized purge left version behind: %+v, %v", current, lookupErr)
						}
					} else if lookupErr != nil || current.ETag != stored.ETag {
						t.Fatalf("denied purge mutated version: %+v, %v", current, lookupErr)
					}
				})
			}
		}
	}, nil)
}

func TestModernConditionInheritedEventHold(t *testing.T) {
	tests := []struct {
		name         string
		headers      http.Header
		state        string
		days         int
		wantState    []string
		wantDuration []string
	}{
		{name: "inherited-on", state: "ON", days: 365, wantState: []string{"ON"}, wantDuration: []string{"365"}},
		{name: "inherited-off", state: "OFF", wantState: []string{"OFF"}},
		{name: "unrelated-header-does-not-suppress", headers: http.Header{"X-Amz-Meta-Key": {"value"}}, state: "ON", days: 365, wantState: []string{"ON"}, wantDuration: []string{"365"}},
		{name: "explicit-event-suppresses-all-defaults", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"OFF"}}, state: "ON", days: 365, wantState: []string{"OFF"}},
		{name: "explicit-mode-suppresses-event-default", headers: http.Header{"X-Amz-Object-Lock-Mode": {"GOVERNANCE"}}, state: "ON", days: 365},
		{name: "explicit-date-suppresses-event-default", headers: http.Header{"X-Amz-Object-Lock-Retain-Until-Date": {"2030-01-01T00:00:00Z"}}, state: "ON", days: 365},
		{name: "explicit-legal-hold-suppresses-event-default", headers: http.Header{"X-Amz-Object-Lock-Legal-Hold": {"ON"}}, state: "ON", days: 365},
		{name: "explicit-duration-suppresses-inheritance", headers: http.Header{"X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}, state: "ON", days: 365},
		{name: "zero-inherited-duration", state: "ON"},
		{name: "off-with-inherited-duration", state: "OFF", days: 1},
		{name: "invalid-inherited-state", state: "on", days: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "http://openstor.test/bucket/key", nil)
			r.Header = test.headers.Clone()
			r = withInheritedEventHoldConditions(r, test.state, test.days)
			values := getConditionValues(r, "", "user", nil)
			if got := values[condition.S3ObjectLockEventHold.Name()]; !reflect.DeepEqual(got, test.wantState) {
				t.Fatalf("event-hold = %q, want %q", got, test.wantState)
			}
			if got := values[condition.S3ObjectLockEventHoldDurationDays.Name()]; !reflect.DeepEqual(got, test.wantDuration) {
				t.Fatalf("event-hold days = %q, want %q", got, test.wantDuration)
			}
		})
	}
}

func TestModernConditionEventHoldAuthorizationFailClosed(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		api := currentHandler()
		user := consoleReviewUser(t, obj, "modern-event-validation-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObjectRetention"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:object-lock-event-hold":"ON"},"NumericGreaterThan":{"s3:object-lock-event-hold-duration-days":0}}}]}`)
		tests := []struct {
			name    string
			headers http.Header
			want    APIErrorCode
		}{
			{name: "valid-year", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}}},
			{name: "valid-maximum-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"36500"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}}},
			{name: "too-many-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"36501"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}}, want: ErrInvalidRequest},
			{name: "valid-maximum-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"100"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}}},
			{name: "too-many-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"101"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}}, want: ErrInvalidRequest},
			{name: "integer-overflow", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"999999999999999999999999999999"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}}, want: ErrInvalidRequest},
			{name: "off-does-not-satisfy-on-policy", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"OFF"}}, want: ErrAccessDenied},
			{name: "zero-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"0"}}, want: ErrInvalidRequest},
			{name: "negative-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"-1"}}, want: ErrInvalidRequest},
			{name: "zero-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"0"}}, want: ErrInvalidRequest},
			{name: "conflicting-units", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"365"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}, want: ErrInvalidRequest},
			{name: "invalid-number", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1.5"}}, want: ErrInvalidRequest},
			{name: "on-without-duration", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}}, want: ErrInvalidRequest},
			{name: "on-without-mode", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"365"}}, want: ErrInvalidRequest},
			{name: "off-with-duration", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"OFF"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}}, want: ErrInvalidRequest},
			{name: "invalid-state", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"on"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}, want: ErrInvalidRequest},
		}
		for _, test := range tests {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				r := conditionalMatchRequest(t, "v4", http.MethodPut, "http://openstor.test/"+bucket+"/key", "", user, test.headers)
				if got := api.isPutActionAllowed(context.Background(), api.getRequestAuthType(r), bucket, "key", r, iampolicy.PutObjectRetentionAction); got != test.want {
					t.Fatalf("isPutActionAllowed = %v, want %v", got, test.want)
				}
				if got := api.isPutRetentionAllowed(bucket, "key", 365, time.Now().UTC().Add(365*24*time.Hour), objectlock.RetGovernance, "", false, r, user, false, nil); got != test.want {
					t.Fatalf("isPutRetentionAllowed = %v, want %v", got, test.want)
				}
			})
		}
	}, nil)
}

func TestModernActionsConditionalDeleteNoMutation(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		stored, err := obj.PutObject(ctx, bucket, "modern-conditional-preserve", ifMatchBackendReader(t, "preserve"), types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		allActions := objectLockSecurityUser(t, obj, "modern-conditional-all-"+backend, bucket, "s3:GetObject", "s3:DeleteObject", "s3:DeleteObjectVersion")
		deleteOnly := objectLockSecurityUser(t, obj, "modern-conditional-delete-"+backend, bucket, "s3:DeleteObject")
		for _, test := range []struct {
			name, target string
			user         auth.Credentials
			want         int
		}{
			{name: "explicit-version-rejected", target: "http://openstor.test/" + bucket + "/modern-conditional-preserve?versionId=null", user: allActions, want: http.StatusNotImplemented},
			{name: "strong-delete-requires-read", target: "http://openstor.test/" + bucket + "/modern-conditional-preserve", user: deleteOnly, want: http.StatusForbidden},
		} {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodDelete, test.target, "", test.user, http.Header{"If-Match": {stored.ETag}}))
				if response.Code != test.want {
					t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body.String())
				}
				conditionalMatchStored(t, obj, bucket, "modern-conditional-preserve", "preserve")
			})
		}
	}, nil)
}

func TestModernActionsWildcardWriteStillRequiresRead(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		if _, err := obj.PutObject(ctx, bucket, "modern-wildcard-write", ifMatchBackendReader(t, "old"), types.ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		putOnly := objectLockSecurityUser(t, obj, "modern-wildcard-put-"+backend, bucket, "s3:PutObject")
		both := objectLockSecurityUser(t, obj, "modern-wildcard-both-"+backend, bucket, "s3:GetObject", "s3:PutObject")
		target := "http://openstor.test/" + bucket + "/modern-wildcard-write"
		for _, test := range []struct {
			name, body, wantBody string
			user                 auth.Credentials
			want                 int
		}{
			{name: "put-only-denied", body: "forbidden", wantBody: "old", user: putOnly, want: http.StatusForbidden},
			{name: "read-and-write-allowed", body: "new", wantBody: "new", user: both, want: http.StatusOK},
		} {
			t.Run(backend+"/"+test.name, func(t *testing.T) {
				response := httptest.NewRecorder()
				router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodPut, target, test.body, test.user, http.Header{"If-Match": {"*"}}))
				if response.Code != test.want {
					t.Fatalf("status = %d, want %d: %s", response.Code, test.want, response.Body.String())
				}
				conditionalMatchStored(t, obj, bucket, "modern-wildcard-write", test.wantBody)
			})
		}
	}, nil)
}

func TestModernConditionEventHoldDuration(t *testing.T) {
	tests := []struct {
		name        string
		headers     http.Header
		wantState   []string
		wantDays    []string
		noMode      bool
		invalidMode bool
	}{
		{name: "days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"2"}}, wantState: []string{"ON"}, wantDays: []string{"2"}},
		{name: "maximum-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"36500"}}, wantState: []string{"ON"}, wantDays: []string{"36500"}},
		{name: "too-many-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"36501"}}},
		{name: "one-year-is-365-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}, wantState: []string{"ON"}, wantDays: []string{"365"}},
		{name: "two-years-are-730-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"2"}}, wantState: []string{"ON"}, wantDays: []string{"730"}},
		{name: "maximum-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"100"}}, wantState: []string{"ON"}, wantDays: []string{"36500"}},
		{name: "too-many-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"101"}}},
		{name: "integer-overflow", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"999999999999999999999999999999"}}},
		{name: "off-without-duration", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"OFF"}}, wantState: []string{"OFF"}},
		{name: "zero-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"0"}}},
		{name: "zero-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"0"}}},
		{name: "negative-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"-1"}}},
		{name: "fractional-years", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1.5"}}},
		{name: "conflicting-units", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"365"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}},
		{name: "duplicate-days", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1", "2"}}},
		{name: "on-without-duration", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}}},
		{name: "on-without-mode", noMode: true, headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}}},
		{name: "on-with-invalid-mode", invalidMode: true, headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"ON"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}}},
		{name: "off-with-duration", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"OFF"}, "X-Amz-Object-Lock-Event-Hold-Duration-Days": {"1"}}},
		{name: "duration-without-state", headers: http.Header{"X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}},
		{name: "invalid-state", headers: http.Header{"X-Amz-Object-Lock-Event-Hold": {"on"}, "X-Amz-Object-Lock-Event-Hold-Duration-Years": {"1"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "http://openstor.test/bucket/key", nil)
			r.Header = test.headers.Clone()
			if r.Header.Get(amzObjectLockEventHold) == "ON" && !test.noMode {
				r.Header.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
				if test.invalidMode {
					r.Header.Set(xhttp.AmzObjectLockMode, "INVALID")
				}
			}
			r.Header.Set("Object-Lock-Event-Hold", "ON")
			r.Header.Set("Object-Lock-Event-Hold-Duration-Days", "365")
			values := getConditionValues(r, "", "user", nil)
			if got := values[condition.S3ObjectLockEventHold.Name()]; !reflect.DeepEqual(got, test.wantState) {
				t.Fatalf("event-hold = %q, want %q (all values: %#v)", got, test.wantState, values)
			}
			if got := values[condition.S3ObjectLockEventHoldDurationDays.Name()]; !reflect.DeepEqual(got, test.wantDays) {
				t.Fatalf("event-hold days = %q, want %q (all values: %#v)", got, test.wantDays, values)
			}

			state, err := condition.NewStringEqualsFunc(condition.S3ObjectLockEventHold, "ON")
			if err != nil {
				t.Fatal(err)
			}
			days, err := condition.NewNumericGreaterThanFunc(condition.S3ObjectLockEventHoldDurationDays, 0)
			if err != nil {
				t.Fatal(err)
			}
			allowed := policyeval.Evaluate(condition.NewFunctions(state, days), values)
			wantAllowed := len(test.wantState) == 1 && test.wantState[0] == "ON" && len(test.wantDays) == 1
			if allowed != wantAllowed {
				t.Fatalf("positive event-hold policy allowed = %v, want %v", allowed, wantAllowed)
			}
		})
	}
}
