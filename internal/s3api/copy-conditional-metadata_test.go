// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/crc32"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func copyTestRequest(t *testing.T, router http.Handler, credentials auth.Credentials, target string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	request, err := newTestSignedRequestV4(http.MethodPut, target, 0, nil, credentials.AccessKey, credentials.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func requireCopyObjectMetadata(t *testing.T, obj types.ObjectLayer, bucket, key string) types.ObjectInfo {
	t.Helper()
	info, err := obj.GetObjectInfo(context.Background(), bucket, key, types.ObjectOptions{})
	if err != nil {
		t.Fatalf("GetObjectInfo(%s/%s): %v", bucket, key, err)
	}
	return info
}

func TestCopyConditionalDestinationMatch(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		put := func(key, payload string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, payload), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		put("source", "source bytes")
		dest := put("destination", "old destination")
		target := "/" + bucket + "/destination"
		copyHeaders := func(conditionName, conditionValue string, extra map[string]string) map[string]string {
			headers := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/source"}
			if conditionName != "" {
				headers[conditionName] = conditionValue
			}
			for key, value := range extra {
				headers[key] = value
			}
			return headers
		}

		t.Run(backend+"/strong-match-and-stale", func(t *testing.T) {
			response := copyTestRequest(t, router, credentials, target, copyHeaders(xhttp.IfMatch, `"`+dest.ETag+`"`, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("matching destination If-Match = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")

			response = copyTestRequest(t, router, credentials, target, copyHeaders(xhttp.IfMatch, `"stale"`, nil))
			if response.Code != http.StatusPreconditionFailed {
				t.Fatalf("stale destination If-Match = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")
		})

		t.Run(backend+"/wildcard-match-and-missing", func(t *testing.T) {
			response := copyTestRequest(t, router, credentials, target, copyHeaders(xhttp.IfMatch, "*", nil))
			if response.Code != http.StatusOK {
				t.Fatalf("wildcard destination If-Match = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")

			missing := "/" + bucket + "/conditional-copy-missing"
			response = copyTestRequest(t, router, credentials, missing, copyHeaders(xhttp.IfMatch, "*", nil))
			if response.Code != http.StatusNotFound {
				t.Fatalf("wildcard destination If-Match on missing = %d: %s", response.Code, response.Body.String())
			}
			if _, err := obj.GetObjectInfo(ctx, bucket, "conditional-copy-missing", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
				t.Fatalf("missing conditional copy committed target: %v", err)
			}
		})

		t.Run(backend+"/invalid-and-unsupported", func(t *testing.T) {
			current := requireCopyObjectMetadata(t, obj, bucket, "destination")
			cases := []struct {
				name    string
				headers http.Header
				target  string
				want    int
			}{
				{name: "weak", headers: http.Header{xhttp.IfMatch: {`W/"` + current.ETag + `"`}}, target: target, want: http.StatusNotImplemented},
				{name: "list", headers: http.Header{xhttp.IfMatch: {`"` + current.ETag + `", "other"`}}, target: target, want: http.StatusNotImplemented},
				{name: "duplicate", headers: http.Header{xhttp.IfMatch: {current.ETag, current.ETag}}, target: target, want: http.StatusBadRequest},
				{name: "combined", headers: http.Header{xhttp.IfMatch: {current.ETag}, xhttp.IfNoneMatch: {"*"}}, target: target, want: http.StatusBadRequest},
				{name: "if-none-match-strong", headers: http.Header{xhttp.IfNoneMatch: {current.ETag}}, target: target, want: http.StatusNotImplemented},
				{name: "explicit-version", headers: http.Header{xhttp.IfMatch: {current.ETag}}, target: target + "?versionId=", want: http.StatusNotImplemented},
				{name: "replication", headers: http.Header{xhttp.IfMatch: {current.ETag}, xhttp.AmzBucketReplicationStatus: {replication.Replica.String()}}, target: target, want: http.StatusNotImplemented},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					headers := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/source"}
					for name, values := range tc.headers {
						if len(values) == 1 {
							headers[name] = values[0]
						}
					}
					request, err := newTestSignedRequestV4(http.MethodPut, tc.target, 0, nil, credentials.AccessKey, credentials.SecretKey, headers)
					if err != nil {
						t.Fatal(err)
					}
					for name, values := range tc.headers {
						request.Header.Del(name)
						for _, value := range values {
							request.Header.Add(name, value)
						}
					}
					if tc.name == "explicit-version" {
						// Empty query versionId still selects a version, but if it was not
						// signed the request can fail authorization first. Signing includes
						// the query value "null" and reaches condition validation.
						request.URL.RawQuery = "versionId=null"
					}
					if tc.name == "replication" || tc.name == "explicit-version" {
						// Re-sign so the unsupported combination reaches destination validation.
						if err := signRequestV4(request, credentials.AccessKey, credentials.SecretKey); err != nil {
							t.Fatal(err)
						}
					}
					if tc.name == "weak" || tc.name == "list" || tc.name == "if-none-match-strong" {
						// The parser/capability rejection is tested independently of signature
						// binding; keep the condition signed as in real requests.
						request.Header.Del(xhttp.IfMatch)
						request.Header.Del(xhttp.IfNoneMatch)
						for name, values := range tc.headers {
							for _, value := range values {
								request.Header.Add(name, value)
							}
						}
						if err := signRequestV4(request, credentials.AccessKey, credentials.SecretKey); err != nil {
							t.Fatal(err)
						}
					}
					response := httptest.NewRecorder()
					router.ServeHTTP(response, request)
					if response.Code != tc.want {
						t.Fatalf("status = %d, want %d: %s", response.Code, tc.want, response.Body.String())
					}
					ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")
				})
			}
		})

		t.Run(backend+"/anonymous-and-unsigned", func(t *testing.T) {
			current := requireCopyObjectMetadata(t, obj, bucket, "destination")
			request, err := newTestSignedRequestV4(http.MethodPut, target, 0, nil, credentials.AccessKey, credentials.SecretKey, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/source",
			})
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set(xhttp.IfMatch, current.ETag)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden {
				t.Fatalf("unsigned condition = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")

			anonymous, err := newTestRequest(http.MethodPut, target, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			anonymous.Header.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
			anonymous.Header.Set(xhttp.IfMatch, current.ETag)
			response = httptest.NewRecorder()
			router.ServeHTTP(response, anonymous)
			if response.Code != http.StatusForbidden {
				t.Fatalf("anonymous condition = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")
		})

		t.Run(backend+"/source-condition-remains-distinct", func(t *testing.T) {
			current := requireCopyObjectMetadata(t, obj, bucket, "destination")
			response := copyTestRequest(t, router, credentials, target, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/source",
				xhttp.IfMatch:              `"` + current.ETag + `"`,
				xhttp.AmzCopySourceIfMatch: `"wrong-source-etag"`,
			})
			if response.Code != http.StatusPreconditionFailed {
				t.Fatalf("stale source condition with matching destination = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")

			response = copyTestRequest(t, router, credentials, target, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/source",
				xhttp.IfMatch:              `"stale-destination"`,
				xhttp.AmzCopySourceIfMatch: `"` + requireCopyObjectMetadata(t, obj, bucket, "source").ETag + `"`,
			})
			if response.Code != http.StatusPreconditionFailed {
				t.Fatalf("matching source condition with stale destination = %d: %s", response.Code, response.Body.String())
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "source bytes")
		})
	}, nil)
}

func TestCopyConditionalDestinationStoredTags(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		put := func(key, body, tags string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: tags}})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		put("source", "source bytes", "environment=prod")
		destination := "destination-tags"
		original := put(destination, "old", "environment=prod")
		user := consoleReviewUser(t, obj, "conditional-copy-tags-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/source"]},{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":["arn:aws:s3:::`+bucket+`/destination-tags"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`)

		response := copyTestRequest(t, router, user, "/"+bucket+"/"+destination, map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/source", xhttp.IfMatch: `"` + original.ETag + `"`, xhttp.AmzObjectTagging: "environment=prod",
		})
		if response.Code != http.StatusOK {
			t.Fatalf("stored destination tag did not authorize=%d: %s", response.Code, response.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, destination, "source bytes")

		dev := put("destination-dev", "old-dev", "environment=dev")
		response = copyTestRequest(t, router, user, "/"+bucket+"/destination-dev", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/source", xhttp.IfMatch: `"` + dev.ETag + `"`, xhttp.AmzObjectTagging: "environment=prod",
		})
		if response.Code != http.StatusForbidden {
			t.Fatalf("forged request/destination tag authorized=%d: %s", response.Code, response.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, "destination-dev", "old-dev")
	}, nil)
}

func TestCopyConditionalDestinationRequestTagAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		put := func(key, body, tags string) types.ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(ctx, bucket, key, ifMatchBackendReader(t, body), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: tags}})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		user := consoleReviewUser(t, obj, "conditional-copy-request-tags-"+backend, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"]},{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::`+bucket+`/request-tag-*"],"Condition":{"StringEquals":{"s3:RequestObjectTag/environment":"prod"}}}]}`)

		put("tag-source", "source tags prod", "environment=prod")
		old := put("request-tag-allow", "old allow", "environment=dev")
		response := copyTestRequest(t, router, user, "/"+bucket+"/request-tag-allow", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/tag-source", xhttp.IfMatch: `"` + old.ETag + `"`,
		})
		if response.Code != http.StatusOK {
			t.Fatalf("effective COPY source tag did not authorize If-Match copy: %d %s", response.Code, response.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, "request-tag-allow", "source tags prod")
		if stored := requireCopyObjectMetadata(t, obj, bucket, "request-tag-allow"); stored.UserTags != "environment=prod" {
			t.Fatalf("copy destination tags = %q, want source tags", stored.UserTags)
		}

		put("tag-source-dev", "source tags dev", "environment=dev")
		old = put("request-tag-deny", "old deny", "environment=prod")
		response = copyTestRequest(t, router, user, "/"+bucket+"/request-tag-deny", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/tag-source-dev", xhttp.IfMatch: `"` + old.ETag + `"`, xhttp.AmzObjectTagging: "environment=prod",
		})
		if response.Code != http.StatusForbidden {
			t.Fatalf("forged request tag authorized If-Match COPY copy: %d %s", response.Code, response.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, "request-tag-deny", "old deny")
		if current := requireCopyObjectMetadata(t, obj, bucket, "request-tag-deny"); current.ETag != old.ETag || current.UserTags != "environment=prod" {
			t.Fatalf("denied If-Match copy mutated destination: %+v", current)
		}

		response = copyTestRequest(t, router, user, "/"+bucket+"/request-tag-allow", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/tag-source-dev", xhttp.IfMatch: `"` + requireCopyObjectMetadata(t, obj, bucket, "request-tag-allow").ETag + `"`, xhttp.AmzObjectTagging: "environment=dev",
		})
		if response.Code != http.StatusForbidden {
			t.Fatalf("effective COPY source tag authorized forged REPLACE header: %d %s", response.Code, response.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, "request-tag-allow", "source tags prod")

		response = copyTestRequest(t, router, user, "/"+bucket+"/request-tag-allow", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/tag-source-dev", xhttp.IfMatch: `"` + requireCopyObjectMetadata(t, obj, bucket, "request-tag-allow").ETag + `"`, xhttp.AmzTagDirective: "REPLACE", xhttp.AmzObjectTagging: "environment=prod",
		})
		if response.Code != http.StatusOK {
			t.Fatalf("REPLACE destination tags did not authorize If-Match copy: %d %s", response.Code, response.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, "request-tag-allow", "source tags dev")
	}, nil)
}

func TestCopyConditionalAuthorizationHoldsDestinationLock(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, _ TestErrHandler) {
		t.Run(instance, func(t *testing.T) {
			ctx := context.Background()
			const bucket = "conditional-copy-lock"
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			source, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "copy body"), types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			old, err := obj.PutObject(ctx, bucket, "destination", ifMatchBackendReader(t, "old destination"), types.ObjectOptions{
				UserDefined: map[string]string{xhttp.AmzObjectTagging: "environment=prod"},
			})
			if err != nil {
				t.Fatal(err)
			}
			copyInfo := source.Clone()
			copyInfo.PutObjReader = ifMatchBackendReader(t, "copy body")
			checked, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			copyDone := make(chan error, 1)
			go func() {
				_, err := obj.CopyObject(ctx, bucket, "source", bucket, "destination", copyInfo, types.ObjectOptions{}, types.ObjectOptions{
					IfMatch: &types.ObjectIfMatchCondition{ETag: old.ETag, Authorize: func(current types.ObjectInfo) error {
						if current.UserTags != "environment=prod" {
							return errAuthentication
						}
						close(checked)
						<-release
						return nil
					}},
				})
				copyDone <- err
			}()
			select {
			case <-checked:
			case err := <-copyDone:
				t.Fatalf("copy did not reach locked condition: %v", err)
			case <-time.After(10 * time.Second):
				t.Fatal("copy did not reach locked condition")
			}
			mutationDone := make(chan error, 1)
			go func() {
				_, err := obj.PutObjectTags(ctx, bucket, "destination", "environment=dev", types.ObjectOptions{})
				mutationDone <- err
			}()
			var escaped bool
			select {
			case err := <-mutationDone:
				escaped = true
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(100 * time.Millisecond):
			}
			unblock()
			if err := <-copyDone; err != nil {
				t.Fatalf("conditional copy: %v", err)
			}
			if !escaped {
				if err := <-mutationDone; err != nil {
					t.Fatal(err)
				}
			}
			if escaped {
				t.Fatal("destination tag mutation escaped copy condition lock")
			}
			ifMatchBackendContents(t, obj, bucket, "destination", "copy body")
		})
	})
}

func TestCopyConditionalXLSetAndPoolPropagation(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, _ TestErrHandler) {
		if instance != ErasureTestStr {
			return
		}
		pools, ok := obj.(*xl.ErasureServerPools)
		if !ok || len(pools.ServerPools) == 0 {
			t.Fatalf("unexpected XL object layer %T", obj)
		}
		sets := pools.ServerPools[0]
		t.Run("pool", func(t *testing.T) {
			testCopyIfMatchPropagation(t, pools)
		})
		t.Run("set", func(t *testing.T) {
			testCopyIfMatchPropagation(t, sets)
		})
	})
}

type copyPropagationLayer interface {
	MakeBucketWithLocation(context.Context, string, types.BucketOptions) error
	PutObject(context.Context, string, string, *types.PutObjReader, types.ObjectOptions) (types.ObjectInfo, error)
	CopyObject(context.Context, string, string, string, string, types.ObjectInfo, types.ObjectOptions, types.ObjectOptions) (types.ObjectInfo, error)
	GetObjectNInfo(context.Context, string, string, *types.HTTPRangeSpec, http.Header, types.LockType, types.ObjectOptions) (*types.GetObjectReader, error)
}

func testCopyIfMatchPropagation(t *testing.T, obj copyPropagationLayer) {
	t.Helper()
	ctx := context.Background()
	bucket := "conditional-copy-xl"
	if strings.Contains(t.Name(), "set") {
		bucket = "conditional-copy-set"
	}
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	source, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "source bytes"), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	target, err := obj.PutObject(ctx, bucket, "target", ifMatchBackendReader(t, "old target"), types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	copyTo := func(key, body string, opts types.ObjectOptions) error {
		info := source.Clone()
		info.PutObjReader = ifMatchBackendReader(t, body)
		_, err := obj.CopyObject(ctx, bucket, "source", bucket, key, info, types.ObjectOptions{}, opts)
		return err
	}
	if err := copyTo("target", "source bytes", types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: "stale"}}); !types.IsErrPreconditionFailed(err) {
		t.Fatalf("stale XL copy IfMatch: %v", err)
	}
	copyIfMatchContents(t, obj, bucket, "target", "old target")
	if err := copyTo("target", "source bytes", types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: target.ETag}}); err != nil {
		t.Fatalf("matching XL copy IfMatch: %v", err)
	}
	copyIfMatchContents(t, obj, bucket, "target", "source bytes")

	// Metadata-only self-copy must also recheck the destination condition.
	self := source.Clone()
	self.MetadataOnly = true
	self.UserDefined = map[string]string{"x-amz-meta-copy": "replaced"}
	if _, err := obj.CopyObject(ctx, bucket, "source", bucket, "source", self, types.ObjectOptions{}, types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: "stale"}}); !types.IsErrPreconditionFailed(err) {
		t.Fatalf("stale metadata XL copy IfMatch: %v", err)
	}
	self = source.Clone()
	self.MetadataOnly = true
	self.UserDefined = map[string]string{"x-amz-meta-copy": "replaced"}
	if _, err := obj.CopyObject(ctx, bucket, "source", bucket, "source", self, types.ObjectOptions{}, types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: source.ETag}}); err != nil {
		t.Fatalf("matching metadata XL copy IfMatch: %v", err)
	}
}

func TestCopyConditionalVersionSuspended(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return
		}
		ctx := context.Background()
		if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(`<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`)); err != nil {
			t.Fatal(err)
		}
		if _, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "source bytes"), types.ObjectOptions{VersionSuspended: true}); err != nil {
			t.Fatal(err)
		}
		old, err := obj.PutObject(ctx, bucket, "target", ifMatchBackendReader(t, "old null"), types.ObjectOptions{VersionSuspended: true})
		if err != nil {
			t.Fatal(err)
		}
		response := copyTestRequest(t, router, credentials, "/"+bucket+"/target", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/source", xhttp.IfMatch: `"` + old.ETag + `"`,
		})
		if response.Code != http.StatusOK {
			t.Fatalf("suspended conditional copy = %d: %s", response.Code, response.Body.String())
		}
		current, err := obj.GetObjectInfo(ctx, bucket, "target", types.ObjectOptions{VersionSuspended: true})
		if err != nil {
			t.Fatal(err)
		}
		if current.VersionID != "" && current.VersionID != types.NullVersionID {
			t.Fatalf("suspended conditional copy created non-null version %q", current.VersionID)
		}
		ifMatchBackendContents(t, obj, bucket, "target", "source bytes")
		stale := copyTestRequest(t, router, credentials, "/"+bucket+"/target", map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/source", xhttp.IfMatch: `"` + old.ETag + `"`,
		})
		if stale.Code != http.StatusPreconditionFailed {
			t.Fatalf("stale suspended conditional copy = %d: %s", stale.Code, stale.Body.String())
		}
		ifMatchBackendContents(t, obj, bucket, "target", "source bytes")
	}, nil)
}

func TestCopyChecksumSelectionAndAlgorithmChange(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		payload := []byte("copy checksum selection payload")
		digest := sha256.Sum256(payload)
		source := "checksum-source"
		request := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, source), payload, credentials, map[string]string{
			amzChecksumAlgorithm: "SHA256", checksum.SHA256.Header(): base64.StdEncoding.EncodeToString(digest[:]),
		})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("source PutObject = %d: %s", response.Code, response.Body.String())
		}
		before := requireCopyObjectMetadata(t, obj, bucket, source)

		target := "checksum-target"
		response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+target, map[string]string{
			xhttp.AmzCopySource:  "/" + bucket + "/" + source,
			amzChecksumAlgorithm: "SHA256",
		})
		if response.Code != http.StatusOK {
			t.Fatalf("unchanged checksum Copy = %d: %s", response.Code, response.Body.String())
		}
		after := requireCopyObjectMetadata(t, obj, bucket, target)
		if got := after.UserDefined[checksum.ChecksumMetadataKey]; got != before.UserDefined[checksum.ChecksumMetadataKey] {
			t.Fatalf("whole-object copy did not preserve checksum state: %q -> %q", before.UserDefined[checksum.ChecksumMetadataKey], got)
		}

		crcTarget := "checksum-crc-target"
		response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+crcTarget, map[string]string{
			xhttp.AmzCopySource:  "/" + bucket + "/" + source,
			amzChecksumAlgorithm: "CRC32C",
		})
		if response.Code != http.StatusOK {
			t.Fatalf("selected checksum Copy = %d: %s", response.Code, response.Body.String())
		}
		wantCRC := crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli))
		wantDigest := base64.StdEncoding.EncodeToString([]byte{byte(wantCRC >> 24), byte(wantCRC >> 16), byte(wantCRC >> 8), byte(wantCRC)})
		copied := requireCopyObjectMetadata(t, obj, bucket, crcTarget)
		final, err := checksum.DecodeChecksumMetadata(copied.UserDefined[checksum.ChecksumMetadataKey])
		if err != nil || final.Algorithm != checksum.CRC32C || final.Type != checksum.FULL_OBJECT || final.Digest != wantDigest {
			t.Fatalf("selected checksum state = %+v / %v, want CRC32C FULL_OBJECT %q", final, err, wantDigest)
		}
		if got := conditionalMatchResponseHeader(response.Header(), checksum.CRC32C.Header()); got != wantDigest {
			t.Fatalf("copy response checksum = %q, want %q", got, wantDigest)
		}

		// A self-copy may select a new algorithm; metadata-only replacement
		// recomputes over the unchanged logical bytes and keeps the identity.
		response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+source, map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/" + source,
			xhttp.AmzMetadataDirective: "REPLACE",
			"X-Amz-Meta-New":           "selected",
			amzChecksumAlgorithm:       "CRC32C",
		})
		if response.Code != http.StatusOK {
			t.Fatalf("self-copy selected checksum = %d: %s", response.Code, response.Body.String())
		}
		selfSelected := requireCopyObjectMetadata(t, obj, bucket, source)
		selectedFinal, err := checksum.DecodeChecksumMetadata(selfSelected.UserDefined[checksum.ChecksumMetadataKey])
		if err != nil || selectedFinal.Algorithm != checksum.CRC32C || selectedFinal.Type != checksum.FULL_OBJECT || selectedFinal.Digest != wantDigest {
			t.Fatalf("self-copy selected checksum = %+v / %v, want CRC32C FULL_OBJECT %q", selectedFinal, err, wantDigest)
		}
		selfState, err := checksum.DecodePartState(selfSelected.UserDefined[checksum.PartStateMetadataKey])
		if err != nil || selfState.Algorithm != checksum.CRC32C || selfState.Type != checksum.FULL_OBJECT ||
			len(selfState.Parts) != 1 || selfState.Parts[0].Number != 1 ||
			selfState.Parts[0].Size != int64(len(payload)) ||
			base64.StdEncoding.EncodeToString(selfState.Parts[0].Digest) != wantDigest {
			t.Fatalf("self-copy selected checksum part state = %+v / %v, want recomputed CRC32C FULL_OBJECT state %q", selfState, err, wantDigest)
		}
	}, nil)
}

func multipartCRC32CCOMPOSITESource(t *testing.T, obj types.ObjectLayer, client multipartVersionClient, key string, parts [][]byte) (types.ObjectInfo, string) {
	t.Helper()
	initiation, _ := client.create(key, checksum.CRC32C, checksum.COMPOSITE, time.Time{})
	var infos []types.PartInfo
	for index, payload := range parts {
		part, _ := client.putPart(key, initiation.UploadID, index+1, checksum.CRC32C, checksum.COMPOSITE, payload)
		infos = append(infos, part)
	}
	response := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.COMPOSITE, infos, nil)
	if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
		t.Fatalf("multipart completion = %d: %s", response.Code, response.Body.String())
	}
	info, err := obj.GetObjectInfo(context.Background(), client.bucket, key, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return info, initiation.UploadID
}

func TestCopyMetadataMatrix(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		part1 := bytes.Repeat([]byte("a"), 5*1024*1024)
		part2 := []byte("123456789")
		payload := append(append([]byte(nil), part1...), part2...)

		selfKey := "matrix-self-" + backend
		source, _ := multipartCRC32CCOMPOSITESource(t, obj, client, selfKey, [][]byte{part1, part2})
		sourceDigest := source.UserDefined[checksum.ChecksumMetadataKey]
		sourceParts := source.UserDefined[checksum.PartStateMetadataKey]
		sourceIdentity := source.UserDefined[checksum.UploadIdentityMetadataKey]
		if sourceDigest == "" || sourceParts == "" || sourceIdentity == "" {
			t.Fatalf("source fixture missing internal checksum state: %#v", source.UserDefined)
		}
		lockMeta := map[string]string{
			strings.ToLower(xhttp.AmzObjectLockMode):            "GOVERNANCE",
			strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
			strings.ToLower(xhttp.AmzObjectLockLegalHold):       "ON",
			"X-OpenStor-Internal-s3-event-hold-v1":              `{"Mode":"GOVERNANCE","State":"ON","Duration":{"Days":5},"ExplicitMin":"2020-01-01T00:00:00Z","HighWater":"2020-01-02T00:00:00Z","ReleasedAt":"2020-01-03T00:00:00Z"}`,
		}
		if _, err := obj.PutObjectMetadata(ctx, bucket, selfKey, types.ObjectOptions{UserDefined: lockMeta}); err != nil {
			t.Fatalf("seed self-copy lock metadata: %v", err)
		}
		source = requireCopyObjectMetadata(t, obj, bucket, selfKey)
		sourceETag := source.ETag
		sourceLock := source.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)]
		sourceEventHold := source.UserDefined["X-OpenStor-Internal-s3-event-hold-v1"]

		response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+selfKey, map[string]string{
			xhttp.AmzCopySource:        "/" + bucket + "/" + selfKey,
			xhttp.AmzMetadataDirective: "REPLACE",
			"X-Amz-Meta-New":           "replacement metadata",
		})
		if response.Code != http.StatusOK {
			t.Fatalf("self-copy REPLACE = %d: %s", response.Code, response.Body.String())
		}
		selfAfter := requireCopyObjectMetadata(t, obj, bucket, selfKey)
		if selfAfter.ETag != sourceETag {
			t.Fatalf("self-copy changed validator: %s -> %s", sourceETag, selfAfter.ETag)
		}
		if selfAfter.UserDefined[checksum.ChecksumMetadataKey] != sourceDigest {
			t.Fatalf("self-copy REPLACE lost checksum metadata: %q -> %q", sourceDigest, selfAfter.UserDefined[checksum.ChecksumMetadataKey])
		}
		if selfAfter.UserDefined[checksum.PartStateMetadataKey] != sourceParts {
			t.Fatalf("self-copy REPLACE lost part state: %q -> %q", sourceParts, selfAfter.UserDefined[checksum.PartStateMetadataKey])
		}
		if selfAfter.UserDefined[checksum.UploadIdentityMetadataKey] != sourceIdentity {
			t.Fatalf("self-copy REPLACE lost upload identity: %q -> %q", sourceIdentity, selfAfter.UserDefined[checksum.UploadIdentityMetadataKey])
		}
		if selfAfter.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] != sourceLock {
			t.Fatalf("self-copy REPLACE lost object lock state: %#v", selfAfter.UserDefined)
		}
		if selfAfter.UserDefined["X-OpenStor-Internal-s3-event-hold-v1"] != sourceEventHold {
			// Event-hold state is preserved with stale timestamps recomputed.
			if selfAfter.UserDefined["X-OpenStor-Internal-s3-event-hold-v1"] == "" {
				t.Fatalf("self-copy REPLACE lost event-hold state: %#v", selfAfter.UserDefined)
			}
		}
		if selfAfter.UserDefined["X-Amz-Meta-New"] != "replacement metadata" {
			t.Fatalf("self-copy REPLACE did not apply replacement metadata: %#v", selfAfter.UserDefined)
		}
		eventHold := selfAfter.UserDefined["X-OpenStor-Internal-s3-event-hold-v1"]
		if strings.Contains(eventHold, "2020-01-02T00:00:00Z") || strings.Contains(eventHold, "2020-01-03T00:00:00Z") {
			t.Fatalf("self-copy leaked stale event-hold timestamps: %s", eventHold)
		}

		// Cross-object COPY must convert the multipart composite CRC to a valid
		// single-object FULL_OBJECT checksum, without leaking the source identity.
		crossKey := "matrix-cross-" + backend
		response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+crossKey, map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/" + selfKey,
		})
		if response.Code != http.StatusOK {
			t.Fatalf("cross-object COPY = %d: %s", response.Code, response.Body.String())
		}
		cross := requireCopyObjectMetadata(t, obj, bucket, crossKey)
		final, err := checksum.DecodeChecksumMetadata(cross.UserDefined[checksum.ChecksumMetadataKey])
		if err != nil {
			t.Fatalf("cross-copy checksum metadata invalid: %v", err)
		}
		h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		_, _ = h.Write(payload)
		wantDigest := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if final.Algorithm != checksum.CRC32C || final.Type != checksum.FULL_OBJECT || final.Digest != wantDigest {
			t.Fatalf("cross-copy checksum = %+v, want CRC32C FULL_OBJECT %q (source composite %q)", final, wantDigest, sourceDigest)
		}
		if strings.HasSuffix(final.Digest, "-") || strings.Contains(final.Digest, "-2") {
			t.Fatalf("cross-copy leaked composite representation into FULL_OBJECT: %+v", final)
		}
		if cross.UserDefined[checksum.UploadIdentityMetadataKey] == "" || cross.UserDefined[checksum.UploadIdentityMetadataKey] == sourceIdentity {
			t.Fatalf("cross-copy did not get a fresh upload identity: %q", cross.UserDefined[checksum.UploadIdentityMetadataKey])
		}
		identity, err := checksum.DecodeUploadIdentity(cross.UserDefined[checksum.UploadIdentityMetadataKey])
		if err != nil || !identity.Completed || identity.Bucket != bucket || identity.Object != crossKey {
			t.Fatalf("cross-copy fresh identity = %+v / %v", identity, err)
		}
		if targetParts := cross.UserDefined[checksum.PartStateMetadataKey]; targetParts != "" {
			state, err := checksum.DecodePartState(targetParts)
			if err != nil {
				t.Fatalf("cross-copy part state invalid: %v", err)
			}
			if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != int64(len(payload)) || state.Algorithm != checksum.CRC32C || state.Type != checksum.FULL_OBJECT {
				t.Fatalf("cross-copy retained stale part boundaries: %+v", state)
			}
		}
		if cross.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] != "" {
			t.Fatalf("cross-copy leaked object lock state: %#v", cross.UserDefined)
		}
		if cross.UserDefined["X-OpenStor-Internal-s3-event-hold-v1"] != "" {
			t.Fatalf("cross-copy leaked event-hold state: %#v", cross.UserDefined)
		}

		// A composite non-CRC multipart checksum cannot become FULL_OBJECT by
		// relabeling: the destination checksum must be recomputed over its bytes.
		shaKey := "matrix-sha-" + backend
		initiation, _ := client.create(shaKey, checksum.SHA256, checksum.COMPOSITE, time.Time{})
		shaPayload := []byte("composite sha source bytes")
		part, _ := client.putPart(shaKey, initiation.UploadID, 1, checksum.SHA256, checksum.COMPOSITE, shaPayload)
		complete := client.complete(shaKey, initiation.UploadID, checksum.SHA256, checksum.COMPOSITE, []types.PartInfo{part}, nil)
		if complete.Code != http.StatusOK || strings.Contains(complete.Body.String(), "<Error>") {
			t.Fatalf("sha multipart completion = %d: %s", complete.Code, complete.Body.String())
		}
		shaSource := requireCopyObjectMetadata(t, obj, bucket, shaKey)
		shaComposite, err := checksum.DecodeChecksumMetadata(shaSource.UserDefined[checksum.ChecksumMetadataKey])
		if err != nil || shaComposite.Type != checksum.COMPOSITE {
			t.Fatalf("sha source fixture = %+v / %v", shaComposite, err)
		}
		shaTargetKey := "matrix-sha-target-" + backend
		response = copyTestRequest(t, router, credentials, "/"+bucket+"/"+shaTargetKey, map[string]string{
			xhttp.AmzCopySource: "/" + bucket + "/" + shaKey,
		})
		if response.Code != http.StatusOK {
			t.Fatalf("sha composite cross-copy = %d: %s", response.Code, response.Body.String())
		}
		shaTarget := requireCopyObjectMetadata(t, obj, bucket, shaTargetKey)
		shaFinal, err := checksum.DecodeChecksumMetadata(shaTarget.UserDefined[checksum.ChecksumMetadataKey])
		direct := sha256.Sum256(shaPayload)
		wantSHA := base64.StdEncoding.EncodeToString(direct[:])
		if err != nil || shaFinal.Algorithm != checksum.SHA256 || shaFinal.Type != checksum.FULL_OBJECT || shaFinal.Digest != wantSHA {
			t.Fatalf("sha composite copy = %+v / %v, want SHA256 FULL_OBJECT %q (source %q)", shaFinal, err, wantSHA, shaComposite.Digest)
		}
		if shaTarget.UserDefined[checksum.UploadIdentityMetadataKey] == shaSource.UserDefined[checksum.UploadIdentityMetadataKey] {
			t.Fatal("sha cross-copy leaked source upload identity")
		}
	}, nil)
}

func TestCopyCrossRepresentationLogicalSizeAndChecksum(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
		crcTable := crc32.MakeTable(crc32.Castagnoli)
		digestOf := func(body []byte) string {
			h := crc32.New(crcTable)
			_, _ = h.Write(body)
			return base64.StdEncoding.EncodeToString(h.Sum(nil))
		}
		putSource := func(t *testing.T, key string, body []byte, headers map[string]string) types.ObjectInfo {
			t.Helper()
			hs := map[string]string{
				amzChecksumAlgorithm:     "CRC32C",
				checksum.CRC32C.Header(): digestOf(body),
			}
			for k, v := range headers {
				hs[k] = v
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), body, credentials, hs))
			if response.Code != http.StatusOK {
				t.Fatalf("source PutObject %s = %d: %s", key, response.Code, response.Body.String())
			}
			return requireCopyObjectMetadata(t, obj, bucket, key)
		}
		copyObject := func(t *testing.T, src, dst string, headers map[string]string) *httptest.ResponseRecorder {
			t.Helper()
			hs := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/" + src}
			for k, v := range headers {
				hs[k] = v
			}
			return copyTestRequest(t, router, credentials, "/"+bucket+"/"+dst, hs)
		}
		verifyTarget := func(t *testing.T, key string, body []byte) {
			t.Helper()
			info := requireCopyObjectMetadata(t, obj, bucket, key)
			actual, err := crypto.GetActualSize(info)
			if err != nil || actual != int64(len(body)) {
				t.Fatalf("%s logical size = %d/%v, want %d: metadata=%v size=%d", key, actual, err, len(body), info.UserDefined, info.Size)
			}
			final, err := checksum.DecodeChecksumMetadata(info.UserDefined[checksum.ChecksumMetadataKey])
			if err != nil || final.Algorithm != checksum.CRC32C || final.Type != checksum.FULL_OBJECT || final.Digest != digestOf(body) {
				t.Fatalf("%s checksum = %+v / %v, want CRC32C FULL_OBJECT %s", key, final, err, digestOf(body))
			}
			state, err := checksum.DecodePartState(info.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || len(state.Parts) != 1 || state.Parts[0].Size != int64(len(body)) {
				t.Fatalf("%s part state = %+v / %v, want one part size %d", key, state, err, len(body))
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", key, response.Code, response.Body.String())
			}
			if !bytes.Equal(response.Body.Bytes(), body) {
				t.Fatalf("GET %s bytes = %d, want %d", key, response.Body.Len(), len(body))
			}
		}

		t.Run(backend+"/plaintext-to-encrypted-tiny", func(t *testing.T) {
			body := []byte("tiny!")
			putSource(t, "plain-tiny", body, nil)
			response := copyObject(t, "plain-tiny", "encrypted-tiny", map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES})
			if response.Code != http.StatusOK {
				t.Fatalf("plaintext tiny encrypted copy = %d: %s", response.Code, response.Body.String())
			}
			verifyTarget(t, "encrypted-tiny", body)
		})

		t.Run(backend+"/encrypted-to-plaintext", func(t *testing.T) {
			body := bytes.Repeat([]byte("encrypted source payload "), 5)
			putSource(t, "encrypted-source", body, map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES})
			response := copyObject(t, "encrypted-source", "plain-target", nil)
			if response.Code != http.StatusOK {
				t.Fatalf("encrypted plaintext copy = %d: %s", response.Code, response.Body.String())
			}
			verifyTarget(t, "plain-target", body)
		})

		t.Run(backend+"/compressed-to-plaintext", func(t *testing.T) {
			globalCompressConfigMu.Lock()
			saved := globalCompressConfig
			globalCompressConfig.Enabled = true
			globalCompressConfig.AllowEncrypted = false
			globalCompressConfig.Extensions = nil
			globalCompressConfig.MimeTypes = nil
			globalCompressConfigMu.Unlock()
			defer func() {
				globalCompressConfigMu.Lock()
				globalCompressConfig = saved
				globalCompressConfigMu.Unlock()
			}()
			body := bytes.Repeat([]byte("compressed source payload "), 128)
			source := putSource(t, "compressed-source.txt", body, map[string]string{xhttp.ContentType: "text/plain"})
			if source.UserDefined[types.ReservedMetadataPrefix+"compression"] == "" || source.Size >= int64(len(body)) {
				t.Fatalf("source fixture was not compressed: size=%d metadata=%v", source.Size, source.UserDefined)
			}
			response := copyObject(t, "compressed-source.txt", "compressed-target.jpg", map[string]string{xhttp.ContentType: "image/jpeg"})
			if response.Code != http.StatusOK {
				t.Fatalf("compressed plaintext copy = %d: %s", response.Code, response.Body.String())
			}
			verifyTarget(t, "compressed-target.jpg", body)
		})

		t.Run(backend+"/compressed-to-encrypted", func(t *testing.T) {
			globalCompressConfigMu.Lock()
			saved := globalCompressConfig
			globalCompressConfig.Enabled = true
			globalCompressConfig.AllowEncrypted = false
			globalCompressConfig.Extensions = nil
			globalCompressConfig.MimeTypes = nil
			globalCompressConfigMu.Unlock()
			defer func() {
				globalCompressConfigMu.Lock()
				globalCompressConfig = saved
				globalCompressConfigMu.Unlock()
			}()
			body := bytes.Repeat([]byte("mixed compressed encrypted payload "), 128)
			source := putSource(t, "mixed-source.txt", body, map[string]string{xhttp.ContentType: "text/plain"})
			if source.UserDefined[types.ReservedMetadataPrefix+"compression"] == "" || source.Size >= int64(len(body)) {
				t.Fatalf("source fixture was not compressed: size=%d metadata=%v", source.Size, source.UserDefined)
			}
			response := copyObject(t, "mixed-source.txt", "mixed-target.jpg", map[string]string{
				xhttp.ContentType: "image/jpeg", xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES,
			})
			if response.Code != http.StatusOK {
				t.Fatalf("compressed encrypted copy = %d: %s", response.Code, response.Body.String())
			}
			verifyTarget(t, "mixed-target.jpg", body)
		})
	}, nil)
}

func TestCopyVersionedMultipartSelfCopyIdentity(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if backend == FSTestStr {
			return // FS cannot enable bucket versioning.
		}
		ctx := context.Background()
		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		createMultipart := func(t *testing.T, key string) (types.MultipartInitiation, []byte) {
			t.Helper()
			initiation, _ := client.create(key, checksum.CRC32C, checksum.COMPOSITE, time.Time{})
			payload := []byte("versioned multipart self-copy payload")
			part, _ := client.putPart(key, initiation.UploadID, 1, checksum.CRC32C, checksum.COMPOSITE, payload)
			response := client.complete(key, initiation.UploadID, checksum.CRC32C, checksum.COMPOSITE, []types.PartInfo{part}, nil)
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("multipart completion for %s = %d: %s", key, response.Code, response.Body.String())
			}
			return initiation, payload
		}
		decodeIdentity := func(t *testing.T, info types.ObjectInfo) checksum.UploadIdentity {
			t.Helper()
			identity, err := checksum.DecodeUploadIdentity(info.UserDefined[checksum.UploadIdentityMetadataKey])
			if err != nil {
				t.Fatalf("decode upload identity: %v metadata=%v", err, info.UserDefined)
			}
			return identity
		}
		selfCopy := func(t *testing.T, key string) *httptest.ResponseRecorder {
			t.Helper()
			return copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:        "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective: "REPLACE",
				"X-Amz-Meta-Self":          "replaced",
			})
		}

		t.Run(backend+"/enabled-new-version", func(t *testing.T) {
			client.versioning("Enabled")
			key := "versioned-self-copy-multipart"
			initiation, payload := createMultipart(t, key)
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			sourceIdentity := decodeIdentity(t, before)
			if before.VersionID == "" || before.VersionID != initiation.VersionID || sourceIdentity.VersionID != before.VersionID {
				t.Fatalf("source version/identity mismatch: version=%q initiation=%q identity=%+v", before.VersionID, initiation.VersionID, sourceIdentity)
			}
			response := selfCopy(t, key)
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("versioned multipart self-copy = %d: %s", response.Code, response.Body.String())
			}
			responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID)
			if responseVersion == "" || responseVersion == before.VersionID || responseVersion == types.NullVersionID {
				t.Fatalf("copy response version = %q, source=%q", responseVersion, before.VersionID)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != responseVersion {
				t.Fatalf("fresh current version = %q, response=%q", after.VersionID, responseVersion)
			}
			if after.UserDefined["X-Amz-Meta-Self"] != "replaced" {
				t.Fatalf("self-copy replacement metadata missing: %v", after.UserDefined)
			}
			if after.UserDefined[checksum.ChecksumMetadataKey] != before.UserDefined[checksum.ChecksumMetadataKey] ||
				after.UserDefined[checksum.PartStateMetadataKey] != before.UserDefined[checksum.PartStateMetadataKey] {
				t.Fatalf("self-copy lost multipart checksum state: before=%v after=%v", before.UserDefined, after.UserDefined)
			}
			identity := decodeIdentity(t, after)
			if identity.UploadID != sourceIdentity.UploadID || identity.Bucket != bucket || identity.Object != key ||
				identity.VersionID != responseVersion || identity.NullVersion || !identity.Initiated.Equal(sourceIdentity.Initiated) {
				t.Fatalf("destination identity = %+v, want source upload rebound to version %q", identity, responseVersion)
			}
			readInfo := ifMatchBackendContents(t, obj, bucket, key, string(payload))
			if readInfo.VersionID != responseVersion {
				t.Fatalf("fresh read version = %q, response=%q", readInfo.VersionID, responseVersion)
			}
			oldVersion, err := obj.GetObjectInfo(ctx, bucket, key, types.ObjectOptions{VersionID: before.VersionID})
			if err != nil || oldVersion.VersionID != before.VersionID || oldVersion.ETag != before.ETag {
				t.Fatalf("source version was altered: %+v / %v", oldVersion, err)
			}
		})

		t.Run(backend+"/suspended-null", func(t *testing.T) {
			client.versioning("Suspended")
			key := "null-self-copy-multipart"
			initiation, payload := createMultipart(t, key)
			before := requireCopyObjectMetadata(t, obj, bucket, key)
			sourceIdentity := decodeIdentity(t, before)
			if before.VersionID != types.NullVersionID || initiation.VersionID != types.NullVersionID || !sourceIdentity.NullVersion || sourceIdentity.VersionID != types.NullVersionID {
				t.Fatalf("null source version/identity mismatch: version=%q initiation=%q identity=%+v", before.VersionID, initiation.VersionID, sourceIdentity)
			}
			response := selfCopy(t, key)
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("null multipart self-copy = %d: %s", response.Code, response.Body.String())
			}
			if responseVersion := conditionalMatchResponseHeader(response.Header(), xhttp.AmzVersionID); responseVersion != types.NullVersionID {
				t.Fatalf("null copy response version = %q, want null", responseVersion)
			}
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.VersionID != types.NullVersionID {
				t.Fatalf("null copy fresh version = %q, want null", after.VersionID)
			}
			identity := decodeIdentity(t, after)
			if identity.UploadID != sourceIdentity.UploadID || !identity.NullVersion || identity.VersionID != types.NullVersionID {
				t.Fatalf("null destination identity = %+v, want source upload with null version", identity)
			}
			readInfo := ifMatchBackendContents(t, obj, bucket, key, string(payload))
			if readInfo.VersionID != types.NullVersionID {
				t.Fatalf("null fresh read version = %q, want null", readInfo.VersionID)
			}
		})
	}, nil)
}

func TestCopyEncryptedSelfCopyREPLACEValidator(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
		crcTable := crc32.MakeTable(crc32.Castagnoli)
		digestOf := func(body []byte) string {
			h := crc32.New(crcTable)
			_, _ = h.Write(body)
			return base64.StdEncoding.EncodeToString(h.Sum(nil))
		}
		headerSet := func(values map[string]string) http.Header {
			headers := http.Header{}
			for k, v := range values {
				headers.Set(k, v)
			}
			return headers
		}
		putEncrypted := func(t *testing.T, key string, body []byte, writeHeaders map[string]string) types.ObjectInfo {
			t.Helper()
			headers := map[string]string{
				amzChecksumAlgorithm:     "CRC32C",
				checksum.CRC32C.Header(): digestOf(body),
			}
			for k, v := range writeHeaders {
				headers[k] = v
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, objectChecksumWriteRequest(t, getPutObjectURL("", bucket, key), body, credentials, headers))
			if response.Code != http.StatusOK {
				t.Fatalf("encrypted source PUT %s = %d: %s", key, response.Code, response.Body.String())
			}
			return requireCopyObjectMetadata(t, obj, bucket, key)
		}
		read := func(t *testing.T, key string, body []byte, readHeaders map[string]string) string {
			t.Helper()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, conditionalMatchRequest(t, "v4", http.MethodGet, "http://openstor.test/"+bucket+"/"+key, "", credentials, headerSet(readHeaders)))
			if response.Code != http.StatusOK {
				t.Fatalf("encrypted GET %s = %d: %s", key, response.Code, response.Body.String())
			}
			if !bytes.Equal(response.Body.Bytes(), body) {
				t.Fatalf("encrypted GET %s bytes mismatch: %d vs %d", key, response.Body.Len(), len(body))
			}
			return conditionalMatchResponseHeader(response.Header(), xhttp.ETag)
		}
		verifyPreserved := func(t *testing.T, key string, body []byte, before types.ObjectInfo, beforeVisible string, readHeaders map[string]string) {
			t.Helper()
			after := requireCopyObjectMetadata(t, obj, bucket, key)
			if after.ETag != before.ETag {
				t.Fatalf("%s stored validator changed: %q -> %q", key, before.ETag, after.ETag)
			}
			if after.UserDefined[checksum.ChecksumMetadataKey] != before.UserDefined[checksum.ChecksumMetadataKey] ||
				after.UserDefined[checksum.PartStateMetadataKey] != before.UserDefined[checksum.PartStateMetadataKey] {
				t.Fatalf("%s self-copy lost checksum state: before=%v after=%v", key, before.UserDefined, after.UserDefined)
			}
			if after.UserDefined["X-Amz-Meta-New"] != "replaced" {
				t.Fatalf("%s self-copy did not replace metadata: %v", key, after.UserDefined)
			}
			if visible := read(t, key, body, readHeaders); visible != beforeVisible {
				t.Fatalf("%s fresh visible validator changed: %q -> %q", key, beforeVisible, visible)
			}
			if _, encrypted := crypto.IsEncrypted(after.UserDefined); !encrypted {
				t.Fatalf("%s self-copy lost encryption metadata: %v", key, after.UserDefined)
			}
		}

		t.Run(backend+"/sse-s3", func(t *testing.T) {
			key := "encrypted-self-s3-" + strings.ToLower(backend)
			body := []byte("encrypted sse-s3 self-copy replacement payload")
			writeHeaders := map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES}
			before := putEncrypted(t, key, body, writeHeaders)
			if _, encrypted := crypto.IsEncrypted(before.UserDefined); !encrypted || before.ETag == "" {
				t.Fatalf("SSE-S3 fixture not encrypted: %+v", before)
			}
			beforeVisible := read(t, key, body, nil)
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, map[string]string{
				xhttp.AmzCopySource:           "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective:    "REPLACE",
				"X-Amz-Meta-New":              "replaced",
				xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES,
			})
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("SSE-S3 self-copy REPLACE = %d: %s", response.Code, response.Body.String())
			}
			verifyPreserved(t, key, body, before, beforeVisible, nil)
		})

		t.Run(backend+"/sse-c-same-key", func(t *testing.T) {
			key := "encrypted-self-ssec-same-" + strings.ToLower(backend)
			body := []byte("encrypted sse-c self-copy replacement payload")
			customer := bytes.Repeat([]byte{7}, 32)
			digest := md5.Sum(customer)
			ssec := map[string]string{
				xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCustomerKey:       base64.StdEncoding.EncodeToString(customer),
				xhttp.AmzServerSideEncryptionCustomerKeyMD5:    base64.StdEncoding.EncodeToString(digest[:]),
			}
			before := putEncrypted(t, key, body, ssec)
			if _, encrypted := crypto.IsEncrypted(before.UserDefined); !encrypted || before.ETag == "" {
				t.Fatalf("SSE-C fixture not encrypted: %+v", before)
			}
			beforeVisible := read(t, key, body, ssec)
			copyHeaders := map[string]string{
				xhttp.AmzCopySource:                                "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective:                         "REPLACE",
				"X-Amz-Meta-New":                                   "replaced",
				xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCopyCustomerKey:       ssec[xhttp.AmzServerSideEncryptionCustomerKey],
				xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5:    ssec[xhttp.AmzServerSideEncryptionCustomerKeyMD5],
			}
			for k, v := range ssec {
				copyHeaders[k] = v
			}
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, copyHeaders)
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("SSE-C self-copy REPLACE = %d: %s", response.Code, response.Body.String())
			}
			verifyPreserved(t, key, body, before, beforeVisible, ssec)
		})

		t.Run(backend+"/sse-c-rotated-key", func(t *testing.T) {
			key := "encrypted-self-ssec-rotate-" + strings.ToLower(backend)
			body := []byte("encrypted sse-c rotated key self-copy payload")
			oldCustomer := bytes.Repeat([]byte{7}, 32)
			newCustomer := bytes.Repeat([]byte{9}, 32)
			oldDigest, newDigest := md5.Sum(oldCustomer), md5.Sum(newCustomer)
			oldHeaders := map[string]string{
				xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCustomerKey:       base64.StdEncoding.EncodeToString(oldCustomer),
				xhttp.AmzServerSideEncryptionCustomerKeyMD5:    base64.StdEncoding.EncodeToString(oldDigest[:]),
			}
			newHeaders := map[string]string{
				xhttp.AmzServerSideEncryptionCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCustomerKey:       base64.StdEncoding.EncodeToString(newCustomer),
				xhttp.AmzServerSideEncryptionCustomerKeyMD5:    base64.StdEncoding.EncodeToString(newDigest[:]),
			}
			before := putEncrypted(t, key, body, oldHeaders)
			beforeVisible := read(t, key, body, oldHeaders)
			copyHeaders := map[string]string{
				xhttp.AmzCopySource:                                "/" + bucket + "/" + key,
				xhttp.AmzMetadataDirective:                         "REPLACE",
				"X-Amz-Meta-New":                                   "replaced",
				xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm: xhttp.AmzEncryptionAES,
				xhttp.AmzServerSideEncryptionCopyCustomerKey:       base64.StdEncoding.EncodeToString(oldCustomer),
				xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5:    base64.StdEncoding.EncodeToString(oldDigest[:]),
			}
			for k, v := range newHeaders {
				copyHeaders[k] = v
			}
			response := copyTestRequest(t, router, credentials, "/"+bucket+"/"+key, copyHeaders)
			if response.Code != http.StatusOK || strings.Contains(response.Body.String(), "<Error>") {
				t.Fatalf("SSE-C rotated self-copy REPLACE = %d: %s", response.Code, response.Body.String())
			}
			verifyPreserved(t, key, body, before, beforeVisible, newHeaders)
		})
	}, nil)
}

func TestCopyPartArbitraryRangeChecksumRecompute(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		payload := []byte("0123456789-arbitrary-range-source")
		source := "range-source"
		request := objectChecksumWriteRequest(t, getPutObjectURL("", bucket, source), payload, credentials, map[string]string{
			amzChecksumAlgorithm: "CRC32C", checksum.CRC32C.Header(): func() string {
				h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
				_, _ = h.Write(payload)
				return base64.StdEncoding.EncodeToString(h.Sum(nil))
			}(),
		})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("source PutObject = %d: %s", response.Code, response.Body.String())
		}

		client := multipartVersionClient{t: t, router: router, credentials: credentials, bucket: bucket}
		key := "range-copy-target"
		initiation, _ := client.create(key, checksum.CRC32C, checksum.COMPOSITE, time.Time{})
		partPayload := payload[3:11]
		request, err := newTestSignedRequestV4(http.MethodPut, getCopyObjectPartURL("", bucket, key, initiation.UploadID, "1"), 0, nil, credentials.AccessKey, credentials.SecretKey, map[string]string{
			xhttp.AmzCopySource:      "/" + bucket + "/" + source,
			xhttp.AmzCopySourceRange: "bytes=3-10",
		})
		if err != nil {
			t.Fatal(err)
		}
		// The algorithm/type headers must agree with the upload state.
		request.Header.Set(amzChecksumAlgorithm, "CRC32C")
		request.Header.Set(amzChecksumType, "COMPOSITE")
		if err := signRequestV4(request, credentials.AccessKey, credentials.SecretKey); err != nil {
			t.Fatal(err)
		}
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("UploadPartCopy range = %d: %s", response.Code, response.Body.String())
		}
		var result CopyObjectPartResponse
		if err := xml.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatalf("decode CopyPartResult: %v: %s", err, response.Body.String())
		}
		h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
		_, _ = h.Write(partPayload)
		want := base64.StdEncoding.EncodeToString(h.Sum(nil))
		if result.ChecksumCRC32C != want {
			t.Fatalf("range part checksum = %q, want %q (source full checksum %q)", result.ChecksumCRC32C, want, checksumHeaderValues(request.Header, checksum.CRC32C.Header()))
		}
		list, err := obj.ListObjectParts(ctx, bucket, key, initiation.UploadID, 0, 10, types.ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(list.Parts) != 1 || list.Parts[0].Checksum != want {
			t.Fatalf("stored range part checksum = %+v, want %q", list.Parts, want)
		}
		listingInfo := list
		state, err := checksum.DecodePartState(listingInfo.UserDefined[checksum.PartStateMetadataKey])
		if err != nil || len(state.Parts) != 1 || base64.StdEncoding.EncodeToString(state.Parts[0].Digest) != want || state.Parts[0].Size != int64(len(partPayload)) {
			t.Fatalf("stored range part state = %+v / %v", state, err)
		}
	}, nil)
}

func copyIfMatchContents(t *testing.T, obj copyPropagationLayer, bucket, key, want string) {
	t.Helper()
	r, err := obj.GetObjectNInfo(context.Background(), bucket, key, nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || string(got) != want {
		t.Fatalf("%s: got %q / %v, want %q", key, got, err, want)
	}
}

func TestCopyMetadataMatrixDirectSetPaths(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, _ TestErrHandler) {
		if instance != ErasureTestStr {
			return
		}
		t.Run(instance, func(t *testing.T) {
			pools, ok := obj.(*xl.ErasureServerPools)
			if !ok || len(pools.ServerPools) == 0 {
				t.Fatalf("unexpected XL object layer %T", obj)
			}
			sets := pools.ServerPools[0]
			const bucket = "direct-set-metadata-matrix"
			ctx := context.Background()
			if err := sets.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			payload := []byte("direct set cross-copy metadata matrix payload")
			split := 16
			crcTable := crc32.MakeTable(crc32.Castagnoli)
			partRaw := func(data []byte) []byte {
				sum := crc32.Checksum(data, crcTable)
				return []byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)}
			}
			part1, part2 := partRaw(payload[:split]), partRaw(payload[split:])
			partState, err := checksum.EncodePartState(checksum.PartState{
				Algorithm: checksum.CRC32C, Type: checksum.COMPOSITE,
				Parts: []checksum.PartChecksum{
					{Number: 1, Size: int64(split), Digest: part1},
					{Number: 2, Size: int64(len(payload) - split), Digest: part2},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			composite, err := checksum.CRC32C.Composite([]checksum.PartChecksum{
				{Number: 1, Size: int64(split), Digest: part1},
				{Number: 2, Size: int64(len(payload) - split), Digest: part2},
			})
			if err != nil {
				t.Fatal(err)
			}
			compositeMeta, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
				Algorithm: checksum.CRC32C, Type: checksum.COMPOSITE, Digest: composite,
			})
			if err != nil {
				t.Fatal(err)
			}
			identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
				UploadID: "set-source-upload", Bucket: bucket, Object: "same-set-source", Initiated: time.Now().UTC().Add(-time.Hour), Completed: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			metadata := map[string]string{
				checksum.ChecksumMetadataKey:                  compositeMeta,
				checksum.PartStateMetadataKey:                 partState,
				checksum.UploadIdentityMetadataKey:            identity,
				types.EventHoldMetadataKey:                    `{"Mode":"GOVERNANCE","State":"ON","Duration":{"Days":5}}`,
				strings.ToLower(xhttp.AmzObjectLockLegalHold): "ON",
				"x-amz-meta-original":                         "source",
			}
			putDirect := func(key string) types.ObjectInfo {
				t.Helper()
				info, err := sets.PutObject(ctx, bucket, key, mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{UserDefined: types.CloneMSS(metadata)})
				if err != nil {
					t.Fatal(err)
				}
				return info
			}
			source := putDirect("same-set-source")
			cross := source.Clone()
			cross.PutObjReader = ifMatchBackendReader(t, string(payload))
			dstKey := "same-set-target"
			for sets.GetHashedSet(dstKey) != sets.GetHashedSet("same-set-source") {
				dstKey += "x"
			}
			if _, err := sets.CopyObject(ctx, bucket, "same-set-source", bucket, dstKey, cross, types.ObjectOptions{}, types.ObjectOptions{}); err != nil {
				t.Fatalf("same-set cross-copy: %v", err)
			}
			target, err := sets.GetObjectInfo(ctx, bucket, dstKey, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			final, err := checksum.DecodeChecksumMetadata(target.UserDefined[checksum.ChecksumMetadataKey])
			if err != nil || final.Type != checksum.FULL_OBJECT || final.Algorithm != checksum.CRC32C {
				t.Fatalf("same-set target checksum = %+v / %v, want converted FULL_OBJECT", final, err)
			}
			whole := crc32.Checksum(payload, crcTable)
			wantDigest := base64.StdEncoding.EncodeToString([]byte{byte(whole >> 24), byte(whole >> 16), byte(whole >> 8), byte(whole)})
			if final.Digest != wantDigest {
				t.Fatalf("same-set target digest = %q, want %q", final.Digest, wantDigest)
			}
			state, err := checksum.DecodePartState(target.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || len(state.Parts) != 1 || state.Parts[0].Size != int64(len(payload)) || state.Type != checksum.FULL_OBJECT {
				t.Fatalf("same-set target part state = %+v / %v", state, err)
			}
			targetIdentity := target.UserDefined[checksum.UploadIdentityMetadataKey]
			decoded, err := checksum.DecodeUploadIdentity(targetIdentity)
			if targetIdentity == "" || targetIdentity == identity || err != nil || decoded.Bucket != bucket || decoded.Object != dstKey {
				t.Fatalf("same-set target identity = %+v / %v, source=%q", decoded, err, identity)
			}
			for _, key := range []string{types.EventHoldMetadataKey, strings.ToLower(xhttp.AmzObjectLockLegalHold)} {
				if target.UserDefined[key] != "" {
					t.Fatalf("same-set target leaked %s: %#v", key, target.UserDefined)
				}
			}
			if sourceAfter, err := sets.GetObjectInfo(ctx, bucket, "same-set-source", types.ObjectOptions{}); err != nil || sourceAfter.ETag != source.ETag || sourceAfter.UserDefined["x-amz-meta-original"] != "source" {
				t.Fatalf("same-set cross-copy mutated source: %+v / %v", sourceAfter, err)
			}

			// A MetadataOnly caller for a different key must still create a new
			// sanitized object rather than treating the request as a self update.
			metadataOnlyCross := source.Clone()
			metadataOnlyCross.MetadataOnly = true
			metadataOnlyCross.UserDefined = map[string]string{"x-amz-meta-replaced": "wrong-path"}
			metadataOnlyCross.PutObjReader = ifMatchBackendReader(t, string(payload))
			metadataOnlyDst := dstKey + "m"
			for sets.GetHashedSet(metadataOnlyDst) != sets.GetHashedSet("same-set-source") {
				metadataOnlyDst += "x"
			}
			if _, err := sets.CopyObject(ctx, bucket, "same-set-source", bucket, metadataOnlyDst, metadataOnlyCross, types.ObjectOptions{}, types.ObjectOptions{}); err != nil {
				t.Fatalf("same-set metadata-only cross-copy: %v", err)
			}
			if sourceAfter, err := sets.GetObjectInfo(ctx, bucket, "same-set-source", types.ObjectOptions{}); err != nil || sourceAfter.UserDefined["x-amz-meta-replaced"] != "" {
				t.Fatalf("different-key metadata-only copy mutated source: %+v / %v", sourceAfter, err)
			}
			created, err := sets.GetObjectInfo(ctx, bucket, metadataOnlyDst, types.ObjectOptions{})
			if err != nil || created.UserDefined["x-amz-meta-replaced"] != "wrong-path" {
				t.Fatalf("different-key metadata-only copy did not create target: %+v / %v", created, err)
			}

			// A direct set cross-copy applies only caller-validated destination
			// lock metadata and never carries the source legal hold onto the target.
			lockDestination := map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            "COMPLIANCE",
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339),
				strings.ToLower(xhttp.AmzObjectLockLegalHold):       "OFF",
			}
			lockCross := source.Clone()
			lockCross.UserDefined = types.CloneMSS(source.UserDefined)
			lockCross.PutObjReader = ifMatchBackendReader(t, string(payload))
			lockDst := dstKey + "l"
			for sets.GetHashedSet(lockDst) != sets.GetHashedSet("same-set-source") {
				lockDst += "x"
			}
			if _, err := sets.CopyObject(ctx, bucket, "same-set-source", bucket, lockDst, lockCross, types.ObjectOptions{}, types.ObjectOptions{DestinationObjectLockMetadata: lockDestination}); err != nil {
				t.Fatalf("same-set destination-lock cross-copy: %v", err)
			}
			lockedTarget, err := sets.GetObjectInfo(ctx, bucket, lockDst, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for key, want := range lockDestination {
				if got := lockedTarget.UserDefined[key]; got != want {
					t.Fatalf("same-set destination lock %s = %q, want %q: %#v", key, got, want, lockedTarget.UserDefined)
				}
			}

			// True self metadata-only replacement preserves internal state.
			self := source.Clone()
			self.MetadataOnly = true
			self.UserDefined = map[string]string{"x-amz-meta-replaced": "self"}
			if _, err := sets.CopyObject(ctx, bucket, "same-set-source", bucket, "same-set-source", self, types.ObjectOptions{}, types.ObjectOptions{CopySourceExpected: &source}); err != nil {
				t.Fatalf("true self metadata-only update: %v", err)
			}
			selfAfter, err := sets.GetObjectInfo(ctx, bucket, "same-set-source", types.ObjectOptions{})
			if err != nil || selfAfter.UserDefined["x-amz-meta-replaced"] != "self" ||
				selfAfter.UserDefined[checksum.ChecksumMetadataKey] != source.UserDefined[checksum.ChecksumMetadataKey] ||
				selfAfter.UserDefined[checksum.PartStateMetadataKey] != source.UserDefined[checksum.PartStateMetadataKey] ||
				selfAfter.UserDefined[checksum.UploadIdentityMetadataKey] != source.UserDefined[checksum.UploadIdentityMetadataKey] ||
				selfAfter.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] != "ON" {
				t.Fatalf("true self metadata-only update lost state: %+v / %v", selfAfter, err)
			}
		})
	})
}

func TestCopyMetadataMatrixStorage(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, _ TestErrHandler) {
		t.Run(instance, func(t *testing.T) {
			ctx := context.Background()
			const bucket = "copy-metadata-storage"
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			payload := []byte("direct storage metadata matrix payload")
			split := 14
			crcTable := crc32.MakeTable(crc32.Castagnoli)
			part1CRC := crc32.Checksum(payload[:split], crcTable)
			part2CRC := crc32.Checksum(payload[split:], crcTable)
			part1Raw := []byte{byte(part1CRC >> 24), byte(part1CRC >> 16), byte(part1CRC >> 8), byte(part1CRC)}
			part2Raw := []byte{byte(part2CRC >> 24), byte(part2CRC >> 16), byte(part2CRC >> 8), byte(part2CRC)}
			partState, err := checksum.EncodePartState(checksum.PartState{
				Algorithm: checksum.CRC32C, Type: checksum.COMPOSITE,
				Parts: []checksum.PartChecksum{
					{Number: 1, Size: int64(split), Digest: part1Raw},
					{Number: 2, Size: int64(len(payload) - split), Digest: part2Raw},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			wholeCRC := crc32.Checksum(payload, crcTable)
			wholeRaw := []byte{byte(wholeCRC >> 24), byte(wholeCRC >> 16), byte(wholeCRC >> 8), byte(wholeCRC)}
			composite, err := checksum.CRC32C.Composite([]checksum.PartChecksum{
				{Number: 1, Size: int64(split), Digest: part1Raw},
				{Number: 2, Size: int64(len(payload) - split), Digest: part2Raw},
			})
			if err != nil {
				t.Fatal(err)
			}
			compositeMeta, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{
				Algorithm: checksum.CRC32C, Type: checksum.COMPOSITE, Digest: composite,
			})
			if err != nil {
				t.Fatal(err)
			}
			identity, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
				UploadID: "source-upload", Bucket: bucket, Object: "direct-source",
				Initiated: time.Now().UTC().Add(-time.Hour), Completed: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			eventHold := `{"Mode":"GOVERNANCE","State":"ON","Duration":{"Days":5},"HighWater":"2020-01-02T00:00:00Z","ReleasedAt":"2020-01-03T00:00:00Z"}`
			lockKeys := []string{
				strings.ToLower(xhttp.AmzObjectLockMode),
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate),
				strings.ToLower(xhttp.AmzObjectLockLegalHold),
			}
			metadata := map[string]string{
				checksum.ChecksumMetadataKey:       compositeMeta,
				checksum.PartStateMetadataKey:      partState,
				checksum.UploadIdentityMetadataKey: identity,
				lockKeys[0]:                        "GOVERNANCE",
				lockKeys[1]:                        time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
				lockKeys[2]:                        "ON",
				types.EventHoldMetadataKey:         eventHold,
				"x-amz-meta-original":              "source",
			}
			if _, err := obj.PutObject(ctx, bucket, "direct-source", mustGetPutObjReader(t, bytes.NewReader(payload), int64(len(payload)), "", ""), types.ObjectOptions{UserDefined: metadata}); err != nil {
				t.Fatal(err)
			}
			source, err := obj.GetObjectInfo(ctx, bucket, "direct-source", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}

			self := source.Clone()
			self.MetadataOnly = true
			self.UserDefined = map[string]string{"x-amz-meta-replaced": "new"}
			if _, err := obj.CopyObject(ctx, bucket, "direct-source", bucket, "direct-source", self, types.ObjectOptions{}, types.ObjectOptions{CopySourceExpected: &source}); err != nil {
				t.Fatalf("self metadata-only copy: %v", err)
			}
			afterSelf, err := obj.GetObjectInfo(ctx, bucket, "direct-source", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range append([]string{checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.UploadIdentityMetadataKey}, lockKeys...) {
				if afterSelf.UserDefined[key] != source.UserDefined[key] {
					t.Fatalf("self copy lost %s: %q -> %q", key, source.UserDefined[key], afterSelf.UserDefined[key])
				}
			}
			if afterSelf.UserDefined["x-amz-meta-replaced"] != "new" {
				t.Fatalf("self copy metadata replacement lost: %#v", afterSelf.UserDefined)
			}
			if got := afterSelf.UserDefined[types.EventHoldMetadataKey]; got == "" || strings.Contains(got, "2020-01-02T00:00:00Z") || strings.Contains(got, "2020-01-03T00:00:00Z") {
				t.Fatalf("self copy event-hold timestamps not recomputed: %q", got)
			}

			cross := source.Clone()
			cross.PutObjReader = ifMatchBackendReader(t, string(payload))
			if _, err := obj.CopyObject(ctx, bucket, "direct-source", bucket, "direct-target", cross, types.ObjectOptions{}, types.ObjectOptions{}); err != nil {
				t.Fatalf("cross copy: %v", err)
			}
			target, err := obj.GetObjectInfo(ctx, bucket, "direct-target", types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			final, err := checksum.DecodeChecksumMetadata(target.UserDefined[checksum.ChecksumMetadataKey])
			if err != nil || final.Type != checksum.FULL_OBJECT || final.Digest != base64.StdEncoding.EncodeToString(wholeRaw) {
				t.Fatalf("storage cross-copy checksum = %+v / %v, want FULL_OBJECT %q", final, err, base64.StdEncoding.EncodeToString(wholeRaw))
			}
			targetIdentity := target.UserDefined[checksum.UploadIdentityMetadataKey]
			if targetIdentity == "" || targetIdentity == identity {
				t.Fatalf("storage cross-copy identity leaked or missing: %q", targetIdentity)
			}
			decodedIdentity, err := checksum.DecodeUploadIdentity(targetIdentity)
			if err != nil || decodedIdentity.Bucket != bucket || decodedIdentity.Object != "direct-target" {
				t.Fatalf("storage cross-copy fresh identity = %+v / %v", decodedIdentity, err)
			}
			if target.UserDefined[types.EventHoldMetadataKey] != "" {
				t.Fatalf("storage cross-copy leaked event-hold state: %#v", target.UserDefined)
			}
			for _, key := range lockKeys {
				if target.UserDefined[key] != "" {
					t.Fatalf("storage cross-copy leaked object lock metadata %s: %#v", key, target.UserDefined)
				}
			}
			if target.UserDefined[checksum.PartStateMetadataKey] != "" {
				state, err := checksum.DecodePartState(target.UserDefined[checksum.PartStateMetadataKey])
				if err != nil || len(state.Parts) != 1 || state.Parts[0].Size != int64(len(payload)) || state.Type != checksum.FULL_OBJECT {
					t.Fatalf("storage cross-copy stale part state = %+v / %v", state, err)
				}
			}

			lockDestination := map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            "COMPLIANCE",
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339),
				strings.ToLower(xhttp.AmzObjectLockLegalHold):       "OFF",
			}
			lockTarget := "direct-target-lock"
			lockCross := source.Clone()
			lockCross.UserDefined = types.CloneMSS(source.UserDefined)
			lockCross.PutObjReader = ifMatchBackendReader(t, string(payload))
			if _, err := obj.CopyObject(ctx, bucket, "direct-source", bucket, lockTarget, lockCross, types.ObjectOptions{}, types.ObjectOptions{DestinationObjectLockMetadata: lockDestination}); err != nil {
				t.Fatalf("storage destination-lock cross-copy: %v", err)
			}
			lockedTarget, err := obj.GetObjectInfo(ctx, bucket, lockTarget, types.ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for key, want := range lockDestination {
				if got := lockedTarget.UserDefined[key]; got != want {
					t.Fatalf("storage destination lock %s = %q, want %q: %#v", key, got, want, lockedTarget.UserDefined)
				}
			}
		})
	})
}
