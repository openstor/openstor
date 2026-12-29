// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func TestConditionalCopyCapability(t *testing.T) {
	object := newObjectLayerFn()
	distributed := globalIsDistErasure
	t.Cleanup(func() {
		setObjectLayer(object)
		globalIsDistErasure = distributed
	})
	for _, test := range []struct {
		name        string
		object      types.ObjectLayer
		distributed bool
		want        bool
	}{
		{name: "filesystem", object: &fs.FSObjects{}, want: true},
		{name: "single-pool", object: &xl.ErasureServerPools{ServerPools: []*xl.ErasureSets{{}}}, want: true},
		{name: "multiple-pools", object: &xl.ErasureServerPools{ServerPools: []*xl.ErasureSets{{}, {}}}},
		{name: "distributed", object: &fs.FSObjects{}, distributed: true},
		{name: "uninitialized"},
	} {
		t.Run(test.name, func(t *testing.T) {
			setObjectLayer(test.object)
			globalIsDistErasure = test.distributed
			if got := conditionalCopyWritesSupported(); got != test.want {
				t.Fatalf("capability=%v want %v", got, test.want)
			}
			response := httptest.NewRecorder()
			setCommonHeaders(response)
			if got := response.Header().Get(conditionalCopyWritesHeader) == "v1"; got != test.want {
				t.Fatalf("advertised=%v want %v", got, test.want)
			}
			if err := checkConditionalCopyOptions(types.ObjectOptions{RequireNewObject: true}); (err == nil) != test.want {
				t.Fatalf("object-layer support: %v", err)
			}
		})
	}
}

func TestConditionalCopyConditionValidation(t *testing.T) {
	setObjectLayer(&fs.FSObjects{})
	globalIsDistErasure = false
	t.Cleanup(func() { setObjectLayer(nil); globalIsDistErasure = false })

	for _, test := range []struct {
		name      string
		values    []string
		match     string
		version   bool
		imported  bool
		unsigned  bool
		anonymous bool
		code      APIErrorCode
	}{
		{name: "none"},
		{name: "create", values: []string{"*"}},
		{name: "match", match: `"opaque"`},
		{name: "mixed", values: []string{"*"}, match: `"opaque"`, code: ErrInvalidRequest},
		{name: "empty", values: []string{""}, code: ErrNotImplemented},
		{name: "etag", values: []string{`"opaque"`}, code: ErrNotImplemented},
		{name: "list", values: []string{"*,*"}, code: ErrNotImplemented},
		{name: "duplicate", values: []string{"*", "*"}, code: ErrNotImplemented},
		{name: "destination-version", values: []string{"*"}, version: true, code: ErrNotImplemented},
		{name: "imported", values: []string{"*"}, imported: true, code: ErrNotImplemented},
		{name: "unsigned", values: []string{"*"}, unsigned: true, code: ErrUnsignedHeaders},
		{name: "anonymous", values: []string{"*"}, anonymous: true, code: ErrAccessDenied},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := newTestRequest(http.MethodPut, "/bucket/destination", 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, value := range test.values {
				request.Header.Add(xhttp.IfNoneMatch, value)
			}
			if test.match != "" {
				request.Header.Set(xhttp.IfMatch, test.match)
			}
			if test.version {
				request.URL.RawQuery = "versionId="
			}
			if test.imported {
				request.Header.Set(xhttp.OpenStorSourceMTime, "2026-11-28T00:00:00Z")
			}
			if err := signRequestV4(request, "minioadmin", "minioadmin"); err != nil {
				t.Fatal(err)
			}
			if test.unsigned {
				request.Header.Set(xhttp.Authorization, strings.ReplaceAll(request.Header.Get(xhttp.Authorization), ";if-none-match", ""))
				request.Header.Set(xhttp.Authorization, strings.ReplaceAll(request.Header.Get(xhttp.Authorization), ";if-match", ""))
			}
			if test.anonymous {
				request.Header.Del(xhttp.Authorization)
			}
			var opts types.ObjectOptions
			if code := setObjectCopyWriteConditions(request, &opts); code != test.code {
				t.Fatalf("code=%v want %v", code, test.code)
			}
			if opts.RequireNewObject != (test.name == "create") {
				t.Fatalf("condition applied to invalid/unconditional request: %+v", opts)
			}
			if test.name == "match" && (opts.IfMatch == nil || opts.IfMatch.ETag != "opaque") {
				t.Fatalf("destination If-Match not applied: %+v", opts.IfMatch)
			}
			if test.name != "match" && opts.IfMatch != nil {
				t.Fatalf("unexpected If-Match applied: %+v", opts)
			}
		})
	}
	if err := checkConditionalCopyOptions(types.ObjectOptions{IfMatch: &types.ObjectIfMatchCondition{ETag: "opaque"}}); err != nil {
		t.Fatalf("supported destination If-Match rejected: %v", err)
	}
	if err := checkConditionalCopyOptions(types.ObjectOptions{RequireNewObject: true, VersionID: "null"}); err == nil {
		t.Fatal("object layer accepted an explicit-version create-only condition")
	}
}

func TestConditionalCopyBackend(t *testing.T) {
	ExecObjectLayerTest(t, func(obj types.ObjectLayer, instance string, _ TestErrHandler) {
		t.Run(instance, func(t *testing.T) {
			ctx := context.Background()
			const bucket = "conditional-copy"
			if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
				t.Fatal(err)
			}
			source, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "source bytes"), types.ObjectOptions{UserDefined: map[string]string{"x-amz-meta-description": "preserved"}})
			if err != nil {
				t.Fatal(err)
			}
			copyTo := func(key string, opts types.ObjectOptions) error {
				info := source.Clone()
				info.PutObjReader = ifMatchBackendReader(t, "source bytes")
				_, err := obj.CopyObject(ctx, bucket, "source", bucket, key, info, types.ObjectOptions{}, opts)
				return err
			}
			const writers = 8
			errs := make([]error, writers)
			var wg sync.WaitGroup
			for i := range writers {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errs[i] = copyTo("concurrent", types.ObjectOptions{RequireNewObject: true})
				}(i)
			}
			wg.Wait()
			var successes int
			for _, err := range errs {
				if err == nil {
					successes++
				} else if !types.IsErrPreconditionFailed(err) {
					t.Fatalf("unexpected concurrent copy error: %v", err)
				}
			}
			if successes != 1 {
				t.Fatalf("concurrent copies succeeded %d times, want 1", successes)
			}
			copied := ifMatchBackendContents(t, obj, bucket, "concurrent", "source bytes")
			if copied.UserDefined["x-amz-meta-description"] != "preserved" {
				t.Fatal("conditional copy lost source metadata")
			}
			if _, err := obj.PutObject(ctx, bucket, "empty", ifMatchBackendReader(t, ""), types.ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := copyTo("empty", types.ObjectOptions{RequireNewObject: true}); !types.IsErrPreconditionFailed(err) {
				t.Fatalf("empty destination overwritten: %v", err)
			}
			ifMatchBackendContents(t, obj, bucket, "empty", "")
			for _, metadataOnly := range []bool{false, true} {
				info := source.Clone()
				info.MetadataOnly = metadataOnly
				info.UserDefined = map[string]string{"x-amz-meta-description": "must not replace"}
				info.PutObjReader = ifMatchBackendReader(t, "must not replace")
				_, err := obj.CopyObject(ctx, bucket, "source", bucket, "source", info, types.ObjectOptions{}, types.ObjectOptions{RequireNewObject: true})
				if !types.IsErrPreconditionFailed(err) {
					t.Fatalf("self-copy metadataOnly=%v: %v", metadataOnly, err)
				}
			}
			ifMatchBackendContents(t, obj, bucket, "source", "source bytes")
			lock := obj.NewNSLock(bucket, "caller-owned")
			lockedCtx, err := lock.GetLock(ctx, globalOperationTimeout)
			if err != nil {
				t.Fatal(err)
			}
			info := source.Clone()
			info.PutObjReader = ifMatchBackendReader(t, "source bytes")
			_, err = obj.CopyObject(lockedCtx, bucket, "source", bucket, "caller-owned", info, types.ObjectOptions{}, types.ObjectOptions{RequireNewObject: true, NoLock: true})
			lock.Unlock()
			if err != nil {
				t.Fatalf("copy reentered caller-owned lock: %v", err)
			}
			ifMatchBackendContents(t, obj, bucket, "caller-owned", "source bytes")
		})
	})
}

func TestAPIConditionalCopy(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		ctx := context.Background()
		source, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "source bytes"), types.ObjectOptions{UserDefined: map[string]string{
			"x-amz-meta-description": "preserved", xhttp.AmzObjectTagging: "kind=source", "content-type": "text/plain",
		}})
		if err != nil {
			t.Fatal(err)
		}
		copyRequest := func(key string, headers map[string]string) *http.Request {
			t.Helper()
			request, err := newTestSignedRequestV4(http.MethodPut, getCopyObjectURL("", bucket, key), 0, nil,
				credentials.AccessKey, credentials.SecretKey, headers)
			if err != nil {
				t.Fatal(err)
			}
			return request
		}
		for _, test := range []struct {
			name, target, sourceCondition string
			status                        int
		}{
			{"create", "target", source.ETag, http.StatusOK},
			{"existing", "target", source.ETag, http.StatusPreconditionFailed},
			{"changed-source", "changed-source", "stale", http.StatusPreconditionFailed},
			{"self-copy", "source", source.ETag, http.StatusPreconditionFailed},
			{"source-only-independent", "source-only", source.ETag, http.StatusOK},
		} {
			t.Run(instance+"/"+test.name, func(t *testing.T) {
				headers := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/source", xhttp.AmzCopySourceIfMatch: `"` + test.sourceCondition + `"`}
				if test.name != "source-only-independent" {
					headers[xhttp.IfNoneMatch] = "*"
				}
				if test.name == "self-copy" {
					headers[xhttp.AmzMetadataDirective] = "REPLACE"
					headers["X-Amz-Meta-Description"] = "must not replace"
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, copyRequest(test.target, headers))
				if response.Code != test.status {
					t.Fatalf("copy status=%d want %d: %s", response.Code, test.status, response.Body.String())
				}
				if conditionalMatchResponseHeader(response.Header(), conditionalCopyWritesHeader) != "v1" {
					t.Fatal("production response omitted conditional-copy capability")
				}
				if test.status == http.StatusOK {
					copied := ifMatchBackendContents(t, obj, bucket, test.target, "source bytes")
					if copied.UserDefined["x-amz-meta-description"] != "preserved" || copied.UserTags != "kind=source" || copied.ContentType != "text/plain" {
						t.Fatalf("copy changed source metadata: %+v", copied)
					}
				} else if test.name == "changed-source" {
					if _, err := obj.GetObjectInfo(ctx, bucket, test.target, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
						t.Fatalf("failed source condition created target: %v", err)
					}
				}
				ifMatchBackendContents(t, obj, bucket, "source", "source bytes")
			})
		}
		// Adding an unsigned destination condition must not create the object.
		request := copyRequest("unsigned", map[string]string{xhttp.AmzCopySource: "/" + bucket + "/source"})
		request.Header.Set(xhttp.IfNoneMatch, "*")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "<Code>AccessDenied</Code>") {
			t.Fatalf("unsigned conditional copy accepted: %d %s", response.Code, response.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "unsigned", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("unsigned condition created target: %v", err)
		}
	}, nil)
}

func TestAPIConditionalCopyAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		source, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "protected source"), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: "environment=prod"}})
		if err != nil {
			t.Fatal(err)
		}
		serverState.iam.InitStore(obj)
		const user, password = "conditional-copy-user", "conditional-copy-secret"
		if err := serverState.iam.CreateUser(user, admin.UserInfo{SecretKey: password, Status: admin.AccountEnabled}); err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			name     string
			source   string
			put, get bool
			tag      string
			want     int
		}{
			{name: "both", source: "source", put: true, get: true, want: http.StatusOK},
			{name: "put-only", source: "source", put: true, want: http.StatusForbidden},
			{name: "get-only", source: "source", get: true, want: http.StatusForbidden},
			{name: "matching-source-tag", source: "source", put: true, get: true, tag: "prod", want: http.StatusOK},
			{name: "wrong-source-tag", source: "source", put: true, get: true, tag: "dev", want: http.StatusForbidden},
			{name: "missing-source-without-get", source: "missing", put: true, want: http.StatusForbidden},
		} {
			t.Run(instance+"/"+test.name, func(t *testing.T) {
				var statements []string
				if test.put {
					statements = append(statements, `{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::`+bucket+`/`+test.name+`"]}`)
				}
				if test.get {
					condition := ""
					if test.tag != "" {
						condition = `,"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"` + test.tag + `"}}`
					}
					statements = append(statements, `{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/source"]`+condition+`}`)
				}
				policy, err := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`))
				if err != nil {
					t.Fatal(err)
				}
				if err := serverState.iam.SetPolicy("conditional-copy-policy", *policy); err != nil {
					t.Fatal(err)
				}
				if err := serverState.iam.PolicyDBSet(user, "conditional-copy-policy", false); err != nil {
					t.Fatal(err)
				}
				request, err := newTestSignedRequestV4(http.MethodPut, "/"+bucket+"/"+test.name, 0, nil, user, password, map[string]string{
					xhttp.AmzCopySource: "/" + bucket + "/" + test.source, xhttp.AmzCopySourceIfMatch: `"` + source.ETag + `"`, xhttp.IfNoneMatch: "*",
				})
				if err != nil {
					t.Fatal(err)
				}
				response := httptest.NewRecorder()
				router.ServeHTTP(response, request)
				if response.Code != test.want {
					t.Fatalf("copy status=%d want %d: %s", response.Code, test.want, response.Body.String())
				}
				if test.want == http.StatusOK {
					ifMatchBackendContents(t, obj, bucket, test.name, "protected source")
				} else {
					if _, err := obj.GetObjectInfo(ctx, bucket, test.name, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
						t.Fatalf("unauthorized copy created target: %v", err)
					}
					conditionalMatchMetadataHeadersAbsent(t, response)
				}
			})
		}
	}, nil)
}

func TestAPIConditionalCopyVersions(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		if instance == FSTestStr {
			return // FS cannot enable bucket versioning.
		}
		ctx := context.Background()
		configure := func(status string) {
			t.Helper()
			if err := globalBucketMetadataSys.Update(bucket, bucketVersioningConfig, []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>`+status+`</Status></VersioningConfiguration>`)); err != nil {
				t.Fatal(err)
			}
		}
		configure("Enabled")
		old, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "selected history"), types.ObjectOptions{Versioned: true})
		if err != nil || old.VersionID == "" {
			t.Fatalf("historical source: %+v / %v", old, err)
		}
		if _, err := obj.PutObject(ctx, bucket, "source", ifMatchBackendReader(t, "current source"), types.ObjectOptions{Versioned: true}); err != nil {
			t.Fatal(err)
		}
		copyTo := func(want int) types.ObjectInfo {
			t.Helper()
			request, err := newTestSignedRequestV4(http.MethodPut, "/"+bucket+"/target", 0, nil, credentials.AccessKey, credentials.SecretKey, map[string]string{
				xhttp.AmzCopySource: "/" + bucket + "/source?versionId=" + old.VersionID, xhttp.AmzCopySourceIfMatch: `"` + old.ETag + `"`, xhttp.IfNoneMatch: "*",
			})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != want {
				t.Fatalf("versioned copy status=%d want %d: %s", response.Code, want, response.Body.String())
			}
			return ifMatchBackendContents(t, obj, bucket, "target", "selected history")
		}
		first := copyTo(http.StatusOK)
		if first.VersionID == "" {
			t.Fatal("copy into a versioned bucket did not create a version")
		}
		copyTo(http.StatusPreconditionFailed)
		if _, err := obj.DeleteObject(ctx, bucket, "target", types.ObjectOptions{Versioned: true}); err != nil {
			t.Fatal(err)
		}
		second := copyTo(http.StatusOK)
		if second.VersionID == "" || second.VersionID == first.VersionID {
			t.Fatal("copy over a current delete marker did not create a new version")
		}
		configure("Suspended")
		if _, err := obj.DeleteObject(ctx, bucket, "target", types.ObjectOptions{VersionSuspended: true}); err != nil {
			t.Fatal(err)
		}
		suspended := copyTo(http.StatusOK)
		if suspended.VersionID != "" && suspended.VersionID != types.NullVersionID {
			t.Fatalf("suspended copy created a non-null version: %s", suspended.VersionID)
		}
		for _, version := range []string{first.VersionID, second.VersionID} {
			if _, err := obj.GetObjectInfo(ctx, bucket, "target", types.ObjectOptions{VersionID: version}); err != nil {
				t.Fatalf("conditional copy removed a previous version %s: %v", version, err)
			}
		}
	}, nil)
}

func TestAPIConditionalCopyEncryption(t *testing.T) {
	ExecObjectLayerAPITest(t, func(_ types.ObjectLayer, instance, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		oldKMS, oldTLS := GlobalKMS, globalIsTLS
		GlobalKMS, globalIsTLS = conditionalMatchTestKMS(t), true
		defer func() { GlobalKMS, globalIsTLS = oldKMS, oldTLS }()
		for _, mode := range []string{"S3", "SSEC"} {
			t.Run(instance+"/"+mode, func(t *testing.T) {
				source, target := "encrypted-"+mode, "encrypted-copy-"+mode
				headers := map[string]string{xhttp.AmzServerSideEncryption: xhttp.AmzEncryptionAES, "X-Amz-Meta-Description": "preserved"}
				readHeaders := map[string]string{}
				if mode == "SSEC" {
					delete(headers, xhttp.AmzServerSideEncryption)
					customer := bytes.Repeat([]byte{3}, 32)
					digest := md5.Sum(customer)
					readHeaders[xhttp.AmzServerSideEncryptionCustomerAlgorithm] = xhttp.AmzEncryptionAES
					readHeaders[xhttp.AmzServerSideEncryptionCustomerKey] = base64.StdEncoding.EncodeToString(customer)
					readHeaders[xhttp.AmzServerSideEncryptionCustomerKeyMD5] = base64.StdEncoding.EncodeToString(digest[:])
					for key, value := range readHeaders {
						headers[key] = value
					}
				}
				send := func(method, key, body string, headers map[string]string) *httptest.ResponseRecorder {
					t.Helper()
					request, err := newTestSignedRequestV4(method, "/"+bucket+"/"+key, int64(len(body)), strings.NewReader(body), credentials.AccessKey, credentials.SecretKey, headers)
					if err != nil {
						t.Fatal(err)
					}
					response := httptest.NewRecorder()
					router.ServeHTTP(response, request)
					if response.Code != http.StatusOK {
						t.Fatalf("%s %s: %d %s", method, key, response.Code, response.Body.String())
					}
					return response
				}
				send(http.MethodPut, source, "encrypted source bytes", headers)
				before := send(http.MethodGet, source, "", readHeaders)
				headers[xhttp.IfNoneMatch] = "*"
				headers[xhttp.AmzCopySource] = "/" + bucket + "/" + source
				headers[xhttp.AmzCopySourceIfMatch] = conditionalMatchResponseHeader(before.Header(), xhttp.ETag)
				if mode == "SSEC" {
					headers[xhttp.AmzServerSideEncryptionCopyCustomerAlgorithm] = readHeaders[xhttp.AmzServerSideEncryptionCustomerAlgorithm]
					headers[xhttp.AmzServerSideEncryptionCopyCustomerKey] = readHeaders[xhttp.AmzServerSideEncryptionCustomerKey]
					headers[xhttp.AmzServerSideEncryptionCopyCustomerKeyMD5] = readHeaders[xhttp.AmzServerSideEncryptionCustomerKeyMD5]
				}
				copied := send(http.MethodPut, target, "", headers)
				var result CopyObjectResponse
				if err := xml.Unmarshal(copied.Body.Bytes(), &result); err != nil || result.ETag == "" {
					t.Fatalf("invalid copy acknowledgement: %s / %v", copied.Body.String(), err)
				}
				after := send(http.MethodGet, target, "", readHeaders)
				if after.Body.String() != "encrypted source bytes" || conditionalMatchResponseHeader(after.Header(), "X-Amz-Meta-Description") != "preserved" {
					t.Fatal("conditional copy changed decrypted bytes or metadata")
				}
				if types.CanonicalizeETag(result.ETag) != types.CanonicalizeETag(conditionalMatchResponseHeader(after.Header(), xhttp.ETag)) {
					t.Fatalf("copy response ETag does not identify encrypted target: %s", result.ETag)
				}
			})
		}
	}, nil)
}
