// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
)

func TestSSEGateWhitelistHeadersAndForms(t *testing.T) {
	okCases := []http.Header{
		nil,
		{xhttp.AmzServerSideEncryption: {"AES256"}},
		{xhttp.AmzServerSideEncryptionCustomerAlgorithm: {"AES256"}},
		{xhttp.AmzServerSideEncryptionCustomerAlgorithm: {"AES256"}, xhttp.AmzServerSideEncryptionCustomerKey: {"abc"}, xhttp.AmzServerSideEncryptionCustomerKeyMD5: {"def"}},
	}
	for i, h := range okCases {
		if code := rejectUnsupportedSSEHeaders(h); code != ErrNone {
			t.Fatalf("allowed case %d rejected: %s", i, code)
		}
	}
	badCases := []struct {
		header http.Header
		form   url.Values
	}{
		{header: http.Header{xhttp.AmzServerSideEncryption: {"aws:kms"}}},
		{header: http.Header{xhttp.AmzServerSideEncryption: {"AWS:KMS"}}},
		{header: http.Header{xhttp.AmzServerSideEncryption: {"aws:kms:dsse"}}},
		{header: http.Header{xhttp.AmzServerSideEncryption: {"AES-256"}}},
		{header: http.Header{xhttp.AmzServerSideEncryption: {"aes256"}}},
		{header: http.Header{xhttp.AmzServerSideEncryption: {"AES256", "AES256"}}},
		{header: http.Header{"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": {"key"}}},
		{header: http.Header{"X-Amz-Server-Side-Encryption-Context": {"{}"}}},
		{header: http.Header{"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": {""}, "X-Amz-Server-Side-Encryption-Context": {""}}},
		{header: http.Header{"X-Amz-Server-Side-Encryption-Extra": {"x"}}},
		{form: url.Values{"x-amz-server-side-encryption": {"aws:kms"}}},
		{form: url.Values{"x-amz-server-side-encryption-aws-kms-key-id": {"key"}}},
		{form: url.Values{"x-amz-server-side-encryption-context": {"{}"}}},
		{form: url.Values{"x-amz-server-side-encryption": {"AWS:KMS:DSSE"}}},
	}
	for i, tc := range badCases {
		if tc.header != nil {
			if code := rejectUnsupportedSSEHeaders(tc.header); code != ErrNotImplemented {
				t.Fatalf("unsupported header case %d returned %s", i, code)
			}
			req := httptest.NewRequest(http.MethodPut, "/b/o", nil)
			req.Header = tc.header
			if code := rejectUnsupportedSSERequest(req); code != ErrNotImplemented {
				t.Fatalf("unsupported request case %d returned %s", i, code)
			}
		}
		if tc.form != nil {
			if code := rejectUnsupportedSSEForm(http.Header(tc.form)); code != ErrNotImplemented {
				t.Fatalf("unsupported form case %d returned %s", i, code)
			}
		}
	}
}

func TestSSEGateBucketEncryptionConfig(t *testing.T) {
	valid := `<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
	if _, code := parseBucketSSEConfigGate([]byte(valid)); code != ErrNone {
		t.Fatalf("AES256 bucket config rejected: %s", code)
	}
	for _, body := range []string{
		`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AWS:KMS:DSSE</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm><KMSMasterKeyID>key</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		`<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>unknown</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
	} {
		if _, code := parseBucketSSEConfigGate([]byte(body)); code != ErrNotImplemented {
			t.Fatalf("KMS bucket config returned %s: %s", code, body)
		}
	}
}

func TestSSEGateRejectsBeforeObjectWrite(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		body := "must-not-write"
		headers := map[string]string{
			xhttp.AmzServerSideEncryption:                 "aws:kms",
			"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id": "key-id",
			"X-Amz-Server-Side-Encryption-Context":        "{}",
		}
		req, err := newTestSignedRequestV4(http.MethodPut, "/"+bucket+"/kms-object", int64(len(body)), strings.NewReader(body), credentials.AccessKey, credentials.SecretKey, headers)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s: want 501, got %d: %s", instance, rec.Code, rec.Body.String())
		}
		res, err := obj.ListObjects(context.Background(), bucket, "", "", "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Objects) != 0 {
			t.Fatalf("%s: rejected SSE-KMS request wrote %d objects", instance, len(res.Objects))
		}
	}, []string{"PutObject"})
}

func TestSSEGateRejectsPostFormKMSBeforeWrite(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		now := types.UTCNow()
		policy := buildGenericPolicy(now, credentials.AccessKey, globalServerRegion, bucket, "kms-post", false)
		req, err := newPostRequestV4Generic("", bucket, "kms-post", []byte("must-not-write"), credentials.AccessKey, credentials.SecretKey, globalServerRegion, now, policy, map[string]string{
			"x-amz-server-side-encryption":                "aws:kms",
			"x-amz-server-side-encryption-aws-kms-key-id": "key-id",
		}, false, false)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s: want 501, got %d: %s", instance, rec.Code, rec.Body.String())
		}
		res, err := obj.ListObjects(context.Background(), bucket, "", "", "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Objects) != 0 {
			t.Fatalf("%s: rejected POST KMS request wrote objects", instance)
		}
	}, []string{"PostPolicy"})
}

func TestSSEGateRejectsBucketDefaultKMSBeforeMetadataWrite(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, instance, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		body := `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>key</KMSMasterKeyID></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`
		req, err := newTestSignedRequestV4(http.MethodPut, "/"+bucket+"?encryption=", int64(len(body)), strings.NewReader(body), credentials.AccessKey, credentials.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Fatalf("%s: want 501, got %d: %s", instance, rec.Code, rec.Body.String())
		}
		if _, err := globalBucketMetadataSys.GetSSEConfig(bucket); err == nil {
			t.Fatalf("%s: rejected bucket encryption config persisted metadata", instance)
		}
	}, []string{"PutBucketEncryption"})
}

func TestAdminRemovedPathsReturn404(t *testing.T) {
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	savedObject := newObjectLayerFn()
	savedCred, savedNotify, savedIAM := serverState.activeCred, globalNotificationSys, serverState.iam
	t.Cleanup(func() {
		setObjectLayer(savedObject)
		serverState.activeCred, globalNotificationSys, serverState.iam = savedCred, savedNotify, savedIAM
	})
	setObjectLayer(obj)
	serverState.activeCred = auth.Credentials{AccessKey: "admin-root", SecretKey: "admin-root-secret"}
	globalNotificationSys = &NotificationSys{}
	serverState.iam = newTestIAMSystem()
	serverState.iam.InitStore(obj)
	testIAMEnsureLoaded(serverState.iam)
	a, _, err := configureServerHandlers(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := fiberHTTPTestHandler(a)
	for _, path := range []string{
		"/openstor/admin/v2/info",
		"/openstor/admin/v2/list-canned-policies",
		"/openstor/admin/v3/kms/key/create",
		"/openstor/admin/v3/kms/key/status",
		"/openstor/admin/v3/obdinfo",
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: want 404, got %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestSelectSubresourceReturns501(t *testing.T) {
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	savedObject := newObjectLayerFn()
	t.Cleanup(func() { setObjectLayer(savedObject) })
	setObjectLayer(obj)
	serverState.activeCred = auth.Credentials{AccessKey: "select-root", SecretKey: "select-root-secret"}
	a, _, err := configureServerHandlers(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := fiberHTTPTestHandler(a)
	req, err := newTestSignedRequestV4(http.MethodPost, "/bucket/object?select", 0, nil, serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("want 501, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestSTSLDAPRejectedWith400(t *testing.T) {
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	savedObject := newObjectLayerFn()
	t.Cleanup(func() { setObjectLayer(savedObject) })
	setObjectLayer(obj)
	serverState.activeCred = auth.Credentials{AccessKey: "sts-root", SecretKey: "sts-root-secret"}
	a, _, err := configureServerHandlers(nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := fiberHTTPTestHandler(a)
	form := "Action=AssumeRoleWithLDAPIdentity&Version=2011-06-15&LDAPUsername=user&LDAPPassword=pass"
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidParameterValue") {
		t.Fatalf("want 400 InvalidParameterValue, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestConfigMergeRejectsUnknownAndRemoved(t *testing.T) {
	initHelp()
	unknown := newServerConfig()
	unknown["etcd"] = map[string]config.KVS{config.Default: {{Key: "endpoints", Value: "x"}}}
	if _, err := unknown.Merge(); err == nil {
		t.Fatal("unknown/removed subsystem merged silently")
	}
	invalidKey := newServerConfig()
	invalidKey[config.RegionSubSys][config.Default] = append(invalidKey[config.RegionSubSys][config.Default], config.KV{Key: "legacy_alias", Value: "x"})
	if _, err := invalidKey.Merge(); err == nil {
		t.Fatal("invalid key merged silently")
	}
}
