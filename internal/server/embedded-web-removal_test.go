/*
 * OpenStor Cloud Storage, (C) 2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/xl"

	jwtgo "github.com/golang-jwt/jwt/v5"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	xjwt "github.com/openstor/openstor/internal/jwt"
	"github.com/openstor/openstor/internal/storage/types"
)

func TestEmbeddedWebRemovalReservedRPCNamespaces(t *testing.T) {
	for _, path := range []string{
		xl.StorageRESTPrefix + "/mnt/data" + xl.StorageRESTVersionPrefix + xl.StorageRESTMethodHealth,
		xl.PeerRESTPrefix + xl.PeerRESTVersionPrefix + xl.PeerRESTMethodHealth,
		xl.LockRESTPrefix + xl.LockRESTVersionPrefix + xl.LockRESTMethodHealth,
		bootstrapRESTPrefix + bootstrapRESTVersionPrefix + bootstrapRESTMethodHealth,
	} {
		if !guessIsRPCReq(httptest.NewRequest(http.MethodPost, path, nil)) {
			t.Errorf("retained node namespace rejected: %s", path)
		}
	}
	for _, path := range []string{"/openstor/webrpc", "/openstor/zip", "/openstor/lock-evil/v6/health", "/openstor/storage-evil/file"} {
		if guessIsRPCReq(httptest.NewRequest(http.MethodPost, path, nil)) {
			t.Errorf("non-node path bypasses reserved-bucket protection: %s", path)
		}
	}
}

// Use the production S3 and native management handlers so removed routes stay
// absent from both listeners.
func TestEmbeddedWebRemovalProtocolRoutes(t *testing.T) {
	savedObject := newObjectLayerFn()
	savedIAM, savedCred, savedNotification := testApp.iam, testApp.activeCred, testApp.notify
	savedDist, savedErasure := testApp.isDistErasure, testApp.isErasure
	savedConsole := testApp.consoleAddr
	t.Cleanup(func() {
		setObjectLayer(savedObject)
		testApp.iam, testApp.activeCred, testApp.notify = savedIAM, savedCred, savedNotification
		testApp.isDistErasure, testApp.isErasure = savedDist, savedErasure
		testApp.consoleAddr = savedConsole
	})
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	setObjectLayer(obj)
	testApp.activeCred = auth.Credentials{AccessKey: "protocol-root", SecretKey: "protocol-root-secret"}
	testApp.notify = newTestNotifySys()
	testApp.isDistErasure, testApp.isErasure = false, false
	testApp.iam = newTestIAMSystem()
	testApp.iam.InitStore(obj)
	testIAMEnsureLoaded(testApp.iam)
	t.Setenv(EnvPrometheusAuthType, "jwt")
	testProtocolMu.Lock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		testProtocolMu.Unlock()
		t.Fatal(err)
	}
	testProtocolMu.Unlock()
	testApp.consoleAddr = "127.0.0.1:9001"
	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "http://127.0.0.1:9001")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "http://127.0.0.1:9000")
	if err := testApp.loadManagementSettings(); err != nil {
		t.Fatal(err)
	}

	a, err := testApp.configureS3ServerHandler(nil)
	if err != nil {
		t.Fatal(err)
	}
	s3 := fiberHTTPTestHandler(a)
	management := testApp.serveManagement()

	for _, h := range []http.Handler{s3, management} {
		for _, route := range []struct{ method, path string }{
			{http.MethodGet, "/openstor/"},
			{http.MethodGet, "/openstor/index_bundle.js"},
			{http.MethodGet, "/openstor/login"},
			{http.MethodPost, "/openstor/webrpc"},
			{http.MethodPut, "/openstor/upload/bucket/object"},
			{http.MethodGet, "/openstor/download/bucket/object?token=legacy"},
			{http.MethodPost, "/openstor/zip?token=legacy"},
		} {
			req := httptest.NewRequest(route.method, route.path, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"web.Login"}`))
			req.Header.Set("User-Agent", "Mozilla/5.0")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code < 400 || rec.Header().Get("Location") != "" || strings.Contains(strings.ToLower(rec.Body.String()), "<html") {
				t.Errorf("legacy %s %s available: code=%d body=%q", route.method, route.path, rec.Code, rec.Body.String())
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/openstor/health/live", nil))
		if rec.Code != http.StatusOK {
			t.Errorf("health removed: %d %s", rec.Code, rec.Body.String())
		}
	}

	// S3 listener serves S3/STS/health/metrics only.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	if err := signRequestV4(req, testApp.activeCred.AccessKey, testApp.activeCred.SecretKey); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s3.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ListAllMyBucketsResult") {
		t.Errorf("S3 list removed: %d %s", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("Action=AssumeRoleWithWebIdentity&Version=invalid"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	s3.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "MissingParameter") {
		t.Errorf("STS route removed: %d %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{prometheusMetricsV2ClusterPath, prometheusMetricsV2NodePath} {
		rec = httptest.NewRecorder()
		s3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, openstorReservedBucketPath+path, nil))
		if rec.Code != http.StatusForbidden {
			t.Errorf("metrics auth route %s changed: %d", path, rec.Code)
		}
	}
	// S3 must never mount Admin or Console runtime bootstrap.
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, "/openstor/admin/v3/info"},
		{http.MethodGet, consoleRuntimeConfigPath},
	} {
		rec = httptest.NewRecorder()
		s3.ServeHTTP(rec, httptest.NewRequest(route.method, route.path, nil))
		if rec.Code == http.StatusOK {
			t.Errorf("S3 listener unexpectedly serves %s", route.path)
		}
	}

	// Management listener serves Admin and public runtime bootstrap, not S3.
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/openstor/admin/v3/info", nil))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		t.Errorf("Admin auth route removed: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, consoleRuntimeConfigPath, nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("runtime bootstrap invalid: %d %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/crossdomain.xml", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("management crossdomain must be absent: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/?list-type=2", nil)
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	if err := signRequestV4(req, testApp.activeCred.AccessKey, testApp.activeCred.SecretKey); err != nil {
		t.Fatal(err)
	}
	management.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "ListAllMyBucketsResult") {
		t.Error("management listener served S3")
	}
}

func TestEmbeddedWebRemovalMetricsBearerAuthentication(t *testing.T) {
	// The Web adapter previously owned this parser by name. Pin issuer, expiry
	// and signature verification independently of metric collector state.
	old := testApp.activeCred
	testApp.activeCred = auth.Credentials{AccessKey: "metrics-root", SecretKey: "metrics-root-secret"}
	t.Cleanup(func() { testApp.activeCred = old })
	h := AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, tc := range []struct {
		name, issuer, secret string
		expiry               time.Time
		want                 int
	}{
		{"valid", "prometheus", testApp.activeCred.SecretKey, types.UTCNow().Add(time.Hour), http.StatusNoContent},
		{"wrong-issuer", "console", testApp.activeCred.SecretKey, types.UTCNow().Add(time.Hour), http.StatusForbidden},
		{"missing-issuer", "", testApp.activeCred.SecretKey, types.UTCNow().Add(time.Hour), http.StatusForbidden},
		{"expired", "prometheus", testApp.activeCred.SecretKey, types.UTCNow().Add(-time.Hour), http.StatusForbidden},
		{"forged", "prometheus", "wrong-secret", types.UTCNow().Add(time.Hour), http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := xjwt.NewMapClaims()
			claims.SetAccessKey(testApp.activeCred.AccessKey)
			claims.SetExpiry(tc.expiry)
			if tc.issuer != "" {
				claims.MapClaims["iss"] = tc.issuer
			}
			token, err := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims).SignedString([]byte(tc.secret))
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/openstor/v2/metrics/cluster", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				body, _ := io.ReadAll(rec.Result().Body)
				t.Errorf("want %d got %d: %s", tc.want, rec.Code, body)
			}
		})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/openstor/v2/metrics/cluster", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("anonymous metrics changed: %d", rec.Code)
	}
}
