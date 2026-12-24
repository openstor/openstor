/*
 * OpenStor Cloud Storage, (C) 2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"github.com/openstor/openstor/internal/storage/xl"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	jwtgo "github.com/dgrijalva/jwt-go"
	xjwt "github.com/openstor/openstor/internal/jwt"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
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

// Use the production server/gateway routers so stripping Web routes cannot
// accidentally remove management, STS, metrics or the separate listener.
func TestEmbeddedWebRemovalProtocolRoutes(t *testing.T) {
	savedObject := newObjectLayerFn()
	savedIAM, savedCred, savedNotification := serverState.iam, serverState.activeCred, globalNotificationSys
	savedDist, savedErasure := globalIsDistErasure, globalIsErasure
	savedConsole := globalOpenStorConsoleAddr
	t.Cleanup(func() {
		setObjectLayer(savedObject)
		serverState.iam, serverState.activeCred, globalNotificationSys = savedIAM, savedCred, savedNotification
		globalIsDistErasure, globalIsErasure = savedDist, savedErasure
		globalOpenStorConsoleAddr = savedConsole
	})
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fsDir)
	setObjectLayer(obj)
	serverState.activeCred = auth.Credentials{AccessKey: "protocol-root", SecretKey: "protocol-root-secret"}
	globalNotificationSys = &NotificationSys{}
	globalIsDistErasure, globalIsErasure = false, false
	serverState.iam = newTestIAMSystem()
	serverState.iam.InitStore(obj)
	testIAMEnsureLoaded(serverState.iam)
	t.Setenv(EnvPrometheusAuthType, "jwt")

	for _, split := range []bool{false, true} {
		name := "server"
		if split {
			name += "-split"
		}
		t.Run(name, func(t *testing.T) {
			globalOpenStorConsoleAddr = ""
			if split {
				globalOpenStorConsoleAddr = "127.0.0.1:9001"
			}
			a, b, err := configureServerHandlers(nil)
			if err != nil {
				t.Fatal(err)
			}
			s3 := fiberHTTPTestHandler(a)
			management := http.Handler(nil)
			if b != nil {
				management = fiberHTTPTestHandler(b)
			}
			if split && management == nil {
				t.Fatal("management listener removed")
			}
			if !split {
				management = s3
			}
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
			req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
			if err := signRequestV4(req, serverState.activeCred.AccessKey, serverState.activeCred.SecretKey); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			s3.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ListAllMyBucketsResult") {
				t.Errorf("S3 list removed: %d %s", rec.Code, rec.Body.String())
			}
			rec = httptest.NewRecorder()
			management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/openstor/admin/v3/info", nil))
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
				t.Errorf("Admin auth route removed: %d %s", rec.Code, rec.Body.String())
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
		})
	}
}

func TestEmbeddedWebRemovalMetricsBearerAuthentication(t *testing.T) {
	// The Web adapter previously owned this parser by name. Pin issuer, expiry
	// and signature verification independently of metric collector state.
	old := serverState.activeCred
	serverState.activeCred = auth.Credentials{AccessKey: "metrics-root", SecretKey: "metrics-root-secret"}
	t.Cleanup(func() { serverState.activeCred = old })
	h := AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	for _, tc := range []struct {
		name, issuer, secret string
		expiry               time.Time
		want                 int
	}{
		{"valid", "prometheus", serverState.activeCred.SecretKey, types.UTCNow().Add(time.Hour), http.StatusNoContent},
		{"wrong-issuer", "console", serverState.activeCred.SecretKey, types.UTCNow().Add(time.Hour), http.StatusForbidden},
		{"missing-issuer", "", serverState.activeCred.SecretKey, types.UTCNow().Add(time.Hour), http.StatusForbidden},
		{"expired", "prometheus", serverState.activeCred.SecretKey, types.UTCNow().Add(-time.Hour), http.StatusForbidden},
		{"forged", "prometheus", "wrong-secret", types.UTCNow().Add(time.Hour), http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := xjwt.NewMapClaims()
			claims.SetAccessKey(serverState.activeCred.AccessKey)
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
