// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func setupConsoleV3ServerFixture(t *testing.T) (*App, http.Handler, http.Handler, func()) {
	t.Helper()
	obj, fsDir, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	savedObject := newObjectLayerFn()
	savedIAM, savedCred, savedNotify := testApp.iam, testApp.activeCred, testApp.notify
	savedDist, savedErasure := testApp.isDistErasure, testApp.isErasure
	savedConsole := testApp.consoleAddr
	savedManagement := testApp.management
	cleanup := func() {
		setObjectLayer(savedObject)
		testApp.iam, testApp.activeCred, testApp.notify = savedIAM, savedCred, savedNotify
		testApp.isDistErasure, testApp.isErasure = savedDist, savedErasure
		testApp.consoleAddr = savedConsole
		testApp.management = savedManagement
		_ = os.RemoveAll(fsDir)
	}
	setObjectLayer(obj)
	testApp.activeCred = auth.Credentials{AccessKey: "console-root-user", SecretKey: "console-root-secret-key"}
	testApp.notify = newTestNotifySys()
	testApp.isDistErasure, testApp.isErasure = false, false
	testApp.iam = newTestIAMSystem()
	testApp.iam.InitStore(obj)
	testIAMEnsureLoaded(testApp.iam)
	testApp.consoleAddr = "127.0.0.1:9001"
	testApp.management = managementSettings{adminOrigin: "http://127.0.0.1:9001", corsOrigin: "http://127.0.0.1:9001", s3Origin: "http://127.0.0.1:9000", stsOrigin: "http://127.0.0.1:9000", sessionDurationSeconds: 3600}
	testProtocolMu.Lock()
	if err := ensureTestProtocolHandlersLocked(); err != nil {
		testProtocolMu.Unlock()
		cleanup()
		t.Fatal(err)
	}
	testProtocolMu.Unlock()
	app, err := testApp.configureS3ServerHandler(nil)
	if err != nil {
		cleanup()
		t.Fatal(err)
	}
	return testApp, fiberHTTPTestHandler(app), testApp.serveManagement(), cleanup
}

func signedSTSRequest(t *testing.T, body string, headers map[string]string) *http.Request {
	t.Helper()
	if headers == nil {
		headers = map[string]string{}
	}
	headers["Content-Type"] = "application/x-www-form-urlencoded"
	req, err := newTestRequest(http.MethodPost, "http://localhost/", int64(len(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Amz-Content-Sha256", req.Header.Get("x-amz-content-sha256"))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if err := signRequestV4Service(req, testApp.activeCred.AccessKey, testApp.activeCred.SecretKey, "sts"); err != nil {
		t.Fatal(err)
	}
	return req
}

func signRequestV4Service(req *http.Request, accessKey, secretKey, serviceName string) error {
	hashedPayload := req.Header.Get("x-amz-content-sha256")
	currTime := types.UTCNow()
	req.Header.Set("x-amz-date", currTime.Format("20060102T150405Z"))
	headerMap := make(map[string][]string)
	for k, vv := range req.Header {
		if k == "Authorization" || k == "User-Agent" {
			continue
		}
		headerMap[strings.ToLower(k)] = vv
	}
	headers := []string{"host"}
	for k := range headerMap {
		headers = append(headers, k)
	}
	sort.Strings(headers)
	region := testApp.serverRegion
	var buf bytes.Buffer
	for _, k := range headers {
		buf.WriteString(k)
		buf.WriteByte(':')
		if k == "host" {
			buf.WriteString(req.URL.Host)
		} else {
			for idx, v := range headerMap[k] {
				if idx > 0 {
					buf.WriteByte(',')
				}
				buf.WriteString(v)
			}
		}
		buf.WriteByte('\n')
	}
	signedHeaders := strings.Join(headers, ";")
	req.URL.RawQuery = strings.Replace(req.URL.Query().Encode(), "+", "%20", -1)
	canonicalRequest := strings.Join([]string{req.Method, s3EncodePath(req.URL.Path), req.URL.RawQuery, buf.String(), signedHeaders, hashedPayload}, "\n")
	scope := currTime.Format("20060102") + "/" + region + "/" + serviceName + "/aws4_request"
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + currTime.Format("20060102T150405Z") + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	hm := func(key, data []byte) []byte { h := hmac.New(sha256.New, key); h.Write(data); return h.Sum(nil) }
	date := hm([]byte("AWS4"+secretKey), []byte(currTime.Format("20060102")))
	regionHMAC := hm(date, []byte(region))
	serviceHMAC := hm(regionHMAC, []byte(serviceName))
	signingKey := hm(serviceHMAC, []byte("aws4_request"))
	signature := hex.EncodeToString(hm(signingKey, []byte(stringToSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+", SignedHeaders="+signedHeaders+", Signature="+signature)
	return nil
}

func TestRootAssumeRoleIssuesBoundedOwnerChild(t *testing.T) {
	app, s3Handler, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()

	// Out-of-range and legacy seven-day durations are rejected without clamping.
	for _, duration := range []string{"899", "43201", "604800"} {
		req := signedSTSRequest(t, "Action=AssumeRole&Version=2011-06-15&DurationSeconds="+duration, nil)
		rec := httptest.NewRecorder()
		s3Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidParameterValue") {
			t.Fatalf("duration %s accepted: %d %s", duration, rec.Code, rec.Body.String())
		}
	}

	req := signedSTSRequest(t, "Action=AssumeRole&Version=2011-06-15", nil)
	rec := httptest.NewRecorder()
	s3Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root AssumeRole failed: %d %s", rec.Code, rec.Body.String())
	}
	var response s3api.AssumeRoleResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	cred := response.Result.Credentials
	if cred.AccessKey == "" || cred.SecretKey == "" || cred.SessionToken == "" {
		t.Fatalf("incomplete root child: %+v", cred)
	}
	if delta := cred.Expiration.Sub(types.UTCNow()).Seconds(); delta < 3500 || delta > 3700 {
		t.Fatalf("default duration not 3600s: %.0f", delta)
	}
	if _, exists := testIAMUsers(app.iam)[app.activeCred.AccessKey]; exists {
		t.Fatal("root synthetic IAM user was created")
	}
	identity, ok := app.iam.TempIdentity(cred.AccessKey)
	if !ok || identity.ParentKind != iam.ParentKindRoot || identity.ParentEpoch == "" || identity.SessionGeneration == "" || identity.Credentials.ParentUser != app.activeCred.AccessKey {
		t.Fatalf("root identity shape invalid: %+v", identity)
	}

	// Root child can perform S3 and Admin operations without a synthetic user.
	listReq, err := newTestSignedRequestV4(http.MethodGet, "http://localhost/", 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{xhttp.AmzSecurityToken: cred.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s3Handler.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("root child S3 request failed: %d %s", rec.Code, rec.Body.String())
	}
	adminReq, err := newTestSignedRequestV4(http.MethodGet, "http://localhost/openstor/admin/v3/info", 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{xhttp.AmzSecurityToken: cred.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, adminReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("root child Admin request failed: %d %s", rec.Code, rec.Body.String())
	}

	// Inline session policy intersects with owner capability and can explicitly deny.
	policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Deny","Action":["s3:ListAllMyBuckets"],"Resource":["arn:aws:s3:::*"]}]}`
	req = signedSTSRequest(t, "Action=AssumeRole&Version=2011-06-15&Policy="+url.QueryEscape(policy), nil)
	rec = httptest.NewRecorder()
	s3Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root child with session policy failed: %d %s", rec.Code, rec.Body.String())
	}
	response = s3api.AssumeRoleResponse{}
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	restricted := response.Result.Credentials
	listReq, err = newTestSignedRequestV4(http.MethodGet, "http://localhost/", 0, nil, restricted.AccessKey, restricted.SecretKey, map[string]string{xhttp.AmzSecurityToken: restricted.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	s3Handler.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("root inline deny bypassed: %d %s", rec.Code, rec.Body.String())
	}
	adminReq, err = newTestSignedRequestV4(http.MethodGet, "http://localhost/openstor/admin/v3/info", 0, nil, restricted.AccessKey, restricted.SecretKey, map[string]string{xhttp.AmzSecurityToken: restricted.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, adminReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("root inline policy without admin restriction still denied Admin: %d %s", rec.Code, rec.Body.String())
	}
}

func TestS3CORSExactOriginAndManagementExcluded(t *testing.T) {
	_, s3Handler, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()
	origin := "http://127.0.0.1:9001"
	preflight := func(h http.Handler, origin, method string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodOptions, "http://localhost/bucket/key", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", method)
		req.Header.Set("Access-Control-Request-Headers", "authorization,x-amz-date,x-amz-security-token,x-amz-content-sha256,x-amz-checksum-crc32")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := preflight(s3Handler, origin, http.MethodPut)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("exact-origin preflight status=%d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != origin || !strings.Contains(rec.Header().Get("Vary"), "Origin") || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("bad CORS headers: %v", rec.Header())
	}
	for _, header := range []string{"Authorization", "X-Amz-Date", "X-Amz-Security-Token", "X-Amz-Content-Sha256", "X-Amz-Checksum-Crc32"} {
		if !strings.Contains(strings.ToLower(rec.Header().Get("Access-Control-Allow-Headers")), strings.ToLower(header)) {
			t.Fatalf("allow-headers missing %s: %s", header, rec.Header().Get("Access-Control-Allow-Headers"))
		}
	}
	for _, badOrigin := range []string{"null", origin + ".evil.test", "http://evil.test", "http://127.0.0.1:9001.evil"} {
		rec = preflight(s3Handler, badOrigin, http.MethodPut)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("attacker origin %q accepted: %d %v", badOrigin, rec.Code, rec.Header())
		}
	}
	rec = preflight(s3Handler, origin, "TRACE")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed preflight method accepted: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://localhost/openstor/health/live", nil)
	req.Header.Set("Origin", "http://evil.test")
	s3Handler.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("attacker origin saw ACAO")
	}
	// Management listener never mounts S3 CORS.
	rec = preflight(management, origin, http.MethodPut)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("management listener exposed S3 CORS")
	}
	rec = httptest.NewRecorder()
	mgmtReq := httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console/runtime-config.json", nil)
	mgmtReq.Header.Set("Origin", origin)
	management.ServeHTTP(rec, mgmtReq)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Vary") != "" {
		t.Fatal("management runtime-config exposed CORS")
	}
}

func TestEmbeddedConsoleStaticAndSPA(t *testing.T) {
	_, _, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()
	rec := httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "<html") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("console index: %d %q %q", rec.Code, rec.Header().Get("Cache-Control"), rec.Body.String()[:min(80, rec.Body.Len())])
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console/browser/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "<html") {
		t.Fatalf("console route: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console/does-not-exist", nil))
	if rec.Code != http.StatusOK || !strings.Contains(strings.ToLower(rec.Body.String()), "<html") {
		t.Fatalf("SPA fallback: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console/missing.js", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing asset status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console/%2e%2e/%2e%2e/go.mod", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("path traversal status=%d", rec.Code)
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://localhost/openstor/console", nil))
	if rec.Code != http.StatusPermanentRedirect || rec.Header().Get("Location") != "/openstor/console/" {
		t.Fatalf("base redirect: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	management.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://localhost/openstor/console/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("static POST status=%d", rec.Code)
	}
	pinBytes, err := os.ReadFile("../../buildscripts/console-asset.json")
	if err != nil {
		t.Fatal(err)
	}
	var pin struct {
		Version       string `json:"version"`
		SHA256        string `json:"sha256"`
		SourceCommit  string `json:"source_commit"`
		ConsoleCommit string `json:"console_commit"`
		ConsoleRepo   string `json:"console_repository"`
		ConsoleTag    string `json:"console_tag"`
	}
	if err := json.Unmarshal(pinBytes, &pin); err != nil {
		t.Fatal(err)
	}
	assets := ConsoleAssetIdentity()
	if assets["version"] != pin.Version || assets["sha256"] != pin.SHA256 ||
		assets["sourceCommit"] != pin.SourceCommit || assets["consoleCommit"] != pin.ConsoleCommit ||
		assets["consoleRepository"] != pin.ConsoleRepo || assets["consoleTag"] != pin.ConsoleTag {
		t.Fatalf("console asset identity %v does not match pin %+v", assets, pin)
	}
}

func TestManagementSettingsLoopbackHTTPWithWildcardListener(t *testing.T) {
	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "http://127.0.0.1:9001")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "http://127.0.0.1:9000")
	t.Setenv("OPENSTOR_CONSOLE_TRUSTED_PROXIES", "")
	app := &App{
		openStorAddr: ":9000",
		openStorPort: "9000",
		consoleAddr:  ":9001",
		consolePort:  "9001",
	}
	if err := app.loadManagementSettings(); err != nil {
		t.Fatalf("loopback HTTP origins with wildcard container listeners should be allowed: %v", err)
	}
	if app.management.adminOrigin != "http://127.0.0.1:9001" ||
		app.management.s3Origin != "http://127.0.0.1:9000" ||
		app.management.corsOrigin != "http://127.0.0.1:9001" {
		t.Fatalf("unexpected management settings: %+v", app.management)
	}

	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "http://192.0.2.10:9001")
	if err := app.loadManagementSettings(); err == nil || !strings.Contains(err.Error(), "literal loopback") {
		t.Fatalf("non-loopback HTTP Console origin should fail closed, got %v", err)
	}

	t.Setenv("OPENSTOR_CONSOLE_PUBLIC_URL", "https://console.example.com")
	t.Setenv("OPENSTOR_CONSOLE_S3_PUBLIC_URL", "https://s3.example.com")
	if err := app.loadManagementSettings(); err == nil || !strings.Contains(err.Error(), "OPENSTOR_CONSOLE_TRUSTED_PROXIES") {
		t.Fatalf("HTTPS proxy origin without trusted proxies should fail closed, got %v", err)
	}
	t.Setenv("OPENSTOR_CONSOLE_TRUSTED_PROXIES", "172.18.0.0/16")
	if err := app.loadManagementSettings(); err != nil {
		t.Fatalf("HTTPS proxy origin with trusted proxies should be accepted: %v", err)
	}
}
