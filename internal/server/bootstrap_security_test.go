/*
 * OpenStor Cloud Storage, (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
)

// These tests pin down the CVE-2023-28432 hardening of the bootstrap REST
// surface. Before the fix, VerifyHandler replied to any caller with the
// cluster topology (OpenStorPlatform / OpenStorRuntime / OpenStorEndpoints).
// After the fix, VerifyHandler must require the same inter-node JWT that
// peer-rest / storage-rest / lock-rest already validate via
// storageServerRequestValidate, while HealthHandler must remain anonymous
// (it returns no body and is used as a liveness probe).
//
// The handlers are plain net/http handlers, so the tests drive them with
// httptest directly rather than spinning up the Fiber app: wrapInternalHandler
// is auth-irrelevant (it only adds tracing) and exercising the handler
// in isolation removes a class of false positives that come from middleware
// short-circuiting before the auth gate runs.

func newBootstrapTestRequest() *http.Request {
	// The production caller is bootstrapRESTClient.callWithContext, which
	// passes values=nil and produces an empty URL.RawQuery. The audience
	// inside the inter-node JWT must match RawQuery, so reproduce that
	// shape here.
	req := httptest.NewRequest(http.MethodPost, "/openstor/bootstrap/v1/verify", nil)
	req.URL.RawQuery = ""
	return req
}

func setBootstrapAuth(req *http.Request, token, requestTime string) {
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-OpenStor-Time", requestTime)
}

// TestBootstrapVerifyRejectsAnonymous covers the headline CVE-2023-28432
// case: a caller with no Authorization header MUST be rejected with 403 and
// MUST NOT receive the cluster topology fields.
func TestBootstrapVerifyRejectsAnonymous(t *testing.T) {
	srv := &bootstrapRESTServer{app: testApp}
	req := newBootstrapTestRequest()
	rec := httptest.NewRecorder()

	srv.VerifyHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for anonymous bootstrap verify, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "OpenStorPlatform") || strings.Contains(body, "OpenStorEndpoints") || strings.Contains(body, "OpenStorRuntime") {
		t.Fatalf("anonymous response leaked cluster topology fields: %q", body)
	}
	if !strings.Contains(body, errNoAuthToken.Error()) {
		t.Fatalf("expected body to contain %q, got %q", errNoAuthToken.Error(), body)
	}
}

// TestBootstrapVerifyRejectsForgedToken proves that signing the JWT with a
// secret that does not match testApp.activeCred.SecretKey yields 403. This
// closes the obvious bypass attempt of "send any HS512 token".
func TestBootstrapVerifyRejectsForgedToken(t *testing.T) {
	srv := &bootstrapRESTServer{app: testApp}

	forged, err := authenticateNode(testApp.activeCred.AccessKey, "wrong-secret-key-not-the-active-one", "")
	if err != nil {
		t.Fatalf("authenticateNode failed: %v", err)
	}
	req := newBootstrapTestRequest()
	setBootstrapAuth(req, forged, types.UTCNow().Format(time.RFC3339))
	rec := httptest.NewRecorder()

	srv.VerifyHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for forged-token bootstrap verify, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "OpenStorPlatform") || strings.Contains(body, "OpenStorEndpoints") || strings.Contains(body, "OpenStorRuntime") {
		t.Fatalf("forged-token response leaked cluster topology fields: %q", body)
	}
}

// TestBootstrapVerifyRejectsTimeSkew covers the 15-minute skew window
// enforced by storageServerRequestValidate. A token signed correctly but
// presented with X-OpenStor-Time 30 minutes in the past must still be
// rejected, so a leaked token cannot be replayed indefinitely.
func TestBootstrapVerifyRejectsTimeSkew(t *testing.T) {
	srv := &bootstrapRESTServer{app: testApp}

	token := newAuthToken("")
	skewed := types.UTCNow().Add(-30 * time.Minute).Format(time.RFC3339)

	req := newBootstrapTestRequest()
	setBootstrapAuth(req, token, skewed)
	rec := httptest.NewRecorder()

	srv.VerifyHandler(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for skewed bootstrap verify, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "OpenStorPlatform") || strings.Contains(body, "OpenStorEndpoints") || strings.Contains(body, "OpenStorRuntime") {
		t.Fatalf("skewed response leaked cluster topology fields: %q", body)
	}
}

// TestBootstrapVerifyAcceptsValidNodeToken pins the success-path invariant.
// A token from newAuthToken("") (the exact form bootstrapRESTClient sends)
// plus a fresh X-OpenStor-Time MUST yield 200 and a decodable
// ServerSystemConfig. If this test ever fails after the harden, legitimate
// inter-node verifyServerSystemConfig will start failing in production.
func TestBootstrapVerifyAcceptsValidNodeToken(t *testing.T) {
	srv := &bootstrapRESTServer{app: testApp}

	token := newAuthToken("")
	req := newBootstrapTestRequest()
	setBootstrapAuth(req, token, types.UTCNow().Format(time.RFC3339))
	rec := httptest.NewRecorder()

	srv.VerifyHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid node-token bootstrap verify, got %d (body=%q, errHdr=%q)", rec.Code, rec.Body.String(), rec.Header().Get("X-OpenStor-Bootstrap-Error"))
	}
	var got ServerSystemConfig
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil {
		t.Fatalf("response body is not a valid ServerSystemConfig JSON: %v (body=%q)", err, rec.Body.String())
	}
	if got.OpenStorPlatform == "" {
		t.Fatalf("decoded ServerSystemConfig has empty OpenStorPlatform; the success-path response shape changed: %+v", got)
	}
}

// TestBootstrapHealthRemainsAnonymous locks down the deliberate decision
// that HealthHandler stays anonymous after the CVE-2023-28432 fix. It is a
// no-body endpoint used by external liveness probes and load balancers, and
// is not part of the disclosure surface. If somebody later wraps it in
// storageServerRequestValidate, this test will fire and force a conscious
// decision.
func TestBootstrapHealthRemainsAnonymous(t *testing.T) {
	srv := &bootstrapRESTServer{app: testApp}
	req := httptest.NewRequest(http.MethodPost, "/openstor/bootstrap/v1/health", nil)
	rec := httptest.NewRecorder()

	srv.HealthHandler(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for anonymous bootstrap health, got %d (body=%q)", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HealthHandler must remain a no-body endpoint, got %q", rec.Body.String())
	}
}

func TestBootstrapRuntimeAppBinding(t *testing.T) {
	client := testApp.newBootstrapRESTClient(types.Endpoint{URL: &url.URL{Scheme: "http", Host: "127.0.0.1:9000"}})
	if client.app != testApp {
		t.Fatalf("bootstrap client app = %p, want %p", client.app, testApp)
	}
	srv := &bootstrapRESTServer{app: testApp}
	if srv.app != testApp {
		t.Fatalf("bootstrap server app = %p, want %p", srv.app, testApp)
	}
}
