// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package server

import (
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/s3api"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	serverauth "github.com/openstor/openstor/pkg/auth"
	xnet "github.com/openstor/openstor/pkg/net"
)

func TestOIDCRevokeTokensProviderRejectsCrossSubjectAndProviderWide(t *testing.T) {
	app, _, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()

	jwksURL, err := url.Parse("https://issuer.example.test/jwks")
	if err != nil {
		t.Fatal(err)
	}
	cfg := openid.Config{ClientID: "console-client", ClaimName: "policy"}
	cfg.DiscoveryDoc.Issuer = "https://issuer.example.test"
	cfg.DiscoveryDoc.AuthEndpoint = "https://issuer.example.test/authorize"
	cfg.DiscoveryDoc.TokenEndpoint = "https://issuer.example.test/token"
	cfg.JWKS.URL = (*xnet.URL)(jwksURL)
	if err := app.iam.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev := app.iam.CurrentOIDCProviderRevision()
	if rev == "" {
		t.Fatal("OIDC provider not active")
	}
	if err := app.iam.SetPolicy("test-oidc-policy", iampolicy.ReadOnly); err != nil {
		t.Fatal(err)
	}

	issueOIDC := func(sub string) auth.Credentials {
		m := map[string]interface{}{
			"exp": time.Now().Add(time.Hour).Unix(),
			"iss": "https://issuer.example.test",
			"sub": sub, "policy": "test-oidc-policy",
			iam.ClaimParentKind: string(iam.ParentKindOIDC),
			iam.ClaimProviderID: "default",
		}
		// Sign initial claims; SetTempUserWithCredentials overwrites lifecycle metadata and re-signs.
		cred, err := serverauth.GetNewCredentialsWithMetadata(m, app.activeCred.SecretKey)
		if err != nil {
			t.Fatal(err)
		}
		cred.ParentUser = iam.OIDCVirtualParent("https://issuer.example.test", "console-client", sub)
		stored, err := app.iam.SetTempUserWithCredentials(cred.AccessKey, cred, "test-oidc-policy", iam.ParentProof{ProviderRevision: rev})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}

	subjectA := issueOIDC("alice-subject")
	subjectB := issueOIDC("bob-subject")
	parentA := subjectA.ParentUser
	parentB := subjectB.ParentUser

	postRevoke := func(cred auth.Credentials, query string) *httptest.ResponseRecorder {
		req, err := newTestSignedRequestV4(http.MethodPost, "http://localhost/openstor/admin/v3/revoke-tokens/oidc"+query, 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{xhttp.AmzSecurityToken: cred.SessionToken})
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Amz-Content-Sha256", emptySHA256)
		rec := httptest.NewRecorder()
		management.ServeHTTP(rec, req)
		return rec
	}

	// 1. Provider-wide revocation by an unprivileged OIDC user must be 403.
	if rec := postRevoke(subjectA, "?providerId=default"); rec.Code != http.StatusForbidden {
		t.Fatalf("OIDC user revoked whole provider: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// 2. Cross-subject revocation by another OIDC user must be 403.
	if rec := postRevoke(subjectA, "?providerId=default&parent="+url.QueryEscape(parentB)); rec.Code != http.StatusForbidden {
		t.Fatalf("OIDC user revoked another subject: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Both sessions remain valid.
	if _, ok := app.iam.TempIdentity(subjectA.AccessKey); !ok {
		t.Fatal("subject A session was revoked by denied request")
	}
	if _, ok := app.iam.TempIdentity(subjectB.AccessKey); !ok {
		t.Fatal("subject B session was revoked by denied request")
	}

	// 3. Exact virtual-parent self revocation succeeds and only affects subject A.
	rec := postRevoke(subjectA, "?providerId=default&parent="+url.QueryEscape(parentA))
	if rec.Code != http.StatusOK {
		t.Fatalf("OIDC self virtual-parent revocation failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, ok := app.iam.TempIdentity(subjectA.AccessKey); ok {
		t.Fatal("subject A session survived self revocation")
	}
	if _, ok := app.iam.TempIdentity(subjectB.AccessKey); !ok {
		t.Fatal("subject B session was revoked by subject A self revocation")
	}
}

func TestRootChildGetUserInfoEnforcesSessionPolicyNotParent(t *testing.T) {
	app, s3Handler, management, cleanup := setupConsoleV3ServerFixture(t)
	defer cleanup()
	if err := app.iam.CreateUser("someuser", admin.UserInfo{SecretKey: "someuser-secret-123456", Status: admin.AccountEnabled}); err != nil {
		t.Fatalf("create target user someuser: %v", err)
	}

	// Root child with inline session policy that allows admin:* on GetUser? Deny admin:GetUser explicitly.
	denyGetUser := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Deny","Action":["admin:GetUser"],"Resource":["arn:aws:s3:::*"]}]}`
	req := signedSTSRequest(t, "Action=AssumeRole&Version=2011-06-15&Policy="+url.QueryEscape(denyGetUser), nil)
	rec := httptest.NewRecorder()
	s3Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("AssumeRole deny GetUser failed: %d %s", rec.Code, rec.Body.String())
	}
	var response s3api.AssumeRoleResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	cred := response.Result.Credentials

	getReq, err := newTestSignedRequestV4(http.MethodGet, "http://localhost/openstor/admin/v3/user-info?accessKey=someuser", 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{xhttp.AmzSecurityToken: cred.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	getReq.Header.Set("X-Amz-Content-Sha256", emptySHA256)
	mrec := httptest.NewRecorder()
	management.ServeHTTP(mrec, getReq)
	if mrec.Code != http.StatusForbidden {
		t.Fatalf("root child bypassed session policy Deny admin:GetUser: status=%d body=%s", mrec.Code, mrec.Body.String())
	}

	// Root child without Deny admin:GetUser should be authorized by owner capability (non-403).
	allowAdmin := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]}]}`
	req = signedSTSRequest(t, "Action=AssumeRole&Version=2011-06-15&Policy="+url.QueryEscape(allowAdmin), nil)
	rec = httptest.NewRecorder()
	s3Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("AssumeRole allow admin failed: %d %s", rec.Code, rec.Body.String())
	}
	response = s3api.AssumeRoleResponse{}
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	cred = response.Result.Credentials
	getReq, err = newTestSignedRequestV4(http.MethodGet, "http://localhost/openstor/admin/v3/user-info?accessKey=someuser", 0, nil, cred.AccessKey, cred.SecretKey, map[string]string{xhttp.AmzSecurityToken: cred.SessionToken})
	if err != nil {
		t.Fatal(err)
	}
	mrec = httptest.NewRecorder()
	management.ServeHTTP(mrec, getReq)
	if mrec.Code != http.StatusOK {
		t.Fatalf("root child with admin:* inline policy must return 200 GetUserInfo for existing user, got %d %s", mrec.Code, mrec.Body.String())
	}
}
