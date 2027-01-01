// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
)

func TestConsoleIAMRelationshipUserSecretSignedHandler(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	// The Fiber test adapter has a virtual socket without deadline methods.
	// Verify route registration before exercising the real signed Handler directly.
	smoke := httptest.NewRecorder()
	routeApp := fiber.New()
	registerAdminRouterFiber(routeApp, false, true)
	fiberHTTPTestHandler(routeApp).ServeHTTP(smoke, httptest.NewRequest(http.MethodPut, adminPathPrefix+adminAPIVersionPrefix+"/iam-relationship-user-secret?kind=unsupported&target=route-target", nil))
	if smoke.Code != 400 {
		t.Fatalf("secret route absent or bypassed validation: %d", smoke.Code)
	}

	serverState.iam.CreateUser("secret-router-target", admin.UserInfo{SecretKey: "router-original-secret", Status: admin.AccountDisabled})
	binding, _ := serverState.iam.NativeBindings("user", "secret-router-target")
	relation, _ := serverState.iam.NativeRelationships("user", "secret-router-target", time.Now())
	path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationship-user-secret?" + url.Values{"kind": {"user"}, "target": {"secret-router-target"}}.Encode()
	encrypted, err := admin.EncryptData(serverState.activeCred.SecretKey, []byte(`{"newSecretKey":"router-new-secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{iamBindingCondition: binding.Revision, iamImpactCondition: relation.Revision, iamImpactExpires: relation.ExpiresAt.UTC().Format(time.RFC3339Nano)}
	request, err := newTestSignedRequestV4(http.MethodPut, path, int64(len(encrypted)), bytes.NewReader(encrypted), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	adminAPIHandlers{}.IAMRelationshipUserSecret(response, request)
	if response.Code != 200 || strings.Contains(response.Body.String(), "router-new-secret") {
		t.Fatalf("encrypted signed rotation rejected/leaked: %d %s", response.Code, response.Body.String())
	}
	credential := testIAMUsers(serverState.iam)["secret-router-target"].Credentials
	if credential.Status != auth.AccountOff || credential.SecretKey != "router-new-secret" {
		t.Fatal("rotation changed disabled status")
	}
}
