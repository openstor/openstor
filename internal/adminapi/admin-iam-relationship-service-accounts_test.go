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

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
)

func TestConsoleIAMRelationshipServiceSignedEncryptedHandler(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	if err := serverState.iam.CreateUser("group-parent", admin.UserInfo{SecretKey: "signed-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if _, err := serverState.iam.NewServiceAccount(ctx, "group-parent", nil, iam.NewServiceAccountOpts{AccessKey: "managed-service", SecretKey: "signed-child-secret"}); err != nil {
		t.Fatal(err)
	}
	relation := cmdIAMRelation(t, serverState.iam, "service-account", "managed-service")
	body, err := admin.EncryptData(serverState.activeCred.SecretKey, []byte(`{"action":"service-account.rotate","target":"managed-service","newSecretKey":"signed-new-child-secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationship-service-accounts?" + url.Values{"kind": {"service-account"}, "target": {"managed-service"}}.Encode()
	request, err := newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, map[string]string{iamImpactCondition: relation.Revision, iamImpactExpires: relation.ExpiresAt.Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	adminAPIHandlers{}.IAMRelationshipServiceAccounts(response, request)
	if response.Code != 200 || strings.Contains(response.Body.String(), "signed-new-child-secret") || strings.Contains(response.Body.String(), "sessionToken") {
		t.Fatalf("signed secret mutation rejected/leaked: %d %s", response.Code, response.Body.String())
	}
	for _, body := range []string{`{"action":"service-account.enable","target":"x","policy":""}`, `{"action":"service-account.rotate","target":"x","newSecretKey":null}`, `{"action":"service-account.policy","target":"x","policy":""}`, `{"action":"service-account.delete","target":"x","target":"y"}`} {
		if _, err := iam.DecodeRelationshipServiceBody([]byte(body)); err == nil {
			t.Fatal("ambiguous/action-inappropriate body accepted")
		}
	}
}
