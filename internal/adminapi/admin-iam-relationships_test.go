// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
)

func TestConsoleIAMRelationshipsSignedReadAuthorization(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	if err := serverState.iam.CreateUser("relations-reader", admin.UserInfo{SecretKey: "relations-reader-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err := serverState.iam.AddUsersToGroup("relations-empty", nil); err != nil {
		t.Fatal(err)
	}
	request := func(credential auth.Credentials) *httptest.ResponseRecorder {
		path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationships?" + url.Values{"kind": {"group"}, "target": {"relations-empty"}}.Encode()
		r, err := newTestSignedRequestV4(http.MethodGet, path, 0, bytes.NewReader(nil), credential.AccessKey, credential.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		bed.router.ServeHTTP(response, r)
		return response
	}
	reader := testIAMUsers(serverState.iam)["relations-reader"].Credentials
	denied := request(reader)
	if denied.Code != 403 || denied.Header().Get(iamRelationshipsCapability) != "" {
		t.Fatalf("unauthorized read advertised relations: %d", denied.Code)
	}
	var policy iampolicy.Policy
	json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:GetGroup"],"Resource":["arn:aws:s3:::*"]}]}`), &policy)
	serverState.iam.SetPolicy("relations-read", policy)
	serverState.iam.PolicyDBSet(reader.AccessKey, "relations-read", false)
	denied = request(reader)
	if denied.Code != 403 {
		t.Fatal("detail reader received child access keys without list permission")
	}
	json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:GetGroup","admin:ListUsers"],"Resource":["arn:aws:s3:::*"]}]}`), &policy)
	serverState.iam.SetPolicy("relations-read", policy)
	allowed := request(reader)
	if allowed.Code != 200 || allowed.Header().Get(iamRelationshipsCapability) != "v1" {
		t.Fatalf("authorized signed relations rejected: %d %s", allowed.Code, allowed.Body.String())
	}
	var snapshot iam.RelationshipsSnapshot
	if json.Unmarshal(allowed.Body.Bytes(), &snapshot) != nil || snapshot.AffectedAccessKeys == nil || len(snapshot.AffectedAccessKeys) != 0 {
		t.Fatal("server did not preserve known-empty")
	}
	serverState.iam.PolicyDBSet(reader.AccessKey, "", false)
	denied = request(reader)
	if denied.Code != 403 || denied.Header().Get(iamRelationshipsCapability) != "" {
		t.Fatal("revoked reader retained relation capability")
	}
}

func TestConsoleIAMServiceRelationshipsRequireServicePermission(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	for _, key := range []string{"service-reader", "service-parent"} {
		if err := serverState.iam.CreateUser(key, admin.UserInfo{SecretKey: key + "-secret", Status: admin.AccountEnabled}); err != nil {
			t.Fatal(err)
		}
	}
	_, err = serverState.iam.NewServiceAccount(ctx, "service-parent", nil, iam.NewServiceAccountOpts{AccessKey: "service-child", SecretKey: "service-child-secret"})
	if err != nil {
		t.Fatal(err)
	}
	reader := testIAMUsers(serverState.iam)["service-reader"].Credentials
	for _, servicePermission := range []bool{false, true} {
		actions := `"admin:GetUser","admin:ListUsers"`
		if servicePermission {
			actions += `,"admin:ListServiceAccounts"`
		}
		policy, err := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":[` + actions + `],"Resource":["arn:aws:s3:::*"]}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := serverState.iam.SetPolicy("service-relations-read", *policy); err != nil {
			t.Fatal(err)
		}
		if err := serverState.iam.PolicyDBSet(reader.AccessKey, "service-relations-read", false); err != nil {
			t.Fatal(err)
		}
		path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationships?" + url.Values{"kind": {"service-account"}, "target": {"service-child"}}.Encode()
		r, err := newTestSignedRequestV4(http.MethodGet, path, 0, bytes.NewReader(nil), reader.AccessKey, reader.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		bed.router.ServeHTTP(response, r)
		if !servicePermission && (response.Code != 403 || response.Header().Get(iamRelationshipsCapability) != "") {
			t.Fatal("regular-user reader received service identity")
		}
		if servicePermission && response.Code != 200 {
			t.Fatalf("service reader rejected: %d %s", response.Code, response.Body.String())
		}
	}
}
