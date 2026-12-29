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
	"github.com/valyala/fasthttp"
)

func TestConsoleIAMRelationshipUserSignedHandler(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	serverState.iam.CreateUser("group-parent", admin.UserInfo{SecretKey: "signed-parent-secret", Status: admin.AccountEnabled})
	path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationship-users?" + url.Values{"kind": {"user"}, "target": {"group-parent"}}.Encode()
	for _, test := range []struct{ action, status string }{{"user.disable", "disabled"}, {"user.enable", "enabled"}, {"user.delete", "deleted"}} {
		r := cmdIAMRelation(t, serverState.iam, "user", "group-parent")
		body := []byte(`{"action":"` + test.action + `","target":"group-parent"}`)
		req, err := newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, map[string]string{iamImpactCondition: r.Revision, iamImpactExpires: r.ExpiresAt.Format(time.RFC3339Nano)})
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		adminAPIHandlers{}.IAMRelationshipUsers(response, req)
		if response.Code != 200 || !strings.Contains(response.Body.String(), `"status":"`+test.status+`"`) || strings.Contains(response.Body.String(), "signed-parent-secret") {
			t.Fatalf("signed handler rejected/leaked: %d %s", response.Code, response.Body.String())
		}
	}
	for _, body := range []string{`{"action":"user.disable","target":"x","policy":""}`, `{"action":"user.delete","target":"x","target":"y"}`, `{"action":"user.rotate","target":"x"}`} {
		if _, err := iam.DecodeRelationshipUserBody([]byte(body)); err == nil {
			t.Fatal("ambiguous/nonstatus body accepted")
		}
	}
	for _, version := range []string{adminAPIVersionPrefix} {
		var h fasthttp.RequestHeader
		h.SetMethod("PUT")
		h.SetRequestURI(adminPathPrefix + version + "/iam-relationship-users?kind=user&target=native")
		cfg := configurationRequestConfig(&h)
		if cfg.ReadTimeout != 15*time.Second || cfg.MaxRequestBodySize != 4096 {
			t.Fatal("user status missing headerbound")
		}
	}
}
