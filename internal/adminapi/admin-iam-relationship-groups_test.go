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
)

func TestConsoleIAMRelationshipGroupsSignedHandlerAndBodyValidation(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	serverState.iam.AddUsersToGroup("signed-group", nil)
	relation := cmdIAMRelation(t, serverState.iam, "group", "signed-group")
	path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationship-groups?" + url.Values{"kind": {"group"}, "target": {"signed-group"}}.Encode()
	body := []byte(`{"action":"group.disable","target":"signed-group","members":[]}`)
	request, err := newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, map[string]string{iamImpactCondition: relation.Revision, iamImpactExpires: relation.ExpiresAt.UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	adminAPIHandlers{}.IAMRelationshipGroups(response, request)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"status":"disabled"`) {
		t.Fatalf("signed group route contract failed: %d %s", response.Code, response.Body.String())
	}
	for _, body := range []string{`{"action":"group.disable","action":"group.enable","target":"g"}`, `{"action":"group.delete","target":"g","members":["native-user"]}`, `{"action":"group.create","target":"g"}`, `{"action":"group.add-members","target":"g","members":null}`} {
		if _, err := iam.DecodeRelationshipGroupBody([]byte(body)); err == nil {
			t.Fatal("ambiguous or unsupported group body accepted")
		}
	}
}
