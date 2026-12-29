// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
)

func TestConsoleIAMRelationshipConditionRequiresAllSignedHeaders(t *testing.T) {
	r := httptest.NewRequest(http.MethodPut, "/", nil)
	for _, name := range []string{iamBindingCondition, iamImpactCondition} {
		r.Header.Set(name, strings.Repeat("a", 64))
	}
	r.Header.Set(iamImpactExpires, time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano))
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 SignedHeaders=host;"+strings.ToLower(iamBindingCondition)+", Signature=fake")
	if _, _, _, err := signedRelationshipCondition(r); err == nil {
		t.Fatal("unsigned impact accepted")
	}
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 SignedHeaders=host;"+strings.ToLower(iamBindingCondition)+";"+strings.ToLower(iamImpactCondition)+";"+strings.ToLower(iamImpactExpires)+", Signature=fake")
	if _, _, _, err := signedRelationshipCondition(r); err != nil {
		t.Fatal(err)
	}
	r.Header.Add(iamImpactCondition, strings.Repeat("b", 64))
	if _, _, _, err := signedRelationshipCondition(r); err == nil {
		t.Fatal("ambiguous impact condition accepted")
	}
}

func TestConsoleIAMRelationshipMutationSignedRouter(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	if err := serverState.iam.CreateUser("router-parent", admin.UserInfo{SecretKey: "router-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err := serverState.iam.SetPolicy("router-policy", iampolicy.ReadOnly); err != nil {
		t.Fatal(err)
	}
	binding, _ := serverState.iam.NativeBindings("user", "router-parent")
	relation, _ := serverState.iam.NativeRelationships("user", "router-parent", time.Now())
	path := adminPathPrefix + adminAPIVersionPrefix + "/iam-relationship-bindings?" + url.Values{"kind": {"user"}, "target": {"router-parent"}}.Encode()
	body := []byte(`{"policies":["router-policy"]}`)
	headers := map[string]string{iamBindingCondition: binding.Revision, iamImpactCondition: relation.Revision, iamImpactExpires: relation.ExpiresAt.UTC().Format(time.RFC3339Nano)}
	request, err := newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	// Verify rejection before persistence for malformed transfer declarations
	// and a signed payload whose bytes were altered in transit.
	for _, invalid := range []string{"unknown-length", "oversize", "truncated", "tampered-body", "unsigned-payload"} {
		bad, signErr := newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, headers)
		if signErr != nil {
			t.Fatal(signErr)
		}
		switch invalid {
		case "unknown-length":
			bad.ContentLength = -1
		case "oversize":
			bad.ContentLength = 32*1024 + 1
		case "truncated":
			bad.ContentLength++
		case "tampered-body":
			bad.Body = io.NopCloser(bytes.NewReader([]byte(`{"policies":[]}`)))
			bad.ContentLength = int64(len(`{"policies":[]}`))
		case "unsigned-payload":
			bad.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")
		}
		rejected := httptest.NewRecorder()
		adminAPIHandlers{}.IAMRelationshipBindings(rejected, bad)
		if rejected.Code < 400 {
			t.Fatalf("%s accepted: %d", invalid, rejected.Code)
		}
		current, _ := serverState.iam.NativeBindings("user", "router-parent")
		if current.Revision != binding.Revision {
			t.Fatal("invalid body mutated binding")
		}
	}
	response := httptest.NewRecorder()
	adminAPIHandlers{}.IAMRelationshipBindings(response, request)
	if response.Code != 200 {
		t.Fatalf("coupled signed route failed: %d %s", response.Code, response.Body.String())
	}
	var result iam.RelationshipMutationResult
	if json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Outcome != "confirmed" || len(result.Impact.AffectedAccessKeys) != 1 || result.Impact.AffectedAccessKeys[0] != "router-parent" || len(result.Bindings.Policies) != 1 {
		t.Fatal("confirmed actual impact missing")
	}
	// Replay the stale conditions through the actual signature/router boundary.
	request, err = newTestSignedRequestV4(http.MethodPut, path, int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	adminAPIHandlers{}.IAMRelationshipBindings(response, request)
	if response.Code != 412 {
		t.Fatalf("stale coupled route condition accepted: %d", response.Code)
	}
}
