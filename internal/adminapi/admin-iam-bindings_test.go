// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
)

func TestConsoleIAMBindingsRequiresSignedRevisionAndNativeMode(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	if err := serverState.iam.CreateUser("binding-user", admin.UserInfo{SecretKey: "binding-user-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	query := url.Values{"kind": {"user"}, "target": {"binding-user"}}
	request, err := buildAdminRequest(query, http.MethodGet, "/iam-policy-bindings", 0, bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	bed.router.ServeHTTP(recorder, request)
	if recorder.Code != 200 || recorder.Header().Get(iamBindingCapability) != "v1" {
		t.Fatalf("missing capability: %d %s", recorder.Code, recorder.Body.String())
	}
	var binding iam.BindingSnapshot
	if json.Unmarshal(recorder.Body.Bytes(), &binding) != nil || binding.Kind != "user" || binding.Target != "binding-user" || !binding.Conditional || len(binding.Revision) != 64 {
		t.Fatal("binding reply is not the expected JSON protocol")
	}
	for _, capability := range []struct{ route, header, flag string }{{"/iam-create", "X-OpenStor-IAM-Create", "createOnly"}, {"/iam-user-secret", "X-OpenStor-IAM-User-Secret", "secretOnly"}} {
		capRequest, err := buildAdminRequest(query, http.MethodGet, capability.route, 0, bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		capResponse := httptest.NewRecorder()
		bed.router.ServeHTTP(capResponse, capRequest)
		var fields map[string]json.RawMessage
		var flag bool
		if capResponse.Code != 200 || capResponse.Header().Get(capability.header) != "v1" || json.Unmarshal(capResponse.Body.Bytes(), &fields) != nil || json.Unmarshal(fields[capability.flag], &flag) != nil || !flag {
			t.Fatalf("%s reply is not the expected JSON capability: %d", capability.route, capResponse.Code)
		}
	}
	revision := recorder.Header().Get(iamBindingRevision)
	body := []byte(`{"policies":[]}`)
	request, err = buildAdminRequest(query, http.MethodPut, "/iam-policy-bindings", int64(len(body)), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(iamBindingCondition, revision) // Intentionally added after signing.
	recorder = httptest.NewRecorder()
	bed.router.ServeHTTP(recorder, request)
	if recorder.Code != 400 && recorder.Code != 403 {
		t.Fatalf("unsigned condition accepted: %d %s", recorder.Code, recorder.Body.String())
	}
	// Check topology eligibility without changing the mode of the live erasure
	// backend: its background workers also consult globalIsDistErasure.
	if !iam.SupportedFor(serverState.iam, false, false) {
		t.Fatal("native single-writer store did not advertise CAS")
	}
	for _, topology := range []struct {
		name                       string
		distributed, externalStore bool
	}{
		{"distributed", true, false},
		{"etcd", false, true},
		{"distributed-etcd", true, true},
	} {
		if iam.SupportedFor(serverState.iam, topology.distributed, topology.externalStore) {
			t.Fatalf("%s process lock advertised as CAS", topology.name)
		}
	}
}
