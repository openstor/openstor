// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/valyala/fasthttp"
)

type serviceCreationGate struct {
	reader           io.Reader
	entered, release chan struct{}
	started          bool
}

func (g *serviceCreationGate) Read(p []byte) (int, error) {
	if !g.started {
		g.started = true
		close(g.entered)
		<-g.release
	}
	return g.reader.Read(p)
}

func (g *serviceCreationGate) Close() error { return nil }

func TestNativeServiceCreationSignedInFlightFreshness(t *testing.T) {
	for _, change := range []string{"none", "root-native", "parent-disable", "parent-delete", "parent-recreate", "actor-secret", "actor-status", "group-deny"} {
		t.Run(change, func(t *testing.T) {
			skipIfWindowsAdminErasureTestBed(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			bed, err := prepareAdminErasureTestBed(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer bed.TearDown()
			serverState.iam.InitStore(bed.objLayer)
			if err = serverState.iam.CreateUser("signed-native", admin.UserInfo{SecretKey: "signed-native-secret", Status: admin.AccountEnabled}); err != nil {
				t.Fatal(err)
			}
			var base iampolicy.Policy
			if err = json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::*/*"]}]}`), &base); err != nil {
				t.Fatal(err)
			}
			if err = serverState.iam.SetPolicy("create-base", base); err != nil {
				t.Fatal(err)
			}
			if err = serverState.iam.PolicyDBSet("signed-native", "create-base", false); err != nil {
				t.Fatal(err)
			}
			actor := testIAMUsers(serverState.iam)["signed-native"].Credentials
			if strings.HasPrefix(change, "parent-") || change == "root-native" {
				actor = serverState.activeCred
			}
			data, err := json.Marshal(admin.AddServiceAccountReq{TargetUser: "signed-native", AccessKey: "new-signed-service", SecretKey: "new-signed-secret"})
			if err != nil {
				t.Fatal(err)
			}
			body, err := admin.EncryptData(actor.SecretKey, data)
			if err != nil {
				t.Fatal(err)
			}
			relation, err := serverState.iam.NativeRelationships("user", "signed-native", time.Now())
			if err != nil {
				t.Fatal(err)
			}
			req, err := newTestSignedRequestV4(http.MethodPut, adminPathPrefix+adminAPIVersionPrefix+"/add-service-account", int64(len(body)), bytes.NewReader(body), actor.AccessKey, actor.SecretKey, map[string]string{iamServiceCreationCapability: "v1", iamImpactCondition: relation.Revision, iamImpactExpires: relation.ExpiresAt.Format(time.RFC3339Nano)})
			if err != nil {
				t.Fatal(err)
			}
			gate := &serviceCreationGate{reader: req.Body, entered: make(chan struct{}), release: make(chan struct{})}
			req.Body = gate
			response := httptest.NewRecorder()
			done := make(chan struct{})
			go func() { defer close(done); adminAPIHandlers{}.AddServiceAccount(response, req) }()
			select {
			case <-gate.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("handler did not reach authenticated body")
			}
			switch change {
			case "parent-disable", "actor-status":
				err = serverState.iam.SetUserStatus("signed-native", admin.AccountDisabled)
			case "parent-delete":
				err = serverState.iam.DeleteUser("signed-native")
			case "parent-recreate":
				err = serverState.iam.DeleteUser("signed-native")
				if err == nil {
					err = serverState.iam.CreateUser("signed-native", admin.UserInfo{SecretKey: "signed-native-secret", Status: admin.AccountEnabled})
				}
			case "actor-secret":
				err = serverState.iam.SetUserSecretKey("signed-native", "changed-secret")
			case "group-deny":
				var p *iampolicy.Policy
				p, err = iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:CreateServiceAccount"],"Resource":["arn:aws:s3:::*"]}]}`))
				if err == nil {
					err = serverState.iam.SetPolicy("create-deny", *p)
				}
				if err == nil {
					err = serverState.iam.AddUsersToGroup("create-denied-group", []string{"signed-native"})
				}
				if err == nil {
					err = serverState.iam.PolicyDBSet("create-denied-group", "create-deny", true)
				}
			}
			close(gate.release)
			<-done
			if err != nil {
				t.Fatal(err)
			}
			if change == "none" || change == "root-native" {
				if response.Code != 200 || response.Header().Get(iamServiceCreationCapability) != "v1" {
					t.Fatalf("fresh signed self create: %d %s", response.Code, response.Body.String())
				}
			} else {
				if response.Code < 400 {
					t.Fatalf("stale signed create accepted %s: %d", change, response.Code)
				}
				if _, exists := testIAMUsers(serverState.iam)["new-signed-service"]; exists {
					t.Fatal("rejected request persisted child")
				}
			}
		})
	}
}

func TestNativeServiceCreationMarkerRequiresSignatureAndSingleVersion(t *testing.T) {
	for _, test := range []struct {
		values []string
		signed string
		ok     bool
	}{{[]string{"v1"}, "host;x-openstor-iam-service-creation", true}, {[]string{"v1"}, "host", false}, {[]string{"v2"}, "host;x-openstor-iam-service-creation", false}, {[]string{"v1", "v1"}, "host;x-openstor-iam-service-creation", false}} {
		req := httptest.NewRequest(http.MethodPut, "/", nil)
		req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=test, SignedHeaders="+test.signed+", Signature=test")
		for _, value := range test.values {
			req.Header.Add(iamServiceCreationCapability, value)
		}
		if (signedNativeServiceCreation(req) == nil) != test.ok {
			t.Fatal("marker signature/version ambiguity accepted")
		}
	}
}

func TestNativeServiceCreationHeaderTransportLimits(t *testing.T) {
	for _, version := range []string{adminAPIVersionPrefix} {
		var h fasthttp.RequestHeader
		h.SetMethod("PUT")
		h.SetRequestURI(adminPathPrefix + version + "/add-service-account")
		if configurationRequestLimit(&h) != 0 {
			t.Fatal("legacy creation transport changed")
		}
		h.Set(iamServiceCreationCapability, "v1")
		config := configurationRequestConfig(&h)
		if config.ReadTimeout != 15*time.Second || config.MaxRequestBodySize != 32*1024 {
			t.Fatal("protected creation missing header bound")
		}
	}
	req := httptest.NewRequest(http.MethodPut, "/", nil)
	req.ContentLength = 32*1024 + 1
	if _, err := readProtectedServiceCreation(context.Background(), req, "secret"); err == nil {
		t.Fatal("oversize protected body accepted")
	}
}

func TestNativeServiceCreationProtectedSignedCollisionZeroWrite(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	if err = serverState.iam.CreateUser("collision-parent", admin.UserInfo{SecretKey: "collision-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.CreateUser("collision-user", admin.UserInfo{SecretKey: "collision-user-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if _, err = serverState.iam.NewServiceAccount(ctx, "collision-parent", nil, iam.NewServiceAccountOpts{AccessKey: "collision-service", SecretKey: "collision-service-secret"}); err != nil {
		t.Fatal(err)
	}
	testIAMUsers(serverState.iam)["collision-sts"] = iam.NewUserIdentity(auth.Credentials{AccessKey: "collision-sts", SecretKey: "collision-sts-secret", ParentUser: "collision-parent", SessionToken: "test-sts-token", Expiration: time.Now().Add(time.Hour), Status: auth.AccountOn})
	const longNativeKey = "rel-12345678-unrelated"
	if len(longNativeKey) <= 20 {
		t.Fatal("fixture must exceed service credential key length")
	}
	if err = serverState.iam.CreateUser(longNativeKey, admin.UserInfo{SecretKey: "collision-long-native-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"collision-parent", "collision-user", longNativeKey, "collision-service", "collision-sts", serverState.activeCred.AccessKey} {
		t.Run(key, func(t *testing.T) {
			relation, err := serverState.iam.NativeRelationships("user", "collision-parent", time.Now())
			before, hashErr := serverState.iam.NativeRelationshipsRevision()
			if err != nil || hashErr != nil {
				t.Fatal(err, hashErr)
			}
			rootBefore := serverState.activeCred
			data, err := json.Marshal(admin.AddServiceAccountReq{TargetUser: "collision-parent", AccessKey: key, SecretKey: "overwriting-secret"})
			if err != nil {
				t.Fatal(err)
			}
			body, err := admin.EncryptData(serverState.activeCred.SecretKey, data)
			if err != nil {
				t.Fatal(err)
			}
			req, err := newTestSignedRequestV4(http.MethodPut, adminPathPrefix+adminAPIVersionPrefix+"/add-service-account", int64(len(body)), bytes.NewReader(body), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, map[string]string{iamServiceCreationCapability: "v1", iamImpactCondition: relation.Revision, iamImpactExpires: relation.ExpiresAt.Format(time.RFC3339Nano)})
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			adminAPIHandlers{}.AddServiceAccount(response, req)
			want := http.StatusPreconditionFailed
			if key == serverState.activeCred.AccessKey {
				want = http.StatusForbidden
			}
			if response.Code != want {
				t.Fatalf("existing namespace not explicitly rejected: %d want %d", response.Code, want)
			}
			if want == http.StatusPreconditionFailed && !strings.Contains(response.Body.String(), `"Code":"PreconditionFailed"`) {
				t.Fatal("absence CAS failed with ambiguous code")
			}
			after, err := serverState.iam.NativeRelationshipsRevision()
			if err != nil || after != before || rootBefore.SecretKey != serverState.activeCred.SecretKey || rootBefore.AccessKey != serverState.activeCred.AccessKey {
				t.Fatal("collision changed existing namespace or root")
			}
			if response.Header().Get(iamServiceCreationCapability) != "" || strings.Contains(response.Body.String(), "overwriting-secret") {
				t.Fatal("rejected creation acknowledged or leaked credential")
			}
		})
	}
}
