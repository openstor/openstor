// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/iam"
	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

func selfCredentialsFixture(t *testing.T) auth.Credentials {
	t.Helper()
	obj, root, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	savedObj, savedIAM, savedNotify, savedCred := newObjectLayerFn(), serverState.iam, serverState.notify, serverState.activeCred
	t.Cleanup(func() {
		_ = obj.Shutdown(context.Background())
		setObjectLayer(savedObj)
		serverState.iam, serverState.notify, serverState.activeCred = savedIAM, savedNotify, savedCred
		removeRoots([]string{root})
	})
	setObjectLayer(obj)
	serverState.notify = newTestNotifySys()
	serverState.activeCred = auth.Credentials{AccessKey: "self-root", SecretKey: "self-root-secret"}
	serverState.iam = newTestIAMSystem()
	serverState.iam.InitStore(obj)
	testIAMEnsureLoaded(serverState.iam)
	user := auth.Credentials{AccessKey: "self-user", SecretKey: "self-original-secret", Status: auth.AccountOn, Groups: []string{"retained-group"}}
	userID := iam.NewUserIdentity(user)
	userID.ParentEpoch = "self-user-epoch"
	testIAMUsers(serverState.iam)[user.AccessKey] = userID
	testIAMGroups(serverState.iam)["retained-group"] = iam.GroupInfo{Status: iam.StatusEnabled}
	testIAMPolicyDocs(serverState.iam)["self-readonly"] = iampolicy.ReadOnly
	testIAMUserPolicy(serverState.iam)[user.AccessKey] = iam.NewMappedPolicy("self-readonly")
	return user
}

func selfCredentialsRequest(t *testing.T, method string, cred auth.Credentials, document string) *http.Request {
	t.Helper()
	var data []byte
	var err error
	if document != "" {
		data, err = admin.EncryptData(cred.SecretKey, []byte(document))
		if err != nil {
			t.Fatal(err)
		}
	}
	headers := map[string]string{}
	if cred.IsTemp() || cred.IsServiceAccount() {
		headers[xhttp.AmzSecurityToken] = cred.SessionToken
	}
	r, err := newTestSignedRequestV4(method, adminPathPrefix+adminAPIVersionPrefix+"/self-credentials", int64(len(data)), bytes.NewReader(data), cred.AccessKey, cred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestSelfCredentialsHTTPContract(t *testing.T) {
	user := selfCredentialsFixture(t)
	api := adminAPIHandlers{}
	get := func(cred auth.Credentials) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		api.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodGet, cred, ""))
		return rec
	}
	info := get(user)
	if info.Code != 200 || info.Header().Get(selfCredentialsHeader) != "v1" {
		t.Fatalf("GET=%d %s", info.Code, info.Body.String())
	}
	var dto selfCredentialsInfo
	if err := json.Unmarshal(info.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.Kind != "iam" || dto.Status != "enabled" || !dto.CanRotateSecret {
		t.Fatalf("GET info=%+v", dto)
	}
	for _, secret := range []string{user.AccessKey, user.SecretKey, "Policy", "sessionToken"} {
		if strings.Contains(info.Body.String(), secret) {
			t.Fatalf("response exposed private field %q", secret)
		}
	}
	for _, doc := range []string{`{"newSecretKey":"valid-replacement","status":"enabled"}`, `{"NewSecretKey":"valid-replacement"}`, `{"newSecretKey":"one-secret","newSecretKey":"two-secret"}`, `{"newSecretKey":"short"}`, `{"newSecretKey":"valid-replacement"} {}`, `{"newSecretKey":"nul-secret\u0000"}`, `{"newSecretKey":"line-secret\r\n"}`, `{"newSecretKey":"orphan-secret\ud800"}`, `{"newSecretKey":"orphan-secret\udc00"}`, "{\"newSecretKey\":\"raw-secret-\xff\"}", `{"newSecretKey":"` + strings.Repeat("界", 43) + `"}`} {
		rec := httptest.NewRecorder()
		api.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodPut, user, doc))
		if rec.Code != 400 {
			t.Fatalf("invalid secret document accepted: status=%d", rec.Code)
		}
		if testIAMUsers(serverState.iam)[user.AccessKey].Credentials.SecretKey != user.SecretKey {
			t.Fatal("invalid secret encoding changed the credential")
		}
	}
	// A valid encrypted envelope with a valid signature over the wrong body
	// digest must not rotate the key. Admin authentication only wraps a reader.
	for _, digest := range []string{strings.Repeat("0", 64), "duplicate"} {
		r := selfCredentialsRequest(t, http.MethodPut, user, `{"newSecretKey":"digest-must-not-save"}`)
		r.Header.Del("Content-Md5")
		if digest == "duplicate" {
			r.Header.Add("X-Amz-Content-Sha256", r.Header.Get("X-Amz-Content-Sha256"))
		} else {
			r.Header.Set("X-Amz-Content-Sha256", digest)
		}
		if err := signRequestV4(r, user.AccessKey, user.SecretKey); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		api.SelfCredentials(rec, r)
		if rec.Code != 400 || get(user).Code != 200 || testIAMUsers(serverState.iam)[user.AccessKey].Credentials.SecretKey != user.SecretKey {
			t.Fatalf("invalid encrypted-body digest accepted: %d", rec.Code)
		}
	}
	root := get(serverState.activeCred)
	if root.Code != 200 || !strings.Contains(root.Body.String(), `"kind":"root"`) || strings.Contains(root.Body.String(), `"canRotateSecret":true`) {
		t.Fatalf("root contract: %d %s", root.Code, root.Body.String())
	}
	rec := httptest.NewRecorder()
	api.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodPut, serverState.activeCred, `{"newSecretKey":"root-new-secret"}`))
	if rec.Code != 403 {
		t.Fatalf("root rotation=%d", rec.Code)
	}
	// The deny applies even though regular users have implicit self permission.
	testIAMPolicyDocs(serverState.iam)["self-denied"] = *parseTestPolicy(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:CreateUser"]}]}`)
	testIAMUserPolicy(serverState.iam)[user.AccessKey] = iam.NewMappedPolicy("self-denied")
	denied := get(user)
	if denied.Code != 200 || strings.Contains(denied.Body.String(), `"canRotateSecret":true`) {
		t.Fatal("explicit deny not reflected")
	}
	rec = httptest.NewRecorder()
	api.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodPut, user, `{"newSecretKey":"self-replacement-secret"}`))
	if rec.Code != 403 {
		t.Fatalf("denied rotation=%d", rec.Code)
	}
	testIAMUserPolicy(serverState.iam)[user.AccessKey] = iam.NewMappedPolicy("self-readonly")
	// Successful rotation has no credentials in its response; old signature dies.
	rec = httptest.NewRecorder()
	api.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodPut, user, `{"newSecretKey":"self-replacement-secret"}`))
	if rec.Code != 204 || rec.Body.Len() != 0 {
		t.Fatalf("rotation=%d %s", rec.Code, rec.Body.String())
	}
	if stale := get(user); stale.Code != 403 {
		t.Fatalf("old secret still authenticates: %d", stale.Code)
	}
	updated := user
	updated.SecretKey = "self-replacement-secret"
	if fresh := get(updated); fresh.Code != 200 {
		t.Fatalf("new secret GET=%d %s", fresh.Code, fresh.Body.String())
	}
	actual := testIAMUsers(serverState.iam)[user.AccessKey].Credentials
	mapped := testIAMUserPolicy(serverState.iam)[user.AccessKey]
	if !reflect.DeepEqual(actual, updated) || !reflect.DeepEqual(mapped, iam.NewMappedPolicy("self-readonly")) {
		t.Fatal("rotation changed status, groups or policy")
	}
}

func TestSelfCredentialsIdentityClasses(t *testing.T) {
	user := selfCredentialsFixture(t)
	for _, service := range []bool{false, true} {
		claims := map[string]interface{}{}
		if service {
			claims[parentClaim] = user.AccessKey
			claims[iamPolicyClaimNameSA()] = "inherited-policy"
		} else {
			claims[expClaim] = time.Now().Add(time.Hour).Unix()
			claims[iamPolicyClaimNameOpenID()] = "self-readonly"
		}
		cred, err := serverauth.GetNewCredentialsWithMetadata(claims, serverState.activeCred.SecretKey)
		if err != nil {
			t.Fatal(err)
		}
		cred.ParentUser = user.AccessKey
		if service {
			testIAMUsers(serverState.iam)[cred.AccessKey] = iam.NewUserIdentity(cred)
		} else {
			cred, err = serverState.iam.SetTempUserWithCredentials(cred.AccessKey, cred, "self-readonly", iam.ParentProof{SecretKey: user.SecretKey})
			if err != nil {
				t.Fatal(err)
			}
		}
		name := "iam"
		if service {
			name = "service"
		}
		rec := httptest.NewRecorder()
		adminAPIHandlers{}.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodGet, cred, ""))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"kind":"`+name+`"`) || strings.Contains(rec.Body.String(), `"canRotateSecret":true`) {
			t.Fatalf("%s GET=%d %s", name, rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		adminAPIHandlers{}.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodPut, cred, `{"newSecretKey":"self-replacement-secret"}`))
		if rec.Code != 403 {
			t.Fatalf("%s rotated secret: %d", name, rec.Code)
		}
	}
	testIAMStoreLock(serverState.iam)
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	start := time.Now()
	err := serverState.iam.RotateSelfSecret(waitCtx, user.AccessKey, user.SecretKey, "while-locked-secret", authz.Args{})
	waitCancel()
	testIAMStoreUnlock(serverState.iam)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("IAM lock ignored cancellation: %v duration=%v", err, time.Since(start))
	}
}

func TestSelfCredentialsRevocationAndUnsupportedTopology(t *testing.T) {
	user := selfCredentialsFixture(t)
	if !serverState.iam.IsAllowed(authz.Args{AccountName: user.AccessKey, Action: iampolicy.CreateUserAdminAction, DenyOnly: true}) {
		t.Fatal("fixture self permission missing")
	}
	testIAMPolicyDocs(serverState.iam)["revoked"] = *parseTestPolicy(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:CreateUser"]}]}`)
	testIAMUserPolicy(serverState.iam)[user.AccessKey] = iam.NewMappedPolicy("revoked")
	if err := serverState.iam.RotateSelfSecret(context.Background(), user.AccessKey, user.SecretKey, "revocation-new-secret", authz.Args{}); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("revoked policy mutation=%v", err)
	}
	testIAMUserPolicy(serverState.iam)[user.AccessKey] = iam.NewMappedPolicy("self-readonly")
	savedDist := globalIsDistErasure
	t.Cleanup(func() { globalIsDistErasure = savedDist })
	for _, topology := range []string{"distributed"} {
		globalIsDistErasure = true
		testIAMSetDistributed(serverState.iam, true)
		rec := httptest.NewRecorder()
		adminAPIHandlers{}.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodGet, user, ""))
		if rec.Code != 200 || strings.Contains(rec.Body.String(), `"canRotateSecret":true`) {
			t.Fatalf("%s GET rotation hint=%d %s", topology, rec.Code, rec.Body.String())
		}
		rec = httptest.NewRecorder()
		adminAPIHandlers{}.SelfCredentials(rec, selfCredentialsRequest(t, http.MethodPut, user, `{"newSecretKey":"topology-new-secret"}`))
		if rec.Code != 403 {
			t.Fatalf("%s PUT=%d", topology, rec.Code)
		}
		if err := serverState.iam.RotateSelfSecret(context.Background(), user.AccessKey, user.SecretKey, "topology-new-secret", authz.Args{}); !errors.Is(err, types.ErrIAMActionNotAllowed) {
			t.Fatalf("%s IAM mutation=%v", topology, err)
		}
	}
	globalIsDistErasure = false
	testIAMSetDistributed(serverState.iam, false)
	actual := testIAMUsers(serverState.iam)[user.AccessKey].Credentials
	if actual.SecretKey != user.SecretKey {
		t.Fatal("rejected operation changed persisted secret")
	}
}
