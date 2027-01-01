package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/storage/types"
)

func TestCreateOnlyUserAtomicConflictAndCreateOnlyPermission(t *testing.T) {
	setupAdminRegressionIAM(t)

	// Create a regular user with ONLY admin:CreateUser policy (no admin:ListUsers).
	callerCred := auth.Credentials{AccessKey: "creator-only", SecretKey: "creator-only-secret-123", Status: auth.AccountOn}
	if err := serverState.iam.CreateUser(callerCred.AccessKey, admin.UserInfo{SecretKey: callerCred.SecretKey, Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	testIAMPolicyDocs(serverState.iam)["create-only-no-list"] = *parseTestPolicy(t,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`)
	testIAMUserPolicy(serverState.iam)[callerCred.AccessKey] = iam.NewMappedPolicy("create-only-no-list")

	// First createOnly=true succeeds even without admin:ListUsers.
	uinfo := admin.UserInfo{SecretKey: "target-new-secret-123456", Status: admin.AccountEnabled}
	body, _ := json.Marshal(uinfo)
	rec := adminHTTPDo(t, http.MethodPut, "/openstor/admin/v3/add-user?accessKey=brand-new-target&createOnly=true", nil, mustEncrypt(t, callerCred.SecretKey, body), callerCred)
	if rec.Code != http.StatusOK {
		t.Fatalf("createOnly user creation with CreateUser-only permission should succeed (200), got %d %s", rec.Code, rec.Body.String())
	}
	before := testIAMUsers(serverState.iam)["brand-new-target"]
	if before.Credentials.SecretKey != "target-new-secret-123456" {
		t.Fatalf("unexpected stored secret after create: %q", before.Credentials.SecretKey)
	}

	// Second createOnly=true for same name returns 409 and leaves secret & epoch untouched.
	uinfo2 := admin.UserInfo{SecretKey: "attacker-other-secret-999", Status: admin.AccountEnabled}
	body2, _ := json.Marshal(uinfo2)
	rec2 := adminHTTPDo(t, http.MethodPut, "/openstor/admin/v3/add-user?accessKey=brand-new-target&createOnly=true", nil, mustEncrypt(t, callerCred.SecretKey, body2), callerCred)
	if rec2.Code != http.StatusConflict || !strings.Contains(rec2.Body.String(), "UserAlreadyExists") {
		t.Fatalf("duplicate createOnly must return 409 UserAlreadyExists, got %d %s", rec2.Code, rec2.Body.String())
	}
	after := testIAMUsers(serverState.iam)["brand-new-target"]
	if after.Credentials.SecretKey != before.Credentials.SecretKey || after.ParentEpoch != before.ParentEpoch {
		t.Fatalf("duplicate createOnly modified existing user secret/epoch: before=%+v after=%+v", before.Credentials, after.Credentials)
	}

	// Without createOnly (CLI/SDK upsert contract) update still works for authorized admin (root).
	rec3 := adminHTTPDo(t, http.MethodPut, "/openstor/admin/v3/add-user?accessKey=brand-new-target", nil, mustEncrypt(t, serverState.activeCred.SecretKey, body2), serverState.activeCred)
	if rec3.Code != http.StatusOK {
		t.Fatalf("default upsert AddUser should still succeed for authorized admin: %d %s", rec3.Code, rec3.Body.String())
	}
}

func mustEncrypt(t *testing.T, secret string, plain []byte) []byte {
	t.Helper()
	b, err := admin.EncryptData(secret, plain)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type loadFailOnlyPeer struct {
	AdminPeer
	loadCalled int
}

func (p *loadFailOnlyPeer) LoadUserWithContext(context.Context, string, bool) []NotificationPeerErr {
	p.loadCalled++
	return []NotificationPeerErr{{Err: errors.New("injected redundant load failure")}}
}

func TestParentPropagationUsesInvalidateParentOnlyNotRedundantLoad(t *testing.T) {
	setupAdminRegressionIAM(t)
	h := testAdminHandler()
	peer := &loadFailOnlyPeer{AdminPeer: adminPeerStub{}}
	h.Deps.Peer = peer

	body, _ := json.Marshal(admin.UserInfo{SecretKey: "noload-secret-123456", Status: admin.AccountEnabled})
	rec := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPut, "/openstor/admin/v3/add-user?accessKey=noload-user", string(body), true)
	if rec.Code != http.StatusOK {
		t.Fatalf("successful InvalidateParent must confirm propagation without false 503 from redundant LoadUser: %d %s", rec.Code, rec.Body.String())
	}
	if peer.loadCalled != 0 {
		t.Fatalf("notifyIAMParentGenerationChanged still invoked redundant LoadUserWithContext %d times", peer.loadCalled)
	}
}

type usageOverrideBridge struct {
	XLBridge
	info admin.DataUsageInfo
	err  error
}

func (b usageOverrideBridge) LoadDataUsage(context.Context, types.ObjectLayer) (admin.DataUsageInfo, error) {
	return b.info, b.err
}

func TestAccountInfoOmitsUnknownUsageSizeAndKeepsMeasuredZero(t *testing.T) {
	// Reuse AccountInfo test fixture environment from TestAccountInfoOwnerAndScopedPrincipals setup pattern.
	globalObjLayerMutex.Lock()
	savedObjectAPI := globalObjectAPI
	globalObjLayerMutex.Unlock()
	savedIAM, savedNotify, savedCred := serverState.iam, serverState.notify, serverState.activeCred
	t.Cleanup(func() {
		globalObjLayerMutex.Lock()
		globalObjectAPI = savedObjectAPI
		globalObjLayerMutex.Unlock()
		serverState.iam, serverState.notify, serverState.activeCred = savedIAM, savedNotify, savedCred
	})
	serverState.activeCred = auth.Credentials{AccessKey: "ai-root", SecretKey: "ai-root-secret-123"}
	serverState.notify = newTestNotifySys()
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	obj := accountInfoTestObjectLayer{buckets: []types.BucketInfo{{Name: "b0", Created: created}, {Name: "b1", Created: created}}}
	globalObjLayerMutex.Lock()
	globalObjectAPI = obj
	globalObjLayerMutex.Unlock()
	serverState.iam = newTestIAMSystem()
	serverState.iam.InitStore(obj)
	testIAMEnsureLoaded(serverState.iam)

	runGet := func(bridge XLBridge) map[string]interface{} {
		h := testAdminHandler()
		h.Deps.XLBridge = bridge
		req, err := newTestSignedRequestV4(http.MethodGet, "/openstor/admin/v3/accountinfo", 0, bytes.NewReader(nil), serverState.activeCred.AccessKey, serverState.activeCred.SecretKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.AccountInfoHandler(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("AccountInfo failed: %d %s", rec.Code, rec.Body.String())
		}
		var doc map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}

	// Case 1: usage snapshot LastUpdate zero (no scan yet) -> size key omitted on all buckets.
	doc := runGet(usageOverrideBridge{XLBridge: xlBridgeStub{}, info: admin.DataUsageInfo{LastUpdate: time.Time{}}})
	buckets, ok := doc["Buckets"].([]interface{})
	if !ok || len(buckets) != 2 {
		t.Fatalf("expected 2 buckets in AccountInfo, got %+v", doc["Buckets"])
	}
	for _, raw := range buckets {
		m := raw.(map[string]interface{})
		if _, hasSize := m["size"]; hasSize {
			t.Fatalf("unknown usage bucket unexpectedly contains size: %+v", m)
		}
	}

	// Case 2: real measured 0 -> size key present and equal 0.
	doc2 := runGet(usageOverrideBridge{XLBridge: xlBridgeStub{}, info: admin.DataUsageInfo{
		LastUpdate: time.Now().UTC(),
		BucketsUsage: map[string]admin.BucketUsageInfo{
			"b0": {Size: 0},
			"b1": {Size: 2048},
		},
	}})
	for _, raw := range doc2["Buckets"].([]interface{}) {
		m := raw.(map[string]interface{})
		if _, hasSize := m["size"]; !hasSize {
			t.Fatalf("measured bucket missing size key: %+v", m)
		}
		if m["name"] == "b0" && m["size"].(float64) != 0 {
			t.Fatalf("measured zero size wrong: %+v", m)
		}
	}
}
