package adminapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

func setupAdminRegressionIAM(t *testing.T) {
	t.Helper()
	obj, root, err := prepareFS(t)
	if err != nil {
		t.Fatal(err)
	}
	savedObj, savedIAM, savedNotify, savedCred := newObjectLayerFn(), serverState.iam, serverState.notify, serverState.activeCred
	savedOpenID := globalOpenIDConfig
	globalOpenIDConfig.ClaimPrefix = ""
	globalOpenIDConfig.ClaimName = "policy"
	t.Cleanup(func() {
		_ = obj.Shutdown(context.Background())
		setObjectLayer(savedObj)
		serverState.iam, serverState.notify, serverState.activeCred = savedIAM, savedNotify, savedCred
		globalOpenIDConfig = savedOpenID
		removeRoots([]string{root})
	})
	setObjectLayer(obj)
	serverState.notify = newTestNotifySys()
	serverState.activeCred = auth.Credentials{AccessKey: "reg-root", SecretKey: "reg-root-secret-1234"}
	serverState.iam = newTestIAMSystem()
	serverState.iam.InitStore(obj)
	testIAMEnsureLoaded(serverState.iam)

	testIAMPolicyDocs(serverState.iam)["reg-admin-all"] = *parseTestPolicy(t,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::*"]}]}`)
	testIAMPolicyDocs(serverState.iam)["reg-s3-only"] = *parseTestPolicy(t,
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::*"]}]}`)

	addReg := func(ak, sk string, policy string) {
		u := auth.Credentials{AccessKey: ak, SecretKey: sk, Status: auth.AccountOn}
		id := iam.NewUserIdentity(u)
		id.ParentEpoch = "pe-" + ak
		testIAMUsers(serverState.iam)[ak] = id
		if policy != "" {
			testIAMUserPolicy(serverState.iam)[ak] = iam.NewMappedPolicy(policy)
		}
	}
	addReg("reg-admin", "reg-admin-secret-12345", "reg-admin-all")
	addReg("bob-user", "bob-user-secret-123456", "reg-s3-only")
}

func mintRegTemp(t *testing.T, parentKey, policyName, inlinePolicy string) auth.Credentials {
	t.Helper()
	claimKey := globalOpenIDConfig.ClaimPrefix + globalOpenIDConfig.ClaimName
	m := map[string]interface{}{
		"exp":    time.Now().Add(30 * time.Minute).Unix(),
		claimKey: policyName,
	}
	if inlinePolicy != "" {
		m[iampolicy.SessionPolicyName] = base64.StdEncoding.EncodeToString([]byte(inlinePolicy))
	}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, serverState.activeCred.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = parentKey
	proofSecret := testIAMUsers(serverState.iam)[parentKey].Credentials.SecretKey
	cred, err = serverState.iam.SetTempUserWithCredentials(cred.AccessKey, cred, policyName, iam.ParentProof{SecretKey: proofSecret})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func adminHTTPDo(t *testing.T, method, path string, query url.Values, body []byte, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	full := path
	if len(query) > 0 {
		full += "?" + query.Encode()
	}
	headers := map[string]string{}
	if cred.IsTemp() || cred.IsServiceAccount() {
		headers[xhttp.AmzSecurityToken] = cred.SessionToken
	}
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := newTestSignedRequestV4(method, full, int64(reader.Len()), reader, cred.AccessKey, cred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	testAdminHandler().AdminHTTPHandler(true, true).ServeHTTP(rec, req)
	return rec
}

func TestAddServiceAccountPreservesExplicitTargetForIAMAdminTemp(t *testing.T) {
	setupAdminRegressionIAM(t)
	adminTemp := mintRegTemp(t, "reg-admin", "reg-admin-all", "")

	// Explicit target bob-user must NOT be rewritten to cred.ParentUser ("reg-admin").
	reqBody, _ := json.Marshal(admin.AddServiceAccountReq{TargetUser: "bob-user"})
	enc, err := admin.EncryptData(adminTemp.SecretKey, reqBody)
	if err != nil {
		t.Fatal(err)
	}
	rec := adminHTTPDo(t, http.MethodPut, "/openstor/admin/v3/add-service-account", nil, enc, adminTemp)
	if rec.Code != http.StatusOK {
		t.Fatalf("AddServiceAccount for bob-user failed: %d %s", rec.Code, rec.Body.String())
	}
	bobs, err := serverState.iam.ListServiceAccounts(context.Background(), "bob-user")
	if err != nil {
		t.Fatal(err)
	}
	admins, err := serverState.iam.ListServiceAccounts(context.Background(), "reg-admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(bobs) != 1 || len(admins) != 0 {
		t.Fatalf("expected exactly 1 SA under bob-user and 0 under reg-admin, got bobs=%d admins=%d", len(bobs), len(admins))
	}

	// Self-default (empty targetUser) still defaults to IAM temp's parent.
	selfBody, _ := json.Marshal(admin.AddServiceAccountReq{})
	selfEnc, _ := admin.EncryptData(adminTemp.SecretKey, selfBody)
	selfRec := adminHTTPDo(t, http.MethodPut, "/openstor/admin/v3/add-service-account", nil, selfEnc, adminTemp)
	if selfRec.Code != http.StatusOK {
		t.Fatalf("self default AddServiceAccount failed: %d %s", selfRec.Code, selfRec.Body.String())
	}
	admins2, err := serverState.iam.ListServiceAccounts(context.Background(), "reg-admin")
	if err != nil {
		t.Fatal(err)
	}
	if len(admins2) != 1 {
		t.Fatalf("self default service account should be created under IAM parent (expected 1, got %d)", len(admins2))
	}
}

func TestAddUserAndCreateUserRejectServiceAccountAndTempSelfOverwrite(t *testing.T) {
	setupAdminRegressionIAM(t)
	sa, err := serverState.iam.NewServiceAccount(context.Background(), "reg-admin", nil, iam.NewServiceAccountOpts{
		SessionPolicy: parseTestPolicy(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Ensure SA policy/identity is loaded in cache for authorization.
	if err := serverState.iam.LoadServiceAccount(sa.AccessKey); err != nil {
		t.Fatal(err)
	}

	// Direct IAM layer guards.
	if err := serverState.iam.CreateUser(sa.AccessKey, admin.UserInfo{SecretKey: "new-sa-secret-1234567890", Status: admin.AccountEnabled}); err == nil {
		t.Fatal("CreateUser overwrote an existing service account")
	}
	if err := serverState.iam.SetUserSecretKey(sa.AccessKey, "new-sa-secret-1234567890"); err == nil {
		t.Fatal("SetUserSecretKey rotated a service account secret")
	}
	if err := serverState.iam.SetUserSecretKey(serverState.activeCred.AccessKey, "x"); err == nil {
		t.Fatal("SetUserSecretKey rotated root secret")
	}

	// HTTP AddUser targeting own SA access key must not turn SA into RegularUser.
	uinfo := admin.UserInfo{SecretKey: "overwrite-attempt-secret-123456", Status: admin.AccountEnabled}
	body, _ := json.Marshal(uinfo)
	enc, _ := admin.EncryptData(sa.SecretKey, body)
	q := url.Values{"accessKey": []string{sa.AccessKey}}
	rec := adminHTTPDo(t, http.MethodPut, "/openstor/admin/v3/add-user", q, enc, sa)
	if rec.Code == http.StatusOK || rec.Code == http.StatusNoContent {
		t.Fatalf("service account overwrote itself via AddUser: %d %s", rec.Code, rec.Body.String())
	}
	if ok, _, _ := serverState.iam.IsServiceAccount(sa.AccessKey); !ok {
		t.Fatal("service account disappeared after rejected AddUser")
	}
}

func TestSelfCredentialsTempWithAdminPolicyDoesNotAdvertiseRotation(t *testing.T) {
	setupAdminRegressionIAM(t)
	adminTemp := mintRegTemp(t, "reg-admin", "reg-admin-all", "")
	rec := adminHTTPDo(t, http.MethodGet, "/openstor/admin/v3/self-credentials", nil, nil, adminTemp)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET self-credentials failed: %d %s", rec.Code, rec.Body.String())
	}
	var info selfCredentialsInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if info.Kind != "iam" || info.CanRotateSecret {
		t.Fatalf("IAM temp credential with admin policy must report kind=iam and canRotateSecret=false, got %+v", info)
	}
}

func TestRevokeTokensProviderSelfScopePolicyAndLongTermParent(t *testing.T) {
	setupAdminRegressionIAM(t)
	// Narrow session policy that only allows S3 list/get (no admin:DeleteUser),
	// while the named policy on the token is broad admin-all.
	narrowInline := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject"],"Resource":["arn:aws:s3:::*"]}]}`
	narrowTemp := mintRegTemp(t, "reg-admin", "reg-admin-all", narrowInline)

	beforeEpoch := testIAMUsers(serverState.iam)["reg-admin"].ParentEpoch
	q := url.Values{"parent": []string{"reg-admin"}}
	rec := adminHTTPDo(t, http.MethodPost, "/openstor/admin/v3/revoke-tokens/iam", q, nil, narrowTemp)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "session policy does not allow parent-wide self revocation") {
		t.Fatalf("narrow inline session policy must deny parent-wide self revocation at scope check (not earlier auth), got %d %s", rec.Code, rec.Body.String())
	}
	// Sibling sessions under reg-admin must NOT have been revoked.
	if _, ok := testIAMUsers(serverState.iam)[narrowTemp.AccessKey]; !ok {
		t.Fatal("denied parent-wide self revocation still revoked caller session")
	}
	if got := testIAMUsers(serverState.iam)["reg-admin"].ParentEpoch; got != beforeEpoch {
		t.Fatalf("denied parent-wide self revocation rotated parent epoch: %q -> %q", beforeEpoch, got)
	}

	// Long-term IAM user with only S3 policy can still target its OWN parent scope
	// (selfScope=true, non-temp) even without global admin:DeleteUser.
	if err := serverState.iam.CreateUser("lonely-iam", admin.UserInfo{SecretKey: "lonely-secret-123456", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	lonelyUser := auth.Credentials{AccessKey: "lonely-iam", SecretKey: "lonely-secret-123456", Status: auth.AccountOn}
	testIAMUserPolicy(serverState.iam)["lonely-iam"] = iam.NewMappedPolicy("reg-s3-only")

	lq := url.Values{"parent": []string{"lonely-iam"}}
	lrec := adminHTTPDo(t, http.MethodPost, "/openstor/admin/v3/revoke-tokens/iam", lq, nil, lonelyUser)
	if lrec.Code != http.StatusOK {
		t.Fatalf("long-term IAM user own parent-wide self revocation should succeed without global DeleteUser admin perm: %d %s", lrec.Code, lrec.Body.String())
	}
}

func TestAdminHTTPRouter405IncludesAllowHeader(t *testing.T) {
	setupAdminRegressionIAM(t)
	// add-user only accepts PUT; send GET.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/openstor/admin/v3/add-user?accessKey=x", nil)
	testAdminHandler().AdminHTTPHandler(true, true).ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	if rec.Header().Get("Allow") != http.MethodPut {
		t.Fatalf("expected Allow: PUT header, got %q", rec.Header().Get("Allow"))
	}
}
