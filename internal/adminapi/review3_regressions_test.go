package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/iam"
)

func TestAdminHTTPRouterMissingQueryReturns400Not405(t *testing.T) {
	setupAdminRegressionIAM(t)
	// PUT set-user-status requires accessKey and status query params.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/openstor/admin/v3/set-user-status", nil)
	testAdminHandler().AdminHTTPHandler(true, true).ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing required query params on matching method must return 400, got %d (Allow=%q)", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestLongTermIAMSelfRevokeViaParentPathAlias(t *testing.T) {
	setupAdminRegressionIAM(t)
	if err := serverState.iam.CreateUser("lonely-self", admin.UserInfo{SecretKey: "lonely-self-secret-123", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	u := auth.Credentials{AccessKey: "lonely-self", SecretKey: "lonely-self-secret-123", Status: auth.AccountOn}
	testIAMUserPolicy(serverState.iam)["lonely-self"] = iam.NewMappedPolicy("reg-s3-only")

	rec := adminHTTPDo(t, http.MethodPost, "/openstor/admin/v3/revoke-tokens/lonely-self", nil, nil, u)
	if rec.Code != http.StatusOK {
		t.Fatalf("long-term IAM self revoke via /revoke-tokens/<ownAccessKey> must return 200, got %d %s", rec.Code, rec.Body.String())
	}
}

type failingAdminPeer struct {
	AdminPeer
	fail bool
}

func (p failingAdminPeer) LoadUserWithContext(context.Context, string, bool) []NotificationPeerErr {
	if p.fail {
		return []NotificationPeerErr{{Err: errors.New("injected peer load failure")}}
	}
	return nil
}

func (p failingAdminPeer) InvalidateParentWithContext(context.Context, string, string, string, string, uint64) []NotificationPeerErr {
	if p.fail {
		return []NotificationPeerErr{{Err: errors.New("injected peer invalidate failure")}}
	}
	return nil
}

func signedAdminRequestWithPeer(t *testing.T, h http.Handler, method, path string, bodyStr string, encrypt bool) *httptest.ResponseRecorder {
	t.Helper()
	cred := serverState.activeCred
	raw := []byte(bodyStr)
	if encrypt {
		enc, err := admin.EncryptData(cred.SecretKey, raw)
		if err != nil {
			t.Fatal(err)
		}
		raw = enc
	}
	r, err := newTestSignedRequestV4(method, path, int64(len(raw)), bytes.NewReader(raw), cred.AccessKey, cred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestAddUserAndSetUserStatusReportPeerFailure503AndRecoverOnRetry(t *testing.T) {
	setupAdminRegressionIAM(t)
	h := testAdminHandler()
	h.Deps.Peer = failingAdminPeer{AdminPeer: adminPeerStub{}, fail: true}

	body, _ := json.Marshal(admin.UserInfo{SecretKey: "newpeer-secret-123456", Status: admin.AccountEnabled})
	rec := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPut, "/openstor/admin/v3/add-user?accessKey=peer-err-user", string(body), true)
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "CredentialPropagationIncomplete") {
		t.Fatalf("AddUser peer failure must return 503 CredentialPropagationIncomplete, got %d %s", rec.Code, rec.Body.String())
	}

	// Local state committed; retry with healthy peers succeeds cleanly.
	h.Deps.Peer = failingAdminPeer{AdminPeer: adminPeerStub{}, fail: false}
	rec2 := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPut, "/openstor/admin/v3/add-user?accessKey=peer-err-user", string(body), true)
	if rec2.Code != http.StatusOK && rec2.Code != http.StatusNoContent {
		t.Fatalf("retry after peer recovery should succeed, got %d %s", rec2.Code, rec2.Body.String())
	}

	// SetUserStatus also reports peer propagation failure honestly with 503.
	h.Deps.Peer = failingAdminPeer{AdminPeer: adminPeerStub{}, fail: true}
	q := url.Values{"accessKey": []string{"peer-err-user"}, "status": []string{"disabled"}}
	rec3 := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPut, "/openstor/admin/v3/set-user-status?"+q.Encode(), "", false)
	if rec3.Code != http.StatusServiceUnavailable || !strings.Contains(rec3.Body.String(), "CredentialPropagationIncomplete") {
		t.Fatalf("SetUserStatus peer failure must return 503 CredentialPropagationIncomplete, got %d %s", rec3.Code, rec3.Body.String())
	}
}
