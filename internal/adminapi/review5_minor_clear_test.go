package adminapi

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
)

func TestRevokeTokensRotatingWithNilPeerDoesNotPanic(t *testing.T) {
	setupAdminRegressionIAM(t)
	if err := serverState.iam.CreateUser("nil-peer-iam", admin.UserInfo{SecretKey: "nil-peer-secret-1234", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	beforeEpoch := testIAMUsers(serverState.iam)["nil-peer-iam"].ParentEpoch
	u := auth.Credentials{AccessKey: "nil-peer-iam", SecretKey: "nil-peer-secret-1234", Status: auth.AccountOn}

	h := testAdminHandler()
	h.Deps.Peer = nil

	// Use adminHTTPDo-like signed request against handler with nil Peer; self long-term IAM own scope allowed.
	req, err := newTestSignedRequestV4(http.MethodPost, "/openstor/admin/v3/revoke-tokens/iam?parent=nil-peer-iam", 0, nil, u.AccessKey, u.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.AdminHTTPHandler(true, true).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("nil peer rotating self revocation should succeed locally with 200, got %d %s", rec.Code, rec.Body.String())
	}
	if testIAMUsers(serverState.iam)["nil-peer-iam"].ParentEpoch == beforeEpoch {
		t.Fatal("expected ParentEpoch rotation even with nil peer")
	}
}
