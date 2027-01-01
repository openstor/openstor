package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/iam"
)

type review5Peer struct {
	AdminPeer
	mu         sync.Mutex
	failTemp   bool
	delayPerMs int
	tempAKs    []string
	parentN    int
}

func (p *review5Peer) InvalidateTempWithContext(ctx context.Context, ak, gen string, rev uint64) []NotificationPeerErr {
	if p.delayPerMs > 0 {
		select {
		case <-time.After(time.Duration(p.delayPerMs) * time.Millisecond):
		case <-ctx.Done():
			return []NotificationPeerErr{{Err: ctx.Err()}}
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failTemp {
		return []NotificationPeerErr{{Err: errors.New("injected peer temp fan-out failure")}}
	}
	p.tempAKs = append(p.tempAKs, ak+"\x00"+gen)
	return nil
}

func (p *review5Peer) InvalidateParentWithContext(context.Context, string, string, string, string, uint64) []NotificationPeerErr {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.parentN++
	return nil
}

func TestNotifyPeerInvalidationParallelBounded(t *testing.T) {
	peer := &review5Peer{delayPerMs: 80}
	h := &Handler{}
	h.Peer = peer
	sessions := make([]iam.RevokedSession, 12)
	for i := range sessions {
		sessions[i] = iam.RevokedSession{AccessKey: "ak", SessionGeneration: "g"}
	}
	start := time.Now()
	errs := h.notifyPeerInvalidation(context.Background(), sessions, 1)
	elapsed := time.Since(start)
	if len(errs) != 0 {
		t.Fatalf("unexpected peer errors: %+v", errs)
	}
	// Sequential 12 x 80ms = 960ms; parallel fan-out should comfortably finish well under that.
	if elapsed > 750*time.Millisecond {
		t.Fatalf("notifyPeerInvalidation serialized sessions (took %v for 12 x 80ms)", elapsed)
	}
}

func TestRevokeTokensProviderNonRotatingPartialFailureRetryConverges(t *testing.T) {
	setupAdminRegressionIAM(t)
	h := testAdminHandler()
	peer := &review5Peer{failTemp: true}
	h.Deps.Peer = peer

	vp := "oidc:https://issuer.test:client:alice"
	now := time.Now().UTC()
	ak, gen := "STSRETRYTESTKEY1", "gen-retry-1"
	testIAMUsers(serverState.iam)[ak] = iam.UserIdentity{
		Version: 1, CredentialKind: iam.CredentialKindTemp, ParentKind: iam.ParentKindOIDC,
		SessionGeneration: gen, ProviderID: "default",
		Credentials: auth.Credentials{
			AccessKey: ak, SecretKey: "secret", SessionToken: "tok", Status: auth.AccountOn,
			ParentUser: vp, Expiration: now.Add(time.Hour),
		},
	}

	q := url.Values{"providerId": []string{"default"}, "parent": []string{vp}}
	target := "/openstor/admin/v3/revoke-tokens/oidc?" + q.Encode()

	// Attempt 1: peer fan-out fails -> 503 partial:true, and broad InvalidateParent must never be sent.
	r1 := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPost, target, "", false)
	if r1.Code != http.StatusServiceUnavailable || !strings.Contains(r1.Body.String(), `"partial":true`) {
		t.Fatalf("attempt 1 must report 503 partial:true, got %d %s", r1.Code, r1.Body.String())
	}
	peer.mu.Lock()
	if peer.parentN != 0 {
		t.Fatalf("non-rotating OIDC virtual parent must never send broad InvalidateParent, got %d", peer.parentN)
	}
	callsAfter1 := len(peer.tempAKs)
	peer.failTemp = false
	peer.mu.Unlock()

	// Attempt 2 (peer recovered): must re-send exact retained InvalidateTemp for the already-purged target and return 200.
	r2 := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPost, target, "", false)
	if r2.Code != http.StatusOK {
		t.Fatalf("retry after peer recovery must return 200, got %d %s", r2.Code, r2.Body.String())
	}
	var body2 map[string]interface{}
	_ = json.Unmarshal(r2.Body.Bytes(), &body2)
	if body2["partial"] == true {
		t.Fatalf("retry must not report partial:true, body=%s", r2.Body.String())
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	foundResent := false
	for _, entry := range peer.tempAKs {
		if entry == ak+"\x00"+gen {
			foundResent = true
		}
	}
	if len(peer.tempAKs) <= callsAfter1 || !foundResent {
		t.Fatalf("retry did not re-send exact retained InvalidateTemp for %s/%s: temp calls=%v", ak, gen, peer.tempAKs)
	}
	if peer.parentN != 0 {
		t.Fatalf("retry sent broad InvalidateParent (%d calls)", peer.parentN)
	}
}

func TestAddUserCreateOnlyRealFSStoreCreatesNewAndConflictsWithoutOverwriting(t *testing.T) {
	setupAdminRegressionIAM(t)
	h := testAdminHandler()
	h.Deps.Peer = &review5Peer{}
	body, _ := json.Marshal(map[string]string{"secretKey": "co-real-secret-123456", "status": "enabled"})

	r1 := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPut, "/openstor/admin/v3/add-user?accessKey=co-real-user&createOnly=true", string(body), true)
	if r1.Code != http.StatusOK {
		t.Fatalf("first createOnly on brand-new user on real FS store must succeed (200), got %d %s", r1.Code, r1.Body.String())
	}
	origSecret := testIAMUsers(serverState.iam)["co-real-user"].Credentials.SecretKey
	origEpoch := testIAMUsers(serverState.iam)["co-real-user"].ParentEpoch
	if origSecret != "co-real-secret-123456" || origEpoch == "" {
		t.Fatalf("unexpected stored user state: secret=%q epoch=%q", origSecret, origEpoch)
	}

	body2, _ := json.Marshal(map[string]string{"secretKey": "different-secret-999999", "status": "enabled"})
	r2 := signedAdminRequestWithPeer(t, h.AdminHTTPHandler(true, true), http.MethodPut, "/openstor/admin/v3/add-user?accessKey=co-real-user&createOnly=true", string(body2), true)
	if r2.Code != http.StatusConflict || !strings.Contains(r2.Body.String(), "UserAlreadyExists") {
		t.Fatalf("duplicate createOnly on real FS store must return 409 UserAlreadyExists, got %d %s", r2.Code, r2.Body.String())
	}
	if testIAMUsers(serverState.iam)["co-real-user"].Credentials.SecretKey != origSecret || testIAMUsers(serverState.iam)["co-real-user"].ParentEpoch != origEpoch {
		t.Fatal("conflicting createOnly changed existing secret or epoch")
	}
}
