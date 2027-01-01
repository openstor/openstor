package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"sync"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/config/identity/openid"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

type rwMutexStore struct {
	*durableMemStore
	rw sync.RWMutex
}

func (s *rwMutexStore) lock()    { s.rw.Lock() }
func (s *rwMutexStore) unlock()  { s.rw.Unlock() }
func (s *rwMutexStore) rlock()   { s.rw.RLock() }
func (s *rwMutexStore) runlock() { s.rw.RUnlock() }

func newReviewRSAKey(t *testing.T) (*rsa.PrivateKey, openid.Config, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	prof, _, clientID := oidcTestProfile(t, key)
	return key, prof.Config(), clientID
}

func TestUnreconciledProviderLookupFailsClosedWithoutStoreLockDeadlock(t *testing.T) {
	_, cfg, _ := newReviewRSAKey(t)
	sys, st := newDurableTestSys(t)
	rw := &rwMutexStore{durableMemStore: st}
	sys.store = rw

	if err := sys.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev := sys.CurrentOIDCProviderRevision()
	if rev == "" {
		t.Fatal("expected provider revision after SetOIDCConfig")
	}
	// Simulate startup persistence reconciliation failure leaving registry unreconciled.
	sys.providers.mu.Lock()
	sys.providers.persistedReconciled = false
	sys.providers.mu.Unlock()

	// 1) Caller holds store write lock: issuanceProfile must fail fast, never deadlock.
	writeResult := make(chan error, 1)
	go func() {
		sys.store.lock()
		defer sys.store.unlock()
		_, err := sys.providers.issuanceProfile("default")
		writeResult <- err
	}()
	select {
	case err := <-writeResult:
		if err == nil {
			t.Fatal("unreconciled provider issuanceProfile should fail closed with error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK: issuanceProfile blocked under caller store write lock")
	}

	// 2) Full SetTempUserWithCredentials entry point must also fail closed quickly.
	profP := cfg.ProviderProfile("default")
	m := map[string]interface{}{
		"exp":                 time.Now().Add(time.Hour).Unix(),
		"policies":            "readonly",
		ClaimParentKind:       string(ParentKindOIDC),
		ClaimProviderID:       "default",
		ClaimProviderRevision: rev,
	}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = OIDCVirtualParent(profP.Issuer, profP.ClientID, "subx")
	issueResult := make(chan error, 1)
	go func() {
		_, err := sys.SetTempUserWithCredentials(cred.AccessKey, cred, "readonly", ParentProof{ProviderRevision: rev})
		issueResult <- err
	}()
	select {
	case err := <-issueResult:
		if err == nil {
			t.Fatal("unreconciled SetTempUserWithCredentials should fail closed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK: SetTempUserWithCredentials blocked when provider unreconciled")
	}

	// 3) Read lock held with a queued writer: currentRevision must not reacquire store.rlock.
	sys.store.rlock()
	writerStarted := make(chan struct{})
	writerDone := make(chan struct{})
	go func() {
		close(writerStarted)
		sys.store.lock()
		sys.store.unlock()
		close(writerDone)
	}()
	<-writerStarted
	time.Sleep(50 * time.Millisecond)
	crDone := make(chan string, 1)
	go func() {
		crDone <- sys.providers.currentRevision("default")
	}()
	select {
	case got := <-crDone:
		if got != "" {
			t.Fatalf("expected currentRevision to fail closed with empty string, got %q", got)
		}
	case <-time.After(2 * time.Second):
		sys.store.runlock()
		t.Fatal("DEADLOCK: currentRevision reacquired store.rlock with writer pending")
	}
	sys.store.runlock()
	select {
	case <-writerDone:
	case <-time.After(2 * time.Second):
		t.Fatal("queued writer did not complete after releasing read lock")
	}
}

func TestInvalidateParentPreservesFreshGenerationChildren(t *testing.T) {
	now := time.Now().UTC()
	mkChild := func(ak, gen, epoch string, kind ParentKind) UserIdentity {
		return UserIdentity{
			Version: 1, CredentialKind: CredentialKindTemp, ParentKind: kind,
			ParentEpoch: epoch, SessionGeneration: gen,
			Credentials: auth.Credentials{AccessKey: ak, SecretKey: "s-secret-123", SessionToken: "tok-" + ak, Status: auth.AccountOn, Expiration: now.Add(time.Hour), ParentUser: "alice-p"},
		}
	}

	sys, st := newDurableTestSys(t)
	parent := UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: "epoch-new",
		Credentials: auth.Credentials{AccessKey: "alice-p", SecretKey: "alice-secret-123", Status: auth.AccountOn},
	}
	st.mu.Lock()
	st.users["alice-p"] = parent
	st.users["ak-old"] = mkChild("ak-old", "gen-old", "epoch-old", ParentKindIAM)
	st.users["ak-new"] = mkChild("ak-new", "gen-new", "epoch-new", ParentKindIAM)
	st.mu.Unlock()
	sys.iamUsersMap["alice-p"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: "epoch-old",
		Credentials: auth.Credentials{AccessKey: "alice-p", SecretKey: "alice-secret-old", Status: auth.AccountOn},
	}
	sys.iamUsersMap["ak-old"] = mkChild("ak-old", "gen-old", "epoch-old", ParentKindIAM)
	sys.iamUsersMap["ak-new"] = mkChild("ak-new", "gen-new", "epoch-new", ParentKindIAM)

	if err := sys.InvalidateParent(context.Background(), string(ParentKindIAM), "alice-p", "", "epoch-old", sys.Revision()+1); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.iamUsersMap["ak-old"]; ok {
		t.Fatal("old-generation child survived parent invalidation")
	}
	if _, ok := sys.iamUsersMap["ak-new"]; !ok {
		t.Fatal("fresh new-epoch child was wrongly purged by delayed InvalidateParent")
	}
	if got := sys.iamUsersMap["alice-p"].ParentEpoch; got != "epoch-new" {
		t.Fatalf("cached parent epoch not refreshed from durable store: %q", got)
	}

	rParentRec := rootEpochRecord{Version: 1, Epoch: "root-e2"}
	if err := sys.store.saveIAMConfig(context.Background(), &rParentRec, iamRootEpochPath); err != nil {
		t.Fatal(err)
	}
	rootOld := mkChild("root-old-ak", "rgen-old", "root-e1", ParentKindRoot)
	rootOld.Credentials.ParentUser = sys.rootCreds.AccessKey
	rootNew := mkChild("root-new-ak", "rgen-new", "root-e2", ParentKindRoot)
	rootNew.Credentials.ParentUser = sys.rootCreds.AccessKey
	sys.iamUsersMap[rootOld.Credentials.AccessKey] = rootOld
	sys.iamUsersMap[rootNew.Credentials.AccessKey] = rootNew
	if err := sys.InvalidateParent(context.Background(), string(ParentKindRoot), "", "", "root-e1", sys.Revision()+1); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.iamUsersMap[rootOld.Credentials.AccessKey]; ok {
		t.Fatal("old root-epoch child survived root invalidation")
	}
	if _, ok := sys.iamUsersMap[rootNew.Credentials.AccessKey]; !ok {
		t.Fatal("fresh root-e2 child wrongly purged by delayed root invalidation")
	}
	if sys.rootEpoch != "root-e2" {
		t.Fatalf("root epoch did not converge from durable store: %q", sys.rootEpoch)
	}
}

func TestRotateRevisionUnknownProviderDoesNotClearCurrent(t *testing.T) {
	sys, _ := newDurableTestSys(t)
	_, cfg, _ := newReviewRSAKey(t)
	if err := sys.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev := sys.CurrentOIDCProviderRevision()
	if rev == "" {
		t.Fatal("expected non-empty provider revision")
	}
	if err := sys.providers.rotateRevision(context.Background(), "typo-unknown-provider"); err == nil {
		t.Fatal("rotateRevision with unknown provider ID should fail explicitly")
	}
	if got := sys.CurrentOIDCProviderRevision(); got != rev {
		t.Fatalf("unknown provider rotation changed active revision: %q -> %q", rev, got)
	}
	var state oidcProviderState
	if err := sys.store.loadIAMConfig(context.Background(), &state, oidcProviderStorePath); err != nil {
		t.Fatal(err)
	}
	if state.Current == nil || state.Current.Revision != rev {
		t.Fatalf("persisted current provider was cleared/altered by unknown provider rotation: %+v", state.Current)
	}
}

func TestTwoSystemsSetConfigConvergeToDurableRevision(t *testing.T) {
	sys1, st := newDurableTestSys(t)
	_, cfg, _ := newReviewRSAKey(t)
	if err := sys1.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev1 := sys1.CurrentOIDCProviderRevision()

	sys2, err := NewSys(context.Background(), Deps{
		RootCreds: sys1.rootCreds, OIDCConfig: cfg,
		Logger: sys1.logger, Context: context.Background(),
	})
	if err != nil {
		t.Fatal(err)
	}
	provRev2 := sys2.providers.currentRevision("default")
	if provRev2 == rev1 {
		t.Fatal("provisional store-less revision unexpectedly equaled persisted rev1")
	}
	sys2.store = st
	if err := sys2.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := sys2.CurrentOIDCProviderRevision(); got != rev1 {
		t.Fatalf("sys2 did not adopt durable revision %q after store attach; got %q (provisional was %q)", rev1, got, provRev2)
	}
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := sys2.SetOIDCConfig(cfg); err != nil {
				t.Errorf("concurrent SetOIDCConfig: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := sys2.CurrentOIDCProviderRevision(); got != rev1 {
		t.Fatalf("concurrent SetOIDCConfig rotated unchanged active revision: got %q want %q", got, rev1)
	}
}

func TestParentReadModifyWriteReadsDurableNotCache(t *testing.T) {
	sys, st := newDurableTestSys(t)
	// Attach an ObjectLayer stub so production durable-load branch executes with
	// withParentLock using a passthrough lock and durable store = durableMemStore.
	sys.objectLayer = parentLockObjStub{locker: scriptedLocker{lockFn: func(ctx context.Context) (context.Context, error) {
		return ctx, nil
	}}}
	st.mu.Lock()
	st.users["bob-p"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: "ep1",
		Credentials: auth.Credentials{AccessKey: "bob-p", SecretKey: "durable-new-secret", Status: auth.AccountOn, Groups: []string{"grp-a"}},
	}
	st.mu.Unlock()
	sys.iamUsersMap["bob-p"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: "ep1",
		Credentials: auth.Credentials{AccessKey: "bob-p", SecretKey: "stale-cache-secret", Status: auth.AccountOff},
	}

	if err := sys.SetUserStatus("bob-p", admin.AccountDisabled); err != nil {
		t.Fatalf("SetUserStatus: %v", err)
	}
	got := sys.iamUsersMap["bob-p"]
	if got.Credentials.SecretKey != "durable-new-secret" {
		t.Fatalf("SetUserStatus overwrote durable secret with stale cache secret: %q", got.Credentials.SecretKey)
	}
	if got.Credentials.Status != auth.AccountOff || len(got.Credentials.Groups) != 1 || got.Credentials.Groups[0] != "grp-a" {
		t.Fatalf("SetUserStatus lost groups or wrong status: %+v", got.Credentials)
	}
	if got.ParentEpoch == "ep1" || got.ParentEpoch == "" {
		t.Fatalf("SetUserStatus did not rotate parent epoch: %q", got.ParentEpoch)
	}

	st.mu.Lock()
	b := st.users["bob-p"]
	b.Credentials.Status = auth.AccountOn
	st.users["bob-p"] = b
	st.mu.Unlock()
	cacheB := sys.iamUsersMap["bob-p"]
	cacheB.Credentials.Status = auth.AccountOff
	sys.iamUsersMap["bob-p"] = cacheB

	if err := sys.SetUserSecretKey("bob-p", "brand-new-secret"); err != nil {
		t.Fatalf("SetUserSecretKey: %v", err)
	}
	got2 := sys.iamUsersMap["bob-p"]
	if got2.Credentials.Status != auth.AccountOn {
		t.Fatalf("SetUserSecretKey overwrote durable enabled status with stale disabled cache status: %q", got2.Credentials.Status)
	}
	if got2.Credentials.SecretKey != "brand-new-secret" {
		t.Fatalf("SetUserSecretKey did not apply new secret: %q", got2.Credentials.SecretKey)
	}
}
