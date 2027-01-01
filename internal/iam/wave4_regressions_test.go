package iam

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
)

type sharedNSLockObj struct {
	types.ObjectLayer
	ns     *storagelock.NSLockMap
	seenCh chan []string
}

func (o *sharedNSLockObj) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	select {
	case o.seenCh <- append([]string(nil), objects...):
	default:
	}
	return o.ns.NewNSLock(nil, bucket, objects...)
}

func newSharedNSLockObj() *sharedNSLockObj {
	return &sharedNSLockObj{ns: storagelock.NewNSLockMap(false), seenCh: make(chan []string, 64)}
}

func TestSetConfigAndRevokeParentShareLockAndNeverLoseRotation(t *testing.T) {
	sysA, st := newDurableTestSys(t)
	_, cfg, _ := newReviewRSAKey(t)
	sobj := newSharedNSLockObj()
	sysA.objectLayer = sobj
	if err := sysA.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev1 := sysA.CurrentOIDCProviderRevision()

	// Build sysB pre-store provisional (unreconciled) like another node starting.
	sysB, err := NewSys(context.Background(), Deps{
		RootCreds: sysA.rootCreds, OIDCConfig: cfg,
		Logger: sysA.logger, Context: context.Background(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sysB.objectLayer = sobj
	sysB.store = st

	// Node A performs provider-wide revocation rotating revision to rev2.
	if _, err := sysA.RevokeParent(context.Background(), ParentKindOIDC, "", "default"); err != nil {
		t.Fatal(err)
	}
	rev2 := sysA.CurrentOIDCProviderRevision()
	if rev2 == "" || rev2 == rev1 {
		t.Fatalf("provider-wide revoke failed to rotate revision: %q -> %q", rev1, rev2)
	}

	// Drain lock acquisition records so we can observe sysB's setConfig lock.
	for len(sobj.seenCh) > 0 {
		<-sobj.seenCh
	}
	// Node B (stale startup) reconciles config; must adopt rev2, not overwrite with rev1.
	if err := sysB.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var sawProviderStateLock bool
	for len(sobj.seenCh) > 0 {
		objs := <-sobj.seenCh
		for _, o := range objs {
			if o == parentLockName("oidc:provider-state") {
				sawProviderStateLock = true
			}
		}
	}
	if !sawProviderStateLock {
		t.Fatal("setConfig did not acquire oidc:provider-state lock")
	}
	if got := sysB.CurrentOIDCProviderRevision(); got != rev2 {
		t.Fatalf("setConfig rolled back provider revision after concurrent revoke: got %q want %q (old was %q)", got, rev2, rev1)
	}
	var state oidcProviderState
	if err := st.loadIAMConfig(context.Background(), &state, oidcProviderStorePath); err != nil {
		t.Fatal(err)
	}
	if state.Current == nil || state.Current.Revision != rev2 {
		t.Fatalf("durable providers.json lost rotated revision: %+v", state.Current)
	}
	if _, ok := state.History[rev1]; !ok {
		t.Fatalf("previous revision %q missing from durable history after rotation+reconcile", rev1)
	}

	// RevokeParent OIDC-wide itself also acquires oidc:provider-state lock.
	for len(sobj.seenCh) > 0 {
		<-sobj.seenCh
	}
	if _, err := sysA.RevokeParent(context.Background(), ParentKindOIDC, "", "default"); err != nil {
		t.Fatal(err)
	}
	sawRevokeLock := false
	for len(sobj.seenCh) > 0 {
		for _, o := range <-sobj.seenCh {
			if o == parentLockName("oidc:provider-state") {
				sawRevokeLock = true
			}
		}
	}
	if !sawRevokeLock {
		t.Fatal("provider-wide RevokeParent did not use shared oidc:provider-state lock")
	}
}

func TestRotateRevisionUnknownWrapsErrNoSuchUserAndRetentionWindow(t *testing.T) {
	sys, _ := newDurableTestSys(t)
	_, cfg, _ := newReviewRSAKey(t)
	if err := sys.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	err := sys.providers.rotateRevision(context.Background(), "unknown-prov")
	if !errors.Is(err, types.ErrNoSuchUser) {
		t.Fatalf("unknown provider rotation error must wrap ErrNoSuchUser for 400 mapping, got %v", err)
	}
	// Retention floor must cover longest session (43200s) + logout window (15m) + skew (60s).
	minWant := 43200*time.Second + 15*time.Minute + 60*time.Second
	if providerHistoryRetention < minWant {
		t.Fatalf("providerHistoryRetention %v shorter than required %v", providerHistoryRetention, minWant)
	}
}

func TestRevokeParentIncludesDurableOnlySessionsInExactTargets(t *testing.T) {
	sys, st := newDurableTestSys(t)
	now := time.Now().UTC()
	vp := "oidc:vp:alice"
	mk := func(ak, gen string) UserIdentity {
		return UserIdentity{
			Version: 1, CredentialKind: CredentialKindTemp, ParentKind: ParentKindOIDC,
			ProviderID: "default", ProviderRevision: "prov-rev-1", SessionGeneration: gen,
			Credentials: auth.Credentials{AccessKey: ak, SecretKey: "s", SessionToken: "tok-" + ak, Status: auth.AccountOn, Expiration: now.Add(time.Hour), ParentUser: vp},
		}
	}
	localS := mk("local-ak", "gen-local")
	peerOnlyS := mk("peer-only-ak", "gen-peer-only")
	st.mu.Lock()
	st.users[localS.Credentials.AccessKey] = localS
	st.users[peerOnlyS.Credentials.AccessKey] = peerOnlyS
	st.mu.Unlock()
	sys.iamUsersMap[localS.Credentials.AccessKey] = localS

	revoked, err := sys.RevokeParent(context.Background(), ParentKindOIDC, vp, "default")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, r := range revoked {
		got[r.AccessKey] = true
	}
	if !got[localS.Credentials.AccessKey] || !got[peerOnlyS.Credentials.AccessKey] || len(revoked) != 2 {
		t.Fatalf("RevokeParent must return both local and durable-only matching sessions: %+v", revoked)
	}
	// Both removed from shared durable store so lazy reload cannot resurrect.
	st.mu.Lock()
	_, stillLocal := st.users[localS.Credentials.AccessKey]
	_, stillPeer := st.users[peerOnlyS.Credentials.AccessKey]
	st.mu.Unlock()
	if stillLocal || stillPeer {
		t.Fatalf("revoked sessions remain in durable store: local=%v peerOnly=%v", stillLocal, stillPeer)
	}

	// Exact invalidation for old revoked generations never removes a fresh post-revoke login.
	fresh := mk("fresh-ak", "gen-fresh")
	sys.iamUsersMap[fresh.Credentials.AccessKey] = fresh
	for _, r := range revoked {
		if err := sys.InvalidateTemp(context.Background(), r.AccessKey, r.SessionGeneration, 10); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := sys.iamUsersMap[fresh.Credentials.AccessKey]; !ok {
		t.Fatal("fresh session removed by delayed exact invalidation for old generation")
	}
}
