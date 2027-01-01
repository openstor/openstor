package iam

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
)

type review5ReadErrStore struct {
	*durableMemStore
	failRegularFor string
	failSAFor      string
}

func (s *review5ReadErrStore) loadIAMConfig(ctx context.Context, item interface{}, path string) error {
	if s.failRegularFor != "" && path == getUserIdentityPath(s.failRegularFor, RegularUser) {
		return errors.New("injected transient durable config read error")
	}
	return s.durableMemStore.loadIAMConfig(ctx, item, path)
}

func (s *review5ReadErrStore) loadUser(ctx context.Context, user string, userType UserType, m map[string]UserIdentity) error {
	if (userType == RegularUser && user == s.failRegularFor) || (userType == ServiceAccountUser && user == s.failSAFor) {
		return errors.New("injected transient durable read error")
	}
	return s.durableMemStore.loadUser(ctx, user, userType, m)
}

func TestCreateUserIfAbsentFailsClosedOnDurableReadErrors(t *testing.T) {
	t.Run("regular user read error", func(t *testing.T) {
		sys, base := newDurableTestSys(t)
		st := &review5ReadErrStore{durableMemStore: base}
		sys.store = st
		sys.objectLayer = parentLockObjStub{locker: storagelock.NewNSLockMap(false).NewNSLock(nil, types.OpenStorMetaBucket, parentLockName("iam:u1"))}
		epoch, _ := newParentEpoch()
		existing := UserIdentity{Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
			Credentials: auth.Credentials{AccessKey: "u1", SecretKey: "S1", Status: auth.AccountOn}}
		base.mu.Lock()
		base.users["u1"] = existing
		base.mu.Unlock()
		if err := base.saveIAMConfig(ctxBGForTest(), existing, getUserIdentityPath("u1", RegularUser)); err != nil {
			t.Fatal(err)
		}

		st.failRegularFor = "u1"
		err := sys.CreateUserIfAbsent("u1", admin.UserInfo{SecretKey: "S2", Status: admin.AccountEnabled})
		if err == nil {
			t.Fatal("CreateUserIfAbsent must fail closed on durable regular-user read error, not overwrite user")
		}
		base.mu.Lock()
		after := base.users["u1"]
		base.mu.Unlock()
		if after.Credentials.SecretKey != "S1" || after.ParentEpoch != epoch {
			t.Fatalf("existing user mutated on failed closed createOnly: %+v", after)
		}
	})

	t.Run("service account read error", func(t *testing.T) {
		sys, base := newDurableTestSys(t)
		st := &review5ReadErrStore{durableMemStore: base}
		sys.store = st
		sys.objectLayer = parentLockObjStub{locker: storagelock.NewNSLockMap(false).NewNSLock(nil, types.OpenStorMetaBucket, parentLockName("iam:sa1"))}
		st.failSAFor = "sa1"
		err := sys.CreateUserIfAbsent("sa1", admin.UserInfo{SecretKey: "S2", Status: admin.AccountEnabled})
		if err == nil {
			t.Fatal("CreateUserIfAbsent must fail closed on durable service-account probe read error")
		}
		base.mu.Lock()
		_, created := base.users["sa1"]
		base.mu.Unlock()
		if created {
			t.Fatal("user was created despite durable service-account probe failure")
		}
	})
}

func newReview5OIDCPair(t *testing.T) (*Sys, *Sys, *durableMemStore, string) {
	t.Helper()
	sysA, st := newDurableTestSys(t)
	_, cfg, _ := newReviewRSAKey(t)
	sobj := newSharedNSLockObj()
	sysA.objectLayer = sobj
	sysA.isDistErasure = true
	if err := sysA.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	sysB, err := NewSys(context.Background(), Deps{RootCreds: sysA.rootCreds, OIDCConfig: cfg, Logger: sysA.logger, Context: context.Background()})
	if err != nil {
		t.Fatal(err)
	}
	sysB.store = st
	sysB.objectLayer = sobj
	sysB.isDistErasure = true
	sysB.iamPolicyDocsMap["readonly"] = iampolicy.ReadOnly
	if err := sysB.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return sysA, sysB, st, OIDCVirtualParent(cfg.DiscoveryDoc.Issuer, cfg.ClientID, "bob")
}

func TestRevokeParentNonRotatingRetainsExactTargetsForRetry(t *testing.T) {
	sysA, sysB, _, virtualParent := newReview5OIDCPair(t)
	now := time.Now().UTC()
	bChild := issueTempForTest(t, sysB, ParentKindOIDC, virtualParent, "default", "sid-retry-1", now, now.Add(time.Hour))
	ctx := context.Background()

	revoked1, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(revoked1) != 1 {
		t.Fatalf("attempt 1 expected 1 target, got %+v err=%v", revoked1, err)
	}
	// Simulate peer B fan-out failure: B still holds the session in memory.
	if _, ok := sysB.GetUser(bChild.AccessKey); !ok {
		t.Fatal("precondition: B still holds session in memory")
	}

	// Retry on a DIFFERENT node (or restarted initiator): must re-derive exact retained target from durable record.
	revoked2, err := sysB.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil {
		t.Fatalf("retry RevokeParent failed: %v", err)
	}
	if len(revoked2) != 1 || revoked2[0].AccessKey != bChild.AccessKey || revoked2[0].SessionGeneration != revoked1[0].SessionGeneration {
		t.Fatalf("retry on peer must re-return exact retained target for B's still-cached session, got %+v", revoked2)
	}
	// Deliver the exact invalidation from retry to B: B's cached session must die.
	for _, r := range revoked2 {
		if err := sysB.InvalidateTemp(ctx, r.AccessKey, r.SessionGeneration, sysA.Revision()); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := sysB.GetUser(bChild.AccessKey); ok {
		t.Fatal("B still accepts revoked session after retry fan-out delivered")
	}

	// Before peer fan-out is acknowledged, targets remain retained across further retries.
	revoked3, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(revoked3) != 1 {
		t.Fatalf("retained target must survive until acknowledged, got %+v err=%v", revoked3, err)
	}
	// Clearing after full acknowledgement drops retained targets so future revocations report 0.
	if err := sysA.ClearRevokeTargets(ctx, ParentKindOIDC, virtualParent, "default", revoked3); err != nil {
		t.Fatal(err)
	}
	revoked4, err := sysB.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(revoked4) != 0 {
		t.Fatalf("after ClearRevokeTargets a fresh revocation must have 0 targets, got %+v err=%v", revoked4, err)
	}
}

func TestClearRevokeTargetsSubtractsOnlyDeliveredGenerations(t *testing.T) {
	sysA, _, _, virtualParent := newReview5OIDCPair(t)
	ctx := context.Background()
	now := time.Now().UTC()
	b1 := issueTempForTest(t, sysA, ParentKindOIDC, virtualParent, "default", "sid-race-1", now, now.Add(time.Hour))

	// Call A revokes b1 and obtains revokedA=[b1] (retained {b1}).
	revokedA, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(revokedA) != 1 || revokedA[0].AccessKey != b1.AccessKey {
		t.Fatalf("call A setup failed: %+v err=%v", revokedA, err)
	}
	// Before A's fan-out finishes, a new session b2 appears and call B revokes it (retained {b1,b2}).
	_ = issueTempForTest(t, sysA, ParentKindOIDC, virtualParent, "default", "sid-race-2", now.Add(time.Millisecond), now.Add(time.Hour))
	revokedB, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(revokedB) != 2 {
		t.Fatalf("call B setup failed: %+v err=%v", revokedB, err)
	}

	// Call A's fan-out for [b1] succeeds and acknowledges ONLY its delivered targets.
	if err := sysA.ClearRevokeTargets(ctx, ParentKindOIDC, virtualParent, "default", revokedA); err != nil {
		t.Fatal(err)
	}
	// B's unacknowledged b2 must STILL be retained for retry, while already-acknowledged b1 is dropped.
	remaining, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(remaining) != 1 {
		t.Fatalf("expected exactly 1 remaining unacknowledged target (b2), got %+v err=%v", remaining, err)
	}
	if _, expectedAK := b1.AccessKey, b1.AccessKey; remaining[0].AccessKey == expectedAK {
		t.Fatalf("already-acknowledged b1 was not removed or wrong target remained: %+v (b1=%s)", remaining, b1.AccessKey)
	}
	if err := sysA.ClearRevokeTargets(ctx, ParentKindOIDC, virtualParent, "default", remaining); err != nil {
		t.Fatal(err)
	}
	after, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(after) != 0 {
		t.Fatalf("expected empty retained targets after acknowledging b2, got %+v err=%v", after, err)
	}
}

type failRetainSaveStore struct {
	*durableMemStore
	fail bool
}

func (s *failRetainSaveStore) saveIAMConfig(ctx context.Context, item interface{}, path string, opts ...options) error {
	if s.fail && strings.HasPrefix(path, iamRevokeTargetsPrefix) {
		return errors.New("injected transient retention write failure")
	}
	return s.durableMemStore.saveIAMConfig(ctx, item, path, opts...)
}

func TestRevokeParentWriteAheadRetentionAbortsBeforePurgeOnSaveFailure(t *testing.T) {
	sysA, sysB, st, virtualParent := newReview5OIDCPair(t)
	ctx := context.Background()
	failing := &failRetainSaveStore{durableMemStore: st, fail: true}
	sysA.store = failing

	bChild := issueTempForTest(t, sysB, ParentKindOIDC, virtualParent, "default", "sid-wal-1", time.Now().UTC(), time.Now().UTC().Add(time.Hour))

	// Attempt 1: retention write fails -> RevokeParent MUST fail BEFORE any destructive purge.
	_, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err == nil {
		t.Fatal("expected retention save failure to abort RevokeParent")
	}
	// Durable record must still exist and B's cache must still hold the session (no destructive purge happened).
	st.mu.Lock()
	_, durableStillThere := st.users[bChild.AccessKey]
	st.mu.Unlock()
	if !durableStillThere {
		t.Fatal("WAL violated: session was purged from durable store despite retention save failing")
	}
	if _, ok := sysB.GetUser(bChild.AccessKey); !ok {
		t.Fatal("B session unexpectedly gone before any invalidation was sent")
	}

	// Recovery: write succeeds, then revocation purges and returns exact target; after delivery + clear no further targets.
	failing.fail = false
	revoked, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(revoked) != 1 || revoked[0].AccessKey != bChild.AccessKey {
		t.Fatalf("recovery retry expected 1 target, got %+v err=%v", revoked, err)
	}
	for _, r := range revoked {
		if err := sysB.InvalidateTemp(ctx, r.AccessKey, r.SessionGeneration, sysA.Revision()); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := sysB.GetUser(bChild.AccessKey); ok {
		t.Fatal("B still accepts session after recovery fan-out")
	}
	if err := sysA.ClearRevokeTargets(ctx, ParentKindOIDC, virtualParent, "default", revoked); err != nil {
		t.Fatal(err)
	}
}

func TestRevokeParentNeverSilentlyTruncatesRetainedTargets(t *testing.T) {
	sysA, sysB, _, virtualParent := newReview5OIDCPair(t)
	ctx := context.Background()
	now := time.Now().UTC()
	scope := "oidc:default:" + virtualParent

	// Seed 1024 retained unacknowledged generations from earlier failed fan-outs.
	prior := make([]RevokedSession, 0, 1024)
	for i := 0; i < 1024; i++ {
		ak := "zz-retained-" + strings.Repeat("0", 4) + string(rune('A'+(i%26)))
		ak = fmt.Sprintf("zz-retained-%04d", i)
		prior = append(prior, RevokedSession{AccessKey: ak, SessionGeneration: fmt.Sprintf("gen-%04d", i), ParentKind: ParentKindOIDC, ProviderID: "default"})
	}
	rec := revokeTargetsRecord{Version: revokeTargetsVersion, Scope: scope, Sessions: prior, ExpiresAt: now.Add(time.Hour)}
	sysA.store.lock()
	if err := sysA.store.saveIAMConfig(ctx, &rec, revokeTargetsConfigPath(scope)); err != nil {
		sysA.store.unlock()
		t.Fatal(err)
	}
	sysA.store.unlock()

	live := issueTempForTest(t, sysB, ParentKindOIDC, virtualParent, "default", "sid-overflow-live", now, now.Add(time.Hour))
	revoked, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil {
		t.Fatalf("RevokeParent failed: %v", err)
	}
	if len(revoked) != 1025 {
		t.Fatalf("silent truncation dropped unacknowledged targets: got %d targets, expected all 1025", len(revoked))
	}
	foundLive := false
	for _, r := range revoked {
		if r.AccessKey == live.AccessKey {
			foundLive = true
		}
	}
	if !foundLive {
		t.Fatal("live target missing from returned revoked union")
	}
	// Acknowledge all 1025 -> record fully cleared.
	if err := sysA.ClearRevokeTargets(ctx, ParentKindOIDC, virtualParent, "default", revoked); err != nil {
		t.Fatal(err)
	}
	after, err := sysA.RevokeParent(ctx, ParentKindOIDC, virtualParent, "default")
	if err != nil || len(after) != 0 {
		t.Fatalf("expected 0 targets after acknowledging full set, got %d err=%v", len(after), err)
	}
}

func ctxBGForTest() context.Context { return context.Background() }

func TestCreateUserIfAbsentRefusesInvalidShapeDurableRecord(t *testing.T) {
	sys, base := newDurableTestSys(t)
	sys.objectLayer = parentLockObjStub{locker: storagelock.NewNSLockMap(false).NewNSLock(nil, types.OpenStorMetaBucket, parentLockName("iam:u-bad"))}
	// Persist a JSON document that fails normalizeLegacy (temp kind under RegularUser path).
	raw := UserIdentity{Version: 1, CredentialKind: CredentialKindTemp,
		Credentials: auth.Credentials{AccessKey: "u-bad", SecretKey: "orig", SessionToken: "tok", Status: auth.AccountOn}}
	path := getUserIdentityPath("u-bad", RegularUser)
	if err := base.saveIAMConfig(context.Background(), raw, path); err != nil {
		t.Fatal(err)
	}
	base.mu.Lock()
	before := append([]byte(nil), base.config[path]...)
	base.mu.Unlock()

	err := sys.CreateUserIfAbsent("u-bad", admin.UserInfo{SecretKey: "attacker-new-secret", Status: admin.AccountEnabled})
	if !errors.Is(err, ErrUserAlreadyExists) {
		t.Fatalf("expected ErrUserAlreadyExists for invalid-shape durable record, got %v", err)
	}
	base.mu.Lock()
	after := base.config[path]
	base.mu.Unlock()
	if string(before) != string(after) {
		t.Fatal("invalid-shape durable record was overwritten despite createOnly conflict")
	}
}
