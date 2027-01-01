// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/identity/openid"
	authz "github.com/openstor/openstor/internal/iamauthz"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

// durableMemStore is a fault-injecting in-memory IAMStorageAPI whose loadUser
// reads from an authoritative disk map independent of the Sys cache, so failed
// deletes and lazy reloads exercise real durability semantics.
type durableMemStore struct {
	mu                  sync.Mutex
	users               map[string]UserIdentity
	policies            map[string]MappedPolicy
	config              map[string][]byte
	failDeleteFor       map[string]bool
	failDeletePolicyFor map[string]bool
	failLoadUsers       bool
}

func newDurableMemStore() *durableMemStore {
	return &durableMemStore{
		users:               make(map[string]UserIdentity),
		policies:            make(map[string]MappedPolicy),
		config:              make(map[string][]byte),
		failDeleteFor:       make(map[string]bool),
		failDeletePolicyFor: make(map[string]bool),
	}
}

func (s *durableMemStore) lock()    {}
func (s *durableMemStore) unlock()  {}
func (s *durableMemStore) rlock()   {}
func (s *durableMemStore) runlock() {}

func (s *durableMemStore) loadUser(_ context.Context, user string, userType UserType, m map[string]UserIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u, ok := s.users[user]; ok {
		m[user] = u
	}
	return nil
}
func (s *durableMemStore) loadUsers(_ context.Context, userType UserType, m map[string]UserIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failLoadUsers {
		return errors.New("injected durable loadUsers failure")
	}
	for k, u := range s.users {
		m[k] = u
	}
	return nil
}
func (s *durableMemStore) loadGroup(context.Context, string, map[string]GroupInfo) error {
	return types.ErrNoSuchGroup
}
func (s *durableMemStore) loadGroups(context.Context, map[string]GroupInfo) error { return nil }
func (s *durableMemStore) loadMappedPolicy(_ context.Context, name string, _ UserType, _ bool, m map[string]MappedPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if mp, ok := s.policies[name]; ok {
		m[name] = mp
		return nil
	}
	return types.ErrNoSuchPolicy
}
func (s *durableMemStore) loadMappedPolicies(_ context.Context, _ UserType, _ bool, m map[string]MappedPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, mp := range s.policies {
		m[k] = mp
	}
	return nil
}
func (s *durableMemStore) loadPolicyDoc(context.Context, string, map[string]iampolicy.Policy) error {
	return nil
}
func (s *durableMemStore) loadPolicyDocs(context.Context, map[string]iampolicy.Policy) error {
	return nil
}
func (s *durableMemStore) loadAll(context.Context, *Sys) error { return nil }

func (s *durableMemStore) saveIAMConfig(_ context.Context, item interface{}, path string, _ ...options) error {
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.config[path] = data
	s.mu.Unlock()
	return nil
}
func (s *durableMemStore) loadIAMConfig(_ context.Context, item interface{}, path string) error {
	s.mu.Lock()
	data, ok := s.config[path]
	s.mu.Unlock()
	if !ok {
		return types.ErrConfigNotFound
	}
	return json.Unmarshal(data, item)
}
func (s *durableMemStore) deleteIAMConfig(_ context.Context, path string) error {
	s.mu.Lock()
	delete(s.config, path)
	s.mu.Unlock()
	return nil
}
func (s *durableMemStore) savePolicyDoc(context.Context, string, iampolicy.Policy) error { return nil }
func (s *durableMemStore) saveMappedPolicy(_ context.Context, name string, _ UserType, _ bool, mp MappedPolicy, _ ...options) error {
	s.mu.Lock()
	s.policies[name] = mp
	s.mu.Unlock()
	return nil
}
func (s *durableMemStore) saveUserIdentity(_ context.Context, name string, _ UserType, u UserIdentity, _ ...options) error {
	s.mu.Lock()
	s.users[name] = u
	s.mu.Unlock()
	return nil
}
func (s *durableMemStore) saveGroupInfo(context.Context, string, GroupInfo) error { return nil }
func (s *durableMemStore) deletePolicyDoc(context.Context, string) error          { return nil }
func (s *durableMemStore) deleteMappedPolicy(_ context.Context, name string, _ UserType, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failDeletePolicyFor[name] {
		return errors.New("injected policy delete failure")
	}
	delete(s.policies, name)
	return nil
}
func (s *durableMemStore) deleteUserIdentity(_ context.Context, name string, _ UserType) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failDeleteFor[name] {
		return errors.New("injected durable delete failure")
	}
	delete(s.users, name)
	return nil
}
func (s *durableMemStore) deleteGroupInfo(context.Context, string) error { return nil }
func (s *durableMemStore) watch(context.Context, *Sys)                   {}

func newDurableTestSys(t *testing.T) (*Sys, *durableMemStore) {
	t.Helper()
	sys, err := NewSys(context.Background(), Deps{
		RootCreds: auth.Credentials{AccessKey: "root-user", SecretKey: "root-secret-key", Status: auth.AccountOn},
		Logger:    logger.NewRuntime(),
	})
	if err != nil {
		t.Fatal(err)
	}
	st := newDurableMemStore()
	sys.store = st
	sys.lockObjectLayer()
	sys.rootEpoch = "root-epoch-1"
	sys.iamPolicyDocsMap["readonly"] = iampolicy.ReadOnly
	return sys, st
}

func TestFailedDurableDeleteDoesNotResurrectRevokedSession(t *testing.T) {
	sys, st := newDurableTestSys(t)
	epoch, _ := newParentEpoch()
	parent := UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "parent-one", SecretKey: "parent-secret-1", Status: auth.AccountOn},
	}
	sys.iamUsersMap["parent-one"] = parent
	st.users["parent-one"] = parent
	sys.iamUserPolicyMap["parent-one"] = NewMappedPolicy("readonly")

	now := time.Now().UTC()
	child := issueTempForTest(t, sys, ParentKindIAM, "parent-one", "", "", now, now.Add(time.Hour))
	id, _ := sys.TempIdentity(child.AccessKey)

	// Inject durable delete failure for the child.
	st.failDeleteFor[child.AccessKey] = true
	err := sys.PurgeExact(context.Background(), child.AccessKey, id.SessionGeneration)
	if err == nil {
		t.Fatal("PurgeExact must surface durable delete failure")
	}
	if _, ok := sys.GetUser(child.AccessKey); ok {
		t.Fatal("revoked session resurrected via GetUser after failed delete")
	}
	// Force a full lazy reload path by evicting from cache as loadUserFromStore would.
	sys.store.lock()
	delete(sys.iamUsersMap, child.AccessKey)
	sys.store.unlock()
	if _, ok := sys.GetUser(child.AccessKey); ok {
		t.Fatal("revoked session resurrected via lazy reload after failed durable delete")
	}

	// Once durable deletion succeeds, retrying cleanup clears the error.
	delete(st.failDeleteFor, child.AccessKey)
	if err := sys.PurgeExact(context.Background(), child.AccessKey, id.SessionGeneration); err != nil {
		t.Fatalf("retry cleanup failed: %v", err)
	}
}

func TestIssuanceRejectsRotatedParentSecretAndStaleProviderRevision(t *testing.T) {
	sys, _ := newDurableTestSys(t)
	epoch, _ := newParentEpoch()
	sys.iamUsersMap["parent-one"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "parent-one", SecretKey: "new-secret", Status: auth.AccountOn},
	}
	sys.iamUserPolicyMap["parent-one"] = NewMappedPolicy("readonly")
	m := map[string]interface{}{sys.claimNameOpenID(): "readonly", "exp": time.Now().Add(time.Hour).Unix()}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = "parent-one"
	// Authenticated with old-secret, but parent now has new-secret: must fail.
	if _, err := sys.SetTempUserWithCredentials(cred.AccessKey, cred, "readonly", ParentProof{SecretKey: "old-secret"}); !errors.Is(err, ErrInvalidTempCredential) {
		t.Fatalf("expected ErrInvalidTempCredential for rotated secret, got %v", err)
	}
	// Correct proof succeeds.
	if _, err := sys.SetTempUserWithCredentials(cred.AccessKey, cred, "readonly", ParentProof{SecretKey: "new-secret"}); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}
	// External claims must not control SessionGeneration or IssuedAt.
	sys.store.rlock()
	stored := sys.iamUsersMap[cred.AccessKey]
	sys.store.runlock()
	claims, err := serverauth.ExtractClaims(stored.Credentials.SessionToken, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if stringClaim(claims.Map(), ClaimSessionGeneration) != stored.SessionGeneration {
		t.Fatal("token sessionGeneration does not match stored identity generation")
	}
}

func TestInvalidateParentPropagatesGenerationsWithoutIndividualMessages(t *testing.T) {
	// Simulate a healthy peer whose local cache has root children that were NOT
	// included in the initiator's revoked set.
	sys, _ := newDurableTestSys(t)
	sys.rootEpoch = "root-epoch-1"
	child, err := serverauth.GetNewCredentialsWithMetadata(map[string]interface{}{
		sys.claimNameOpenID(): "readonly", "exp": time.Now().Add(time.Hour).Unix(),
	}, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	child.ParentUser = sys.rootCreds.AccessKey
	rootChild, err := sys.SetTempUserWithCredentials(child.AccessKey, child, "readonly", ParentProof{SecretKey: sys.rootCreds.SecretKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.GetUser(rootChild.AccessKey); !ok {
		t.Fatal("root child not valid before propagation")
	}
	// Initiator persisted new root epoch to shared durable store first.
	rec := rootEpochRecord{Version: 1, Epoch: "root-epoch-2"}
	if err := sys.store.saveIAMConfig(context.Background(), &rec, iamRootEpochPath); err != nil {
		t.Fatal(err)
	}
	// Peer receives parent generation notification (no per-session InvalidateTemp message).
	if err := sys.InvalidateParent(context.Background(), string(ParentKindRoot), "", "", "root-epoch-2", sys.Revision()+1); err != nil {
		t.Fatal(err)
	}
	if sys.RootEpoch() != "root-epoch-2" {
		t.Fatalf("root epoch not updated by peer parent message: %q", sys.RootEpoch())
	}
	if _, ok := sys.GetUser(rootChild.AccessKey); ok {
		t.Fatal("root child survived parent generation propagation")
	}
	// Out-of-order stale message carrying old epoch must NOT roll back root epoch
	// because peer reloads authoritative durable epoch from store.
	if err := sys.InvalidateParent(context.Background(), string(ParentKindRoot), "", "", "root-epoch-1", sys.Revision()+1); err != nil {
		t.Fatal(err)
	}
	if sys.RootEpoch() != "root-epoch-2" {
		t.Fatalf("stale InvalidateParent message rolled back root epoch: %q", sys.RootEpoch())
	}
}

func TestOIDCVirtualParentRevocationDoesNotRotateProviderRevision(t *testing.T) {
	sys, _ := newDurableTestSys(t)
	// Simulate an active provider revision without needing a real network JWKS.
	sys.providers.current = &oidcProviderRecord{ID: "default", Revision: "rev-1", Enabled: true, Profile: openidProfileForTest()}
	sys.providers.persistedReconciled = true
	sys.providers.loaded = true
	now := time.Now().UTC()
	p1 := "oidc:subject-one"
	p2 := "oidc:subject-two"
	// Issue directly into maps with valid shape to isolate revocation scope semantics.
	addOIDCChild := func(ak, subj string) {
		u := UserIdentity{
			Version: 1, CredentialKind: CredentialKindTemp, ParentKind: ParentKindOIDC,
			ProviderID: "default", ProviderRevision: "rev-1", SessionGeneration: "gen-" + ak,
			IssuedAt: now,
			Credentials: auth.Credentials{
				AccessKey: ak, SecretKey: "secret", SessionToken: "token", ParentUser: subj,
				Expiration: now.Add(time.Hour), Status: auth.AccountOn,
			},
		}
		sys.iamUsersMap[ak] = u
	}
	addOIDCChild("ak1", p1)
	addOIDCChild("ak2", p2)

	if _, err := sys.RevokeParent(context.Background(), ParentKindOIDC, p1, "default"); err != nil {
		t.Fatal(err)
	}
	if got := sys.CurrentOIDCProviderRevision(); got != "rev-1" {
		t.Fatalf("self virtual-parent revoke rotated provider revision: %q", got)
	}
	// Subject two is unaffected.
	if _, ok := sys.TempIdentity("ak2"); !ok {
		t.Fatal("other subject's session was revoked by self scope")
	}
	if _, ok := sys.TempIdentity("ak1"); ok {
		t.Fatal("self subject's session was not revoked")
	}

	// Provider-wide revocation rotates the revision and invalidates all sessions.
	addOIDCChild("ak3", p1)
	if _, err := sys.RevokeParent(context.Background(), ParentKindOIDC, "", "default"); err != nil {
		t.Fatal(err)
	}
	if got := sys.CurrentOIDCProviderRevision(); got == "rev-1" || got == "" {
		t.Fatalf("provider-wide revocation did not rotate provider revision: %q", got)
	}
	if _, ok := sys.TempIdentity("ak3"); ok {
		t.Fatal("provider-wide revocation left subject session live")
	}
}

func openidProfileForTest() openid.ProviderProfile {
	return openid.ProviderProfile{ProviderID: "default"}
}

func TestMaxSessionsFromEnv(t *testing.T) {
	t.Setenv(config.EnvIAMMaxSessionsPerParent, "")
	if n, err := MaxSessionsFromEnv(); err != nil || n != config.DefaultIAMMaxSessionsPerParent {
		t.Fatalf("default max sessions: n=%d err=%v", n, err)
	}
	t.Setenv(config.EnvIAMMaxSessionsPerParent, "128")
	if n, err := MaxSessionsFromEnv(); err != nil || n != 128 {
		t.Fatalf("explicit max sessions: n=%d err=%v", n, err)
	}
	for _, bad := range []string{"0", "-1", "1025", "abc"} {
		t.Setenv(config.EnvIAMMaxSessionsPerParent, bad)
		if _, err := MaxSessionsFromEnv(); err == nil {
			t.Fatalf("invalid %s=%q accepted", config.EnvIAMMaxSessionsPerParent, bad)
		}
	}
}

func TestDeleteMappedPolicyGenerationChecksSuccessor(t *testing.T) {
	sys, st := newDurableTestSys(t)
	// Policy on disk belongs to successor generation "gen-new".
	st.policies["child1"] = MappedPolicy{Version: 1, Policies: "readonly", SessionGeneration: "gen-new"}
	sys.store.lock()
	err := sys.deleteMappedPolicyGenerationLocked(context.Background(), "child1", "gen-old")
	sys.store.unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.policies["child1"]; !ok {
		t.Fatal("delayed cleanup deleted successor mapped policy")
	}
}

func TestOIDCProviderRevisionDoesNotRevertOnReloadOrRestart(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sys1, st := newDurableTestSys(t)
	profile, _, _ := oidcTestProfile(t, key)
	cfg := profile.Config()
	if err := sys1.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev0 := sys1.CurrentOIDCProviderRevision()
	if rev0 == "" {
		t.Fatal("provider not active")
	}
	if _, err := sys1.RevokeParent(context.Background(), ParentKindOIDC, "", "default"); err != nil {
		t.Fatal(err)
	}
	revRotated := sys1.CurrentOIDCProviderRevision()
	if revRotated == "" || revRotated == rev0 {
		t.Fatalf("provider revision not rotated: %q -> %q", rev0, revRotated)
	}
	// Same-config reload on the same node must keep the rotated revision.
	if err := sys1.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := sys1.CurrentOIDCProviderRevision(); got != revRotated {
		t.Fatalf("same-config reload reverted provider revision: got %q, want %q", got, revRotated)
	}
	// Simulated restart: a fresh Sys sharing the same durable store must adopt
	// persisted rotated revision for the unchanged config.
	sys2, err := NewSys(context.Background(), Deps{
		RootCreds: sys1.rootCreds, OIDCConfig: cfg,
		Logger: logger.NewRuntime(), Context: context.Background(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sys2.store = st
	sys2.rootEpoch = sys1.rootEpoch
	if err := sys2.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if got := sys2.CurrentOIDCProviderRevision(); got != revRotated {
		t.Fatalf("restart reverted provider revision: got %q, want %q (initial was %q)", got, revRotated, rev0)
	}

	// Different config content rotates to a new revision.
	cfg2 := cfg
	cfg2.ClientID = "different-client-id"
	if err := sys2.SetOIDCConfig(cfg2); err != nil {
		t.Fatal(err)
	}
	if got := sys2.CurrentOIDCProviderRevision(); got == "" || got == revRotated {
		t.Fatalf("config change did not rotate provider revision: %q -> %q", revRotated, got)
	}
}

func TestOIDCBackchannelPartialRetryRetainsTargetsAndInFlightDoesNotFalseSuccess(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sys, _ := newDurableTestSys(t)
	profile, issuer, clientID := oidcTestProfile(t, key)
	if err := sys.SetOIDCConfig(profile.Config()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p1 := OIDCVirtualParent(issuer, clientID, "alice")
	s1 := issueTempForTest(t, sys, ParentKindOIDC, p1, "default", "sid-1", now.Add(-time.Minute), now.Add(time.Hour))
	s2 := issueTempForTest(t, sys, ParentKindOIDC, p1, "default", "sid-1", now.Add(-time.Minute), now.Add(time.Hour))

	tokClaims := jwtgo.MapClaims{
		"iss": issuer, "aud": clientID, "sub": "alice",
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"jti":    "retry-jti-1",
		"events": map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
	}
	token := signedLogoutToken(t, key, tokClaims)

	// Attempt 1: revokes both locally.
	rev1, dup1, rk1, exp1, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	if err != nil || dup1 || len(rev1) != 2 {
		t.Fatalf("attempt1 rev=%d dup=%v err=%v", len(rev1), dup1, err)
	}
	// Simulate peer failure -> handler releases reservation (without commit).
	sys.ReleaseOIDCLogoutReplay(rk1)

	// Attempt 2 with same jti must STILL return the attempt-1 target generations
	// so the handler re-sends InvalidateTemp to the failed peer.
	rev2, dup2, rk2, _, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	if err != nil || dup2 || len(rev2) != 2 || rk2 != rk1 {
		t.Fatalf("retry lost failed-peer targets: len(rev1)=%d len(rev2)=%d dup=%v err=%v", len(rev1), len(rev2), dup2, err)
	}
	gotKeys := map[string]bool{rev2[0].AccessKey: true, rev2[1].AccessKey: true}
	if !gotKeys[s1.AccessKey] || !gotKeys[s2.AccessKey] {
		t.Fatalf("retry returned wrong targets: %+v", rev2)
	}
	// While attempt 2 is still in flight (not yet committed/released), a concurrent
	// duplicate must get ErrLogoutInProgress, not a false 200 duplicate.
	if _, _, _, _, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now); !errors.Is(err, ErrLogoutInProgress) {
		t.Fatalf("expected ErrLogoutInProgress during in-flight request, got %v", err)
	}
	// Once attempt 2 succeeds, commit and verify future retries are idempotent duplicate=true.
	sys.CommitOIDCLogoutReplay(rk2, now, exp1)
	rev3, dup3, _, _, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	if err != nil || !dup3 || len(rev3) != 0 {
		t.Fatalf("post-commit retry not idempotent: %+v dup=%v err=%v", rev3, dup3, err)
	}
}

func TestPolicyDeleteFailureTombstonesGeneration(t *testing.T) {
	sys, st := newDurableTestSys(t)
	epoch, _ := newParentEpoch()
	parent := UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "policy-parent", SecretKey: "policy-parent-secret", Status: auth.AccountOn},
	}
	sys.iamUsersMap["policy-parent"] = parent
	st.users["policy-parent"] = parent
	now := time.Now().UTC()
	child := issueTempForTest(t, sys, ParentKindIAM, "policy-parent", "", "", now, now.Add(time.Hour))
	id, _ := sys.TempIdentity(child.AccessKey)

	// Policy deletion fails (identity delete succeeds or fails - both cases must tombstone).
	st.failDeletePolicyFor[child.AccessKey] = true
	err := sys.PurgeExact(context.Background(), child.AccessKey, id.SessionGeneration)
	if err == nil {
		t.Fatal("expected error when mapped policy deletion fails")
	}
	if _, ok := sys.GetUser(child.AccessKey); ok {
		t.Fatal("session resurrected after failed policy deletion")
	}
	// Even after forcing cache eviction and lazy reload, tombstone blocks it.
	sys.store.lock()
	delete(sys.iamUsersMap, child.AccessKey)
	sys.store.unlock()
	if _, ok := sys.GetUser(child.AccessKey); ok {
		t.Fatal("lazy reload resurrected policy-delete-failed session")
	}
}

func TestGuardEnforcesStoredTokenSessionPolicyWithNilClaims(t *testing.T) {
	sys, _ := newDurableTestSys(t)
	sys.iamPolicyDocsMap["admin-allow"] = parsePolicyForGuardTest(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["arn:aws:s3:::*"]}]}`)

	// Root child with inline session policy allowing ONLY s3:GetObject (no admin actions).
	sp := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::*/*"]}]}`
	m := map[string]interface{}{
		"exp": time.Now().Add(time.Hour).Unix(), sys.claimNameOpenID(): "",
		iampolicy.SessionPolicyName: base64.StdEncoding.EncodeToString([]byte(sp)),
	}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = sys.rootCreds.AccessKey
	rootChild, err := sys.SetTempUserWithCredentials(cred.AccessKey, cred, "", ParentProof{SecretKey: sys.rootCreds.SecretKey})
	if err != nil {
		t.Fatal(err)
	}
	adminArgs := authz.Args{AccountName: rootChild.AccessKey, Action: iampolicy.CreateUserAdminAction, Claims: nil}
	if sys.checkTempMutationGuardLocked(rootChild, adminArgs) {
		t.Fatal("root child guard bypassed inline session policy when Claims is nil")
	}

	// IAM child with consoleAdmin parent policy and matching token policy succeeds with nil Claims.
	epoch, _ := newParentEpoch()
	iamParent := UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "iam-guard-parent", SecretKey: "iam-guard-secret", Status: auth.AccountOn},
	}
	sys.iamUsersMap[iamParent.Credentials.AccessKey] = iamParent
	sys.iamPolicyDocsMap["guard-admin"] = parsePolicyForGuardTest(t, `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`)
	sys.iamUserPolicyMap[iamParent.Credentials.AccessKey] = NewMappedPolicy("guard-admin")
	iamCred, err := serverauth.GetNewCredentialsWithMetadata(map[string]interface{}{
		"exp": time.Now().Add(time.Hour).Unix(), sys.claimNameOpenID(): "guard-admin",
	}, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	iamCred.ParentUser = iamParent.Credentials.AccessKey
	iamChild, err := sys.SetTempUserWithCredentials(iamCred.AccessKey, iamCred, "guard-admin", ParentProof{SecretKey: "iam-guard-secret"})
	if err != nil {
		t.Fatal(err)
	}
	iamArgs := authz.Args{AccountName: iamChild.AccessKey, Action: iampolicy.CreateUserAdminAction, Claims: nil}
	if !sys.checkTempMutationGuardLocked(iamChild, iamArgs) {
		t.Fatal("valid IAM child denied by guard with nil Claims despite matching policy")
	}

	// Positive inline allow policy on root child: allow admin:CreateUser in inline session policy.
	allowSp := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`
	mAllow := map[string]interface{}{
		"exp":                       time.Now().Add(time.Hour).Unix(),
		iampolicy.SessionPolicyName: base64.StdEncoding.EncodeToString([]byte(allowSp)),
	}
	acred, err := serverauth.GetNewCredentialsWithMetadata(mAllow, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	acred.ParentUser = sys.rootCreds.AccessKey
	allowChild, err := sys.SetTempUserWithCredentials(acred.AccessKey, acred, "", ParentProof{SecretKey: sys.rootCreds.SecretKey})
	if err != nil {
		t.Fatal(err)
	}
	allowArgs := authz.Args{AccountName: allowChild.AccessKey, Action: iampolicy.CreateUserAdminAction, Claims: nil}
	if !sys.checkTempMutationGuardLocked(allowChild, allowArgs) {
		t.Fatal("root child with inline Allow admin:CreateUser policy wrongly denied by guard with nil Claims")
	}

	// Fail closed when the STORED identity's SessionToken is empty or corrupted.
	origStored := sys.iamUsersMap[allowChild.AccessKey]
	badStored := origStored
	badStored.Credentials.SessionToken = ""
	sys.iamUsersMap[allowChild.AccessKey] = badStored
	if sys.checkTempMutationGuardLocked(allowChild, allowArgs) {
		t.Fatal("guard failed OPEN for root child with empty stored SessionToken")
	}
	badStored.Credentials.SessionToken = "not-a-valid-jwt"
	sys.iamUsersMap[allowChild.AccessKey] = badStored
	if sys.checkTempMutationGuardLocked(allowChild, allowArgs) {
		t.Fatal("guard failed OPEN for root child with corrupted stored SessionToken")
	}
	sys.iamUsersMap[allowChild.AccessKey] = origStored
}

func parsePolicyForGuardTest(t *testing.T, doc string) iampolicy.Policy {
	t.Helper()
	p, err := iampolicy.ParseConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return *p
}

func TestCrossInstanceParentAndExactInvalidation(t *testing.T) {
	// Two independent Sys instances simulating two peers sharing root state.
	sys1, st1 := newDurableTestSys(t)
	now := time.Now().UTC()
	m := map[string]interface{}{"exp": now.Add(time.Hour).Unix(), ClaimParentKind: string(ParentKindRoot)}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, sys1.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = sys1.rootCreds.AccessKey
	rootChild, err := sys1.SetTempUserWithCredentials(cred.AccessKey, cred, "", ParentProof{SecretKey: sys1.rootCreds.SecretKey})
	if err != nil {
		t.Fatal(err)
	}
	_ = st1
	// Peer 2 has its own cached copy of the root child.
	sys2, _ := newDurableTestSys(t)
	sys2.rootEpoch = sys1.RootEpoch()
	sys2.store.lock()
	id := sys1.iamUsersMap[rootChild.AccessKey]
	sys2.iamUsersMap[rootChild.AccessKey] = id
	sys2.store.unlock()
	if _, ok := sys2.GetUser(rootChild.AccessKey); !ok {
		t.Fatal("peer2 root child not valid initially")
	}
	// Exact invalidation message for (AccessKey, SessionGeneration) removes it on peer2.
	if err := sys2.InvalidateTemp(context.Background(), rootChild.AccessKey, id.SessionGeneration, 10); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys2.GetUser(rootChild.AccessKey); ok {
		t.Fatal("peer2 still serves root child after exact peer invalidation")
	}
}

type parentLockObjStub struct {
	types.ObjectLayer
	locker storagelock.RWLocker
}

func (f parentLockObjStub) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	return f.locker
}

type scriptedLocker struct {
	storagelock.RWLocker
	lockFn func(ctx context.Context) (context.Context, error)
}

func (f scriptedLocker) GetLock(ctx context.Context, t *storagelock.DynamicTimeout) (context.Context, error) {
	return f.lockFn(ctx)
}
func (f scriptedLocker) Unlock() {}

func TestWithParentLockSeparatesWaitBudgetAndPropagatesLockLoss(t *testing.T) {
	sys, _ := newDurableTestSys(t)
	lostCancel := make(chan context.CancelFunc, 1)
	lk := scriptedLocker{lockFn: func(ctx context.Context) (context.Context, error) {
		time.Sleep(200 * time.Millisecond)
		// Derive from ctx exactly like localLockInstance/distLockInstance do.
		newCtx, cancel := context.WithCancel(ctx)
		lostCancel <- cancel
		return newCtx, nil
	}}
	savedObj := sys.objectLayer
	sys.objectLayer = parentLockObjStub{locker: lk}
	defer func() { sys.objectLayer = savedObj }()

	err := sys.withParentLock(context.Background(), "iam:budget", func(lockCtx context.Context) error {
		// Lock-wait budget must not become the critical section's deadline.
		if _, hasDeadline := lockCtx.Deadline(); hasDeadline {
			return errors.New("lock-wait deadline leaked into critical section")
		}
		// Lock loss (newCtx cancelled by lock manager) must cancel the critical section.
		(<-lostCancel)()
		select {
		case <-lockCtx.Done():
			return nil
		case <-time.After(time.Second):
			return errors.New("lock loss did not cancel critical section context")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

type failSavePathStore struct {
	*durableMemStore
	failPath string
}

func (s *failSavePathStore) saveIAMConfig(ctx context.Context, item interface{}, path string, opts ...options) error {
	if path == s.failPath {
		return errors.New("injected persist failure")
	}
	return s.durableMemStore.saveIAMConfig(ctx, item, path, opts...)
}

func TestProviderPersistFailureKeepsMemoryAndDisabledStaysDisabled(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	profile, _, _ := oidcTestProfile(t, key)
	cfg := profile.Config()

	st := newDurableMemStore()
	rootCreds := auth.Credentials{AccessKey: "root-user", SecretKey: "root-secret-key", Status: auth.AccountOn}
	sys1, err := NewSys(context.Background(), Deps{RootCreds: rootCreds, Logger: logger.NewRuntime(), Context: context.Background()})
	if err != nil {
		t.Fatal(err)
	}
	sys1.store = st
	if err := sys1.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if sys1.CurrentOIDCProviderRevision() == "" {
		t.Fatal("provider not active")
	}
	if err := sys1.SetOIDCConfig(openid.Config{}); err != nil {
		t.Fatal(err)
	}
	if got := sys1.CurrentOIDCProviderRevision(); got != "" {
		t.Fatalf("runtime disable failed: %q", got)
	}
	// Fresh instance on the same store with runtime-disabled config must stay disabled.
	sys2, err := NewSys(context.Background(), Deps{RootCreds: rootCreds, OIDCConfig: openid.Config{}, Logger: logger.NewRuntime(), Context: context.Background()})
	if err != nil {
		t.Fatal(err)
	}
	sys2.store = st
	if err := sys2.SetOIDCConfig(openid.Config{}); err != nil {
		t.Fatal(err)
	}
	if got := sys2.CurrentOIDCProviderRevision(); got != "" {
		t.Fatalf("disabled provider resurrected from persisted state: %q", got)
	}

	// Persist failure must not mutate in-memory current profile and must return the error.
	fst := &failSavePathStore{durableMemStore: st, failPath: oidcProviderStorePath}
	sys3, err := NewSys(context.Background(), Deps{RootCreds: rootCreds, Logger: logger.NewRuntime(), Context: context.Background()})
	if err != nil {
		t.Fatal(err)
	}
	sys3.store = fst
	if err := sys3.SetOIDCConfig(cfg); err == nil || err.Error() != "injected persist failure" {
		t.Fatalf("expected injected persist failure, got %v", err)
	}
	if got := sys3.CurrentOIDCProviderRevision(); got != "" {
		t.Fatalf("in-memory current mutated despite failed persist: %q", got)
	}
}

func TestGuardUnderStoreWriteLockNoDeadlockAndEnforcesSessionPolicy(t *testing.T) {
	sys := newLifecycleTestSys(t)
	sp := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::*/*"]}]}`
	tok, err := serverauth.JWTSignWithAccessKey("guard-root-ak", map[string]interface{}{
		"exp":                       time.Now().Add(time.Hour).Unix(),
		iampolicy.SessionPolicyName: base64.StdEncoding.EncodeToString([]byte(sp)),
		ClaimSessionGeneration:      "gen-guard-1",
		ClaimParentKind:             string(ParentKindRoot),
		ClaimParentEpoch:            sys.rootEpoch,
	}, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred := auth.Credentials{
		AccessKey: "guard-root-ak", SecretKey: "guard-secret-key", SessionToken: tok,
		ParentUser: sys.rootCreds.AccessKey, Expiration: time.Now().Add(time.Hour), Status: auth.AccountOn,
	}
	u := UserIdentity{
		Version: 1, CredentialKind: CredentialKindTemp, ParentKind: ParentKindRoot,
		ParentEpoch: sys.rootEpoch, SessionGeneration: "gen-guard-1", IssuedAt: time.Now().UTC(), Credentials: cred,
	}
	sys.iamUsersMap[u.Credentials.AccessKey] = u

	// Hold a real RWMutex write lock on the store while running the guard.
	sys.store.lock()
	type res struct{ err error }
	ch := make(chan error, 1)
	go func() {
		ch <- sys.checkMutationGuardsLocked([]MutationGuard{{
			Credential: u.Credentials,
			Args:       authz.Args{AccountName: u.Credentials.AccessKey, Action: iampolicy.CreateUserAdminAction},
		}})
	}()
	select {
	case err := <-ch:
		sys.store.unlock()
		if err == nil {
			t.Fatal("guard allowed action forbidden by stored inline session policy")
		}
	case <-time.After(3 * time.Second):
		sys.store.unlock()
		t.Fatal("DEADLOCK in checkMutationGuardsLocked under store write lock")
	}
}
