package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
)

func TestBackchannelRetainedRetryRePurgesLocallyBeforeCommit(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sys, st := newDurableTestSys(t)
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
		"jti":    "partial-local-purge-jti",
		"events": map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
	}
	token := signedLogoutToken(t, key, tokClaims)

	// Attempt 1: durable delete for s1 fails, so local purge reports an error and
	// must NOT commit the jti replay marker.
	st.failDeleteFor[s1.AccessKey] = true
	rev1, dup1, rk1, exp1, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	var partial *PartialPurgeError
	if !errors.As(err, &partial) || dup1 || len(rev1) != 2 || rk1 == "" {
		t.Fatalf("attempt1 expected PartialPurgeError with retained targets, got rev=%d dup=%v rk=%q err=%v", len(rev1), dup1, rk1, err)
	}
	if _, committed := sys.logoutReplay[rk1]; committed {
		t.Fatal("jti replay marker was committed after failed local purge")
	}
	// Handler releases in-progress reservation on error so IdP retry can run.
	sys.ReleaseOIDCLogoutReplay(rk1)
	st.failDeleteFor[s1.AccessKey] = false

	// Simulate a stale cached copy of s1 reappearing in memory before retry
	// (e.g., cache refresh race). Only a real local re-purge removes it on retry.
	// s1 was tombstoned in memory on attempt 1; reinsert a cache entry directly
	// while clearing the tombstone to model a resurrected local cache row.
	id1 := idForTempAccessKey(sys, s1.AccessKey)
	sys.store.lock()
	delete(sys.deniedTemp, s1.AccessKey+"\x00"+id1.SessionGeneration)
	sys.iamUsersMap[s1.AccessKey] = id1
	sys.store.unlock()

	// Attempt 2 (same jti) hits the retained-target path: it must re-run PurgeExact
	// on all retained sessions, returning success only after local cleanup.
	rev2, dup2, rk2, _, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	if err != nil || dup2 || len(rev2) != 2 || rk2 != rk1 {
		t.Fatalf("attempt2 retained retry failed: rev=%d dup=%v rk=%q err=%v", len(rev2), dup2, rk2, err)
	}
	if _, ok := sys.iamUsersMap[s1.AccessKey]; ok {
		t.Fatal("retained retry did not re-run local purge for resurrected cached session")
	}
	if _, ok := sys.GetUser(s2.AccessKey); ok {
		t.Fatal("session s2 still active after retained retry")
	}
	sys.CommitOIDCLogoutReplay(rk2, now, exp1)
}

func idForTempAccessKey(sys *Sys, accessKey string) UserIdentity {
	st := sys.store.(*durableMemStore)
	st.mu.Lock()
	defer st.mu.Unlock()
	if u, ok := st.users[accessKey]; ok {
		return u
	}
	for _, u := range st.users {
		if u.Credentials.AccessKey == accessKey {
			return u
		}
	}
	return UserIdentity{}
}

func TestBackchannelDistributedDurableLoadFailureDoesNotCommitReplay(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sys, st := newDurableTestSys(t)
	sys.isDistErasure = true
	profile, issuer, clientID := oidcTestProfile(t, key)
	if err := sys.SetOIDCConfig(profile.Config()); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tokClaims := jwtgo.MapClaims{
		"iss": issuer, "aud": clientID, "sub": "nobody",
		"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"jti":    "dist-load-fail-jti",
		"events": map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
	}
	token := signedLogoutToken(t, key, tokClaims)

	st.failLoadUsers = true
	_, _, _, _, err = sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	if err == nil {
		t.Fatal("expected fail-closed error when distributed durable STS load fails")
	}
	// Recovery after transient failure must succeed.
	st.failLoadUsers = false
	rev, dup, rk, exp, err := sys.OIDCBackchannelLogout(context.Background(), "default", token, now)
	_ = rev
	if err != nil || dup {
		t.Fatalf("retry after durable load recovery failed: dup=%v err=%v", dup, err)
	}
	sys.CommitOIDCLogoutReplay(rk, now, exp)
}

func TestOIDCProviderRestartArchivesPreRestartProfileOnConfigChange(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sys1, st := newDurableTestSys(t)
	profile1, _, _ := oidcTestProfile(t, key)
	cfg1 := profile1.Config()
	if err := sys1.SetOIDCConfig(cfg1); err != nil {
		t.Fatal(err)
	}
	rev1 := sys1.CurrentOIDCProviderRevision()
	if rev1 == "" {
		t.Fatal("expected persisted provider revision on sys1")
	}

	// Simulate restart with changed OIDC config: NewSys runs SetOIDCConfig before
	// store attach (pre-store unreconciled r.current), then InitStore reconciles.
	profile2 := profile1
	profile2.ClientID = "changed-client-after-restart"
	cfg2 := profile2.Config()
	sys2, err := NewSys(context.Background(), Deps{
		RootCreds: sys1.rootCreds, OIDCConfig: cfg2,
		Logger: sys1.logger, Context: context.Background(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sys2.store = st
	if err := sys2.SetOIDCConfig(cfg2); err != nil {
		t.Fatal(err)
	}
	rev2 := sys2.CurrentOIDCProviderRevision()
	if rev2 == "" || rev2 == rev1 {
		t.Fatalf("config change across restart must rotate provider revision, got %q -> %q", rev1, rev2)
	}
	sys2.providers.mu.RLock()
	archived, ok := sys2.providers.history[rev1]
	sys2.providers.mu.RUnlock()
	if !ok || archived.RetainUntil.IsZero() {
		t.Fatal("pre-restart profile revision missing from history after restart config change")
	}
	// Also confirm persisted state on shared store contains the archived profile.
	var state oidcProviderState
	if err := sys2.store.loadIAMConfig(context.Background(), &state, oidcProviderStorePath); err != nil {
		t.Fatal(err)
	}
	if _, ok := state.History[rev1]; !ok {
		t.Fatal("persisted oidcProviderState does not contain archived pre-restart revision")
	}
}
