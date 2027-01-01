// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package iam

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

func newLifecycleTestSys(t *testing.T) *Sys {
	t.Helper()
	sys, err := NewSys(context.Background(), Deps{
		RootCreds: auth.Credentials{AccessKey: "root-user", SecretKey: "root-secret-key", Status: auth.AccountOn},
		Logger:    logger.NewRuntime(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sys.store = &testMemoryStore{}
	sys.lockObjectLayer()
	if sys.rootEpoch == "" {
		sys.rootEpoch = "root-epoch-1"
	}
	sys.iamPolicyDocsMap["readonly"] = iampolicy.ReadOnly
	return sys
}

func issueTempForTest(t *testing.T, sys *Sys, parentKind ParentKind, parentUser, providerID, sid string, issuedAt time.Time, exp time.Time) auth.Credentials {
	t.Helper()
	m := map[string]interface{}{
		sys.claimNameOpenID(): "readonly",
		"exp":                 exp.Unix(),
		ClaimParentKind:       string(parentKind),
		ClaimProviderID:       providerID,
		ClaimIssuedAt:         issuedAt.UTC().Format(time.RFC3339),
	}
	if sid != "" {
		m[ClaimSID] = sid
	}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = parentUser
	proof := ParentProof{}
	switch parentKind {
	case ParentKindRoot:
		proof.SecretKey = sys.rootCreds.SecretKey
	case ParentKindIAM:
		proof.SecretKey = sys.iamUsersMap[parentUser].Credentials.SecretKey
	case ParentKindOIDC:
		proof.ProviderRevision = sys.CurrentOIDCProviderRevision()
	}
	updated, err := sys.SetTempUserWithCredentials(cred.AccessKey, cred, "readonly", proof)
	if err != nil {
		t.Fatalf("issue temp: %v", err)
	}
	// Simulate an issuance timestamp in the past directly on the stored record;
	// production issuance always uses the server's clock, never a token claim.
	if !issuedAt.Equal(time.Now().UTC()) {
		sys.store.lock()
		stored := sys.iamUsersMap[updated.AccessKey]
		stored.IssuedAt = issuedAt.UTC()
		sys.iamUsersMap[updated.AccessKey] = stored
		sys.store.unlock()
	}
	return updated
}

func TestTempCredentialCapAndExactGenerationPurge(t *testing.T) {
	sys := newLifecycleTestSys(t)
	sys.SetMaxSessionsPerParent(2)
	epoch, _ := newParentEpoch()
	sys.iamUsersMap["cap-parent"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "cap-parent", SecretKey: "cap-parent-secret", Status: auth.AccountOn},
	}
	sys.iamUserPolicyMap["cap-parent"] = NewMappedPolicy("readonly")
	now := time.Now().UTC()
	c1 := issueTempForTest(t, sys, ParentKindIAM, "cap-parent", "", "", now, now.Add(time.Hour))
	c2 := issueTempForTest(t, sys, ParentKindIAM, "cap-parent", "", "", now, now.Add(time.Hour))
	// At cap, another issuance is rejected without evicting existing sessions.
	cred3, err := serverauth.GetNewCredentialsWithMetadata(map[string]interface{}{
		sys.claimNameOpenID(): "readonly", "exp": now.Add(time.Hour).Unix(),
	}, sys.rootCreds.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred3.ParentUser = "cap-parent"
	if err := sys.SetTempUser(cred3.AccessKey, cred3, "readonly", ParentProof{SecretKey: "cap-parent-secret"}); !errors.Is(err, ErrSessionLimitExceeded) {
		t.Fatalf("cap error=%v", err)
	}
	if _, ok := sys.GetUser(c1.AccessKey); !ok {
		t.Fatal("cap evicted first session")
	}
	if _, ok := sys.GetUser(c2.AccessKey); !ok {
		t.Fatal("cap evicted second session")
	}
	if err := sys.PurgeExact(context.Background(), c1.AccessKey, "wrong-generation"); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.GetUser(c1.AccessKey); !ok {
		t.Fatal("mismatched generation purged live credential")
	}
	id1, _ := sys.TempIdentity(c1.AccessKey)
	if err := sys.PurgeExact(context.Background(), c1.AccessKey, id1.SessionGeneration); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.GetUser(c1.AccessKey); ok {
		t.Fatal("exact purge left credential live")
	}
	c3 := issueTempForTest(t, sys, ParentKindIAM, "cap-parent", "", "", now, now.Add(time.Hour))
	if _, ok := sys.GetUser(c3.AccessKey); !ok {
		t.Fatal("revocation did not free cap")
	}
}

func TestParentRevocationRotatesEpochAndRejectsOldGeneration(t *testing.T) {
	sys := newLifecycleTestSys(t)
	epoch, _ := newParentEpoch()
	sys.iamUsersMap["revoke-parent"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "revoke-parent", SecretKey: "revoke-parent-secret", Status: auth.AccountOn},
	}
	sys.iamUserPolicyMap["revoke-parent"] = NewMappedPolicy("readonly")
	now := time.Now().UTC()
	child := issueTempForTest(t, sys, ParentKindIAM, "revoke-parent", "", "", now, now.Add(time.Hour))
	revoked, err := sys.RevokeParent(context.Background(), ParentKindIAM, "revoke-parent", "")
	if err != nil || len(revoked) != 1 || revoked[0].AccessKey != child.AccessKey {
		t.Fatalf("revoked=%+v err=%v", revoked, err)
	}
	if _, ok := sys.GetUser(child.AccessKey); ok {
		t.Fatal("parent revocation left child live")
	}
	newEpoch := sys.ParentEpochFor("revoke-parent")
	if newEpoch == "" || newEpoch == epoch {
		t.Fatalf("parent epoch not rotated: %q -> %q", epoch, newEpoch)
	}
	fresh := issueTempForTest(t, sys, ParentKindIAM, "revoke-parent", "", "", now, now.Add(time.Hour))
	if _, ok := sys.GetUser(fresh.AccessKey); !ok {
		t.Fatal("fresh child invalid after revocation")
	}
	if _, err := sys.RevokeParent(context.Background(), ParentKindRoot, sys.rootCreds.AccessKey, ""); err != nil {
		t.Fatal(err)
	}
	if sys.RootEpoch() == "root-epoch-1" {
		t.Fatal("root epoch did not rotate")
	}
}

func oidcTestProfile(t *testing.T, key *rsa.PrivateKey) (openid.ProviderProfile, string, string) {
	t.Helper()
	issuer := "https://issuer.example.test"
	clientID := "openstor-client"
	n := base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1})
	profile := openid.ProviderProfile{
		ProviderID: "default", Issuer: issuer, ClientID: clientID,
		AuthEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURL: issuer + "/jwks",
		JWKS: &openid.JWKS{Keys: []*openid.JWKS{{Kty: "RSA", Kid: "kid-1", N: n, E: e}}},
	}
	return profile, issuer, clientID
}

func signedLogoutToken(t *testing.T, key *rsa.PrivateKey, claims jwtgo.MapClaims) string {
	t.Helper()
	token := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, claims)
	token.Header["kid"] = "kid-1"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestOIDCBackchannelLogoutSelectiveAndHistorical(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sys := newLifecycleTestSys(t)
	profile, issuer, clientID := oidcTestProfile(t, key)
	cfg := profile.Config()
	if err := sys.SetOIDCConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rev := sys.CurrentOIDCProviderRevision()
	if rev == "" {
		t.Fatal("provider not active")
	}
	now := time.Now().UTC()
	p1 := OIDCVirtualParent(issuer, clientID, "alice")
	p2 := OIDCVirtualParent(issuer, clientID, "bob")
	oldAliceSid1 := issueTempForTest(t, sys, ParentKindOIDC, p1, "default", "sid-1", now.Add(-10*time.Minute), now.Add(time.Hour))
	aliceOtherSid := issueTempForTest(t, sys, ParentKindOIDC, p1, "default", "sid-2", now.Add(-10*time.Minute), now.Add(time.Hour))
	aliceOtherSub := issueTempForTest(t, sys, ParentKindOIDC, p2, "default", "sid-1", now.Add(-10*time.Minute), now.Add(time.Hour))

	baseClaims := func(jti string) jwtgo.MapClaims {
		return jwtgo.MapClaims{
			"iss": issuer, "aud": clientID, "sub": "alice", "sid": "sid-1",
			"iat": now.Add(-5 * time.Minute).Unix(), "exp": now.Add(time.Minute).Unix(),
			"jti":    jti,
			"events": map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}},
		}
	}
	// Invalid event member shapes are rejected before any revocation.
	for name, events := range map[string]interface{}{
		"null":    nil,
		"scalar":  "not-object",
		"array":   []interface{}{},
		"missing": map[string]interface{}{},
	} {
		c := baseClaims("bad-" + name)
		c["events"] = events
		if _, _, _, _, err := sys.OIDCBackchannelLogout(context.Background(), "default", signedLogoutToken(t, key, c), now); err == nil {
			t.Fatalf("%s event accepted", name)
		}
	}
	withNonce := baseClaims("bad-nonce")
	withNonce["nonce"] = "n"
	if _, _, _, _, err := sys.OIDCBackchannelLogout(context.Background(), "default", signedLogoutToken(t, key, withNonce), now); err == nil {
		t.Fatal("logout token with nonce accepted")
	}

	good := baseClaims("jti-1")
	revoked, dup, rk, rexp, err := sys.OIDCBackchannelLogout(context.Background(), "default", signedLogoutToken(t, key, good), now)
	if err != nil || dup || len(revoked) != 1 || revoked[0].AccessKey != oldAliceSid1.AccessKey {
		t.Fatalf("selective logout revoked=%+v dup=%v err=%v", revoked, dup, err)
	}
	// Peer invalidation succeeded -> handler commits the replay marker.
	sys.CommitOIDCLogoutReplay(rk, now, rexp)
	if _, ok := sys.GetUser(oldAliceSid1.AccessKey); ok {
		t.Fatal("matching session survived backchannel logout")
	}
	if _, ok := sys.GetUser(aliceOtherSid.AccessKey); !ok {
		t.Fatal("nonmatching sid was revoked")
	}
	if _, ok := sys.GetUser(aliceOtherSub.AccessKey); !ok {
		t.Fatal("sibling subject was revoked")
	}
	// Newer login after iat survives a delayed logout token.
	newer := issueTempForTest(t, sys, ParentKindOIDC, p1, "default", "sid-1", now.Add(-time.Minute), now.Add(time.Hour))
	delayed := baseClaims("jti-2")
	revoked, _, rk, rexp, err = sys.OIDCBackchannelLogout(context.Background(), "default", signedLogoutToken(t, key, delayed), now)
	if err == nil {
		sys.CommitOIDCLogoutReplay(rk, now, rexp)
	}
	if err != nil || len(revoked) != 0 {
		t.Fatalf("delayed logout revoked newer sessions: %+v err=%v", revoked, err)
	}
	if _, ok := sys.GetUser(newer.AccessKey); !ok {
		t.Fatal("newer login revoked by delayed logout")
	}
	// Repeat of the same jti is idempotent success.
	revoked, dup, _, _, err = sys.OIDCBackchannelLogout(context.Background(), "default", signedLogoutToken(t, key, good), now)
	if err != nil || !dup || len(revoked) != 0 {
		t.Fatalf("replay not idempotent: %+v dup=%v err=%v", revoked, dup, err)
	}
	// Disabling the provider still accepts a historical-profile logout for old sessions.
	if err := sys.SetOIDCConfig(openid.Config{}); err != nil {
		t.Fatal(err)
	}
	disabledLogout := baseClaims("jti-3")
	disabledLogout["sid"] = "sid-2"
	disabledLogout["events"] = map[string]interface{}{"http://schemas.openid.net/event/backchannel-logout": map[string]interface{}{}}
	revoked, _, rk, rexp, err = sys.OIDCBackchannelLogout(context.Background(), "default", signedLogoutToken(t, key, disabledLogout), now)
	if err == nil {
		sys.CommitOIDCLogoutReplay(rk, now, rexp)
	}
	if err != nil || len(revoked) != 1 || revoked[0].AccessKey != aliceOtherSid.AccessKey {
		t.Fatalf("disabled-provider historical revocation failed: %+v err=%v", revoked, err)
	}
	if _, err := sys.SetTempUserWithCredentials("blocked-new", auth.Credentials{AccessKey: "blocked-new"}, "", ParentProof{}); err == nil {
		t.Fatal("disabled provider issued credentials")
	}
	_ = rev
	_ = types.ErrNoSuchUser
}

func TestInvalidateTempGenerationAndRecordKindSafety(t *testing.T) {
	sys := newLifecycleTestSys(t)
	epoch, _ := newParentEpoch()
	sys.iamUsersMap["inv-parent"] = UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: epoch,
		Credentials: auth.Credentials{AccessKey: "inv-parent", SecretKey: "inv-parent-secret", Status: auth.AccountOn},
	}
	sys.iamUserPolicyMap["inv-parent"] = NewMappedPolicy("readonly")
	now := time.Now().UTC()
	child := issueTempForTest(t, sys, ParentKindIAM, "inv-parent", "", "", now, now.Add(time.Hour))
	id, _ := sys.TempIdentity(child.AccessKey)
	svc := UserIdentity{Version: 1, CredentialKind: CredentialKindServiceAccount,
		Credentials: auth.Credentials{AccessKey: "inv-service", SecretKey: "inv-service-secret", ParentUser: "inv-parent", Status: auth.AccountOn}}
	sys.iamUsersMap[svc.Credentials.AccessKey] = svc
	prevRev := sys.Revision()
	// Wrong generation is ignored.
	if err := sys.InvalidateTemp(context.Background(), child.AccessKey, "wrong-generation", prevRev+1); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.GetUser(child.AccessKey); !ok {
		t.Fatal("wrong generation invalidated live child")
	}
	if sys.Revision() <= prevRev {
		t.Fatal("revision did not advance monotonically")
	}
	// Stale revision cannot move global revision backwards.
	curRev := sys.Revision()
	if err := sys.InvalidateTemp(context.Background(), "unknown-key", "gen", 1); err != nil {
		t.Fatal(err)
	}
	if sys.Revision() != curRev {
		t.Fatalf("revision moved backwards: %d -> %d", curRev, sys.Revision())
	}
	// Exact matching invalidation purges only the temporary record.
	if err := sys.InvalidateTemp(context.Background(), child.AccessKey, id.SessionGeneration, curRev+1); err != nil {
		t.Fatal(err)
	}
	if _, ok := sys.GetUser(child.AccessKey); ok {
		t.Fatal("invalidation left temporary child live")
	}
	if _, ok := sys.GetUser(svc.Credentials.AccessKey); !ok {
		t.Fatal("invalidation removed service account")
	}
}
