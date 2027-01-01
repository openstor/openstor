// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package iam

import (
	"encoding/json"
	"testing"
	"time"

	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
)

func testTempClaims(sys *Sys, id UserIdentity) map[string]interface{} {
	m := ClaimsMetadataForIdentity(id)
	m[sys.claimNameOpenID()] = "issued"
	return m
}

func TestSTSNativeParentCurrentAuthority(t *testing.T) {
	sys := newTestSys()
	sys.store = &testMemoryStore{}
	parent := UserIdentity{
		Version: 1, CredentialKind: CredentialKindLongTerm, ParentEpoch: "epoch-1",
		Credentials: auth.Credentials{AccessKey: "sts-parent", SecretKey: "parent-secret", Status: auth.AccountOn},
	}
	child := UserIdentity{
		Version: 1, CredentialKind: CredentialKindTemp, ParentKind: ParentKindIAM,
		ParentEpoch: parent.ParentEpoch, SessionGeneration: "gen-1", IssuedAt: time.Now().UTC(),
		Credentials: auth.Credentials{AccessKey: "sts-child", SecretKey: "child-secret", Status: auth.AccountOn, ParentUser: parent.Credentials.AccessKey, SessionToken: "test-token", Expiration: time.Now().Add(time.Hour)},
	}
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	sys.iamUsersMap[child.Credentials.AccessKey] = child
	sys.iamPolicyDocsMap["issued"] = iampolicy.ReadOnly
	sys.iamPolicyDocsMap["current"] = iampolicy.ReadOnly
	sys.iamUserPolicyMap[child.Credentials.AccessKey] = NewMappedPolicy("issued")
	sys.iamUserPolicyMap[parent.Credentials.AccessKey] = NewMappedPolicy("current")
	args := authz.Args{AccountName: child.Credentials.AccessKey, Action: iampolicy.GetObjectAction, BucketName: "native-bucket", ObjectName: "plain.txt", Claims: testTempClaims(sys, child)}
	check := func(want bool) {
		t.Helper()
		if got := sys.IsAllowedSTS(args, parent.Credentials.AccessKey); got != want {
			t.Fatalf("native STS allow=%v expected=%v", got, want)
		}
	}
	check(true)
	child.Credentials.Expiration = time.Now().Add(-time.Hour)
	sys.iamUsersMap[child.Credentials.AccessKey] = child
	check(false)
	child.Credentials.Expiration = time.Now().Add(time.Hour)
	sys.iamUsersMap[child.Credentials.AccessKey] = child
	parent.Credentials.Status = auth.AccountOff
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(false)
	parent.Credentials.Status = auth.AccountOn
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(true)
	parent.Credentials.Expiration = time.Now().Add(-time.Hour)
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(false)
	parent.Credentials.Expiration = time.Time{}
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	delete(sys.iamUsersMap, parent.Credentials.AccessKey)
	check(false)
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(true)
	delete(sys.iamUserPolicyMap, parent.Credentials.AccessKey)
	args.DenyOnly = true
	check(false)
	args.DenyOnly = false
	sys.iamUserPolicyMap[parent.Credentials.AccessKey] = NewMappedPolicy("current")
	var deny iampolicy.Policy
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::native-bucket/*"]}]}`), &deny); err != nil {
		t.Fatal(err)
	}
	sys.iamPolicyDocsMap["deny"] = deny
	if err := sys.AddUsersToGroup("current-deny", []string{parent.Credentials.AccessKey}); err != nil {
		t.Fatal(err)
	}
	sys.iamGroupPolicyMap["current-deny"] = NewMappedPolicy("deny")
	check(false)
	delete(sys.iamGroupPolicyMap, "current-deny")
	check(true)
	var conditioned iampolicy.Policy
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::native-bucket/*"],"Condition":{"StringEquals":{"aws:username":"sts-parent"}}}]}`), &conditioned); err != nil {
		t.Fatal(err)
	}
	sys.iamPolicyDocsMap["current"] = conditioned
	args.ConditionValues = map[string][]string{"username": {child.Credentials.AccessKey}, "userid": {child.Credentials.AccessKey}, "principaltype": {"AssumedRole"}}
	check(true)
	if args.ConditionValues["username"][0] != child.Credentials.AccessKey {
		t.Fatal("parent check mutated child request conditions")
	}
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::native-bucket/*"],"Condition":{"StringEquals":{"aws:principaltype":"AssumedRole"}}}]}`), &deny); err != nil {
		t.Fatal(err)
	}
	sys.iamPolicyDocsMap["deny"] = deny
	sys.iamGroupPolicyMap["current-deny"] = NewMappedPolicy("deny")
	check(false)
	delete(sys.iamGroupPolicyMap, "current-deny")
	check(true)
	// Parent epoch rotation invalidates an old child generation.
	parent.ParentEpoch = "epoch-2"
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(false)
	parent.ParentEpoch = "epoch-1"
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(true)
	// SessionGeneration claim mismatch is rejected.
	mismatch := testTempClaims(sys, child)
	mismatch[ClaimSessionGeneration] = "gen-other"
	badArgs := args
	badArgs.Claims = mismatch
	if sys.IsAllowedSTS(badArgs, parent.Credentials.AccessKey) {
		t.Fatal("session generation mismatch accepted")
	}
	// Deleting/recreating the parent cannot revive a removed child.
	delete(sys.iamUsersMap, child.Credentials.AccessKey)
	delete(sys.iamUsersMap, parent.Credentials.AccessKey)
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(false)
	sys.iamUsersMap[child.Credentials.AccessKey] = child
	parent.Credentials.ParentUser = "other-parent"
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(false)
	parent.Credentials.ParentUser = ""
	parent.Credentials.SessionToken = "parent-token"
	parent.Credentials.Expiration = time.Now().Add(time.Hour)
	sys.iamUsersMap[parent.Credentials.AccessKey] = parent
	check(false)
}
