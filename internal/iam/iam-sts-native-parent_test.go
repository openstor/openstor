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

func TestSTSNativeParentCurrentAuthority(t *testing.T) {
	sys := newTestSys()
	sys.store = &testMemoryStore{}
	parent := auth.Credentials{AccessKey: "sts-parent", SecretKey: "parent-secret", Status: auth.AccountOn}
	child := auth.Credentials{AccessKey: "sts-child", SecretKey: "child-secret", Status: auth.AccountOn, ParentUser: parent.AccessKey, SessionToken: "test-token", Expiration: time.Now().Add(time.Hour)}
	sys.iamUsersMap[parent.AccessKey] = parent
	sys.iamUsersMap[child.AccessKey] = child
	sys.iamPolicyDocsMap["issued"] = iampolicy.ReadOnly
	sys.iamPolicyDocsMap["current"] = iampolicy.ReadOnly
	sys.iamUserPolicyMap[child.AccessKey] = NewMappedPolicy("issued")
	sys.iamUserPolicyMap[parent.AccessKey] = NewMappedPolicy("current")
	args := authz.Args{AccountName: child.AccessKey, Action: iampolicy.GetObjectAction, BucketName: "native-bucket", ObjectName: "plain.txt", Claims: map[string]interface{}{sys.claimNameOpenID(): "issued"}}
	check := func(want bool) {
		t.Helper()
		if got := sys.IsAllowedSTS(args, parent.AccessKey); got != want {
			t.Fatalf("native STS allow=%v expected=%v", got, want)
		}
	}
	check(true)
	child.Expiration = time.Now().Add(-time.Hour)
	sys.iamUsersMap[child.AccessKey] = child
	check(false)
	child.Expiration = time.Now().Add(time.Hour)
	sys.iamUsersMap[child.AccessKey] = child
	parent.Status = auth.AccountOff
	sys.iamUsersMap[parent.AccessKey] = parent
	check(false)
	parent.Status = auth.AccountOn
	sys.iamUsersMap[parent.AccessKey] = parent
	check(true)
	parent.Expiration = time.Now().Add(-time.Hour)
	sys.iamUsersMap[parent.AccessKey] = parent
	check(false)
	parent.Expiration = time.Time{}
	sys.iamUsersMap[parent.AccessKey] = parent
	delete(sys.iamUsersMap, parent.AccessKey)
	check(false)
	sys.iamUsersMap[parent.AccessKey] = parent
	check(true)
	delete(sys.iamUserPolicyMap, parent.AccessKey)
	args.DenyOnly = true
	check(false)
	args.DenyOnly = false
	sys.iamUserPolicyMap[parent.AccessKey] = NewMappedPolicy("current")
	var deny iampolicy.Policy
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::native-bucket/*"]}]}`), &deny); err != nil {
		t.Fatal(err)
	}
	sys.iamPolicyDocsMap["deny"] = deny
	if err := sys.AddUsersToGroup("current-deny", []string{parent.AccessKey}); err != nil {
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
	args.ConditionValues = map[string][]string{"username": {child.AccessKey}, "userid": {child.AccessKey}, "principaltype": {"AssumedRole"}}
	check(true)
	if args.ConditionValues["username"][0] != child.AccessKey {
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
	// Deleting/recreating the parent cannot revive a removed child, even with
	// identical parent credentials and an old authenticated request context.
	delete(sys.iamUsersMap, child.AccessKey)
	delete(sys.iamUsersMap, parent.AccessKey)
	sys.iamUsersMap[parent.AccessKey] = parent
	check(false)
	sys.iamUsersMap[child.AccessKey] = child
	parent.ParentUser = "other-parent"
	sys.iamUsersMap[parent.AccessKey] = parent
	check(false)
	parent.ParentUser = ""
	parent.SessionToken = "parent-token"
	parent.Expiration = time.Now().Add(time.Hour)
	sys.iamUsersMap[parent.AccessKey] = parent
	check(false)
	// WebIdentity has no authoritative native parent; retain its original
	// claim + stored policy checks without inferring a native mapping.
	child.ParentUser = ""
	sys.iamUsersMap[child.AccessKey] = child
	if !sys.IsAllowedSTS(args, "") {
		t.Fatal("external empty-parent authority changed")
	}
	args.Claims[sys.claimNameOpenID()] = "unknown"
	if sys.IsAllowedSTS(args, "") {
		t.Fatal("external policy mismatch accepted")
	}
}
