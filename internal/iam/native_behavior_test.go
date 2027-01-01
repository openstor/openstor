// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package iam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/storage/types"
)

// The in-memory persistence stub isolates store-lock tests from background
// erasure workers; authorization/routing uses the real server testbed below.
type consoleIAMBindingMemoryStore struct {
	IAMStorageAPI
	sync.RWMutex
}

func (s *consoleIAMBindingMemoryStore) lock() { s.Lock() }

func (s *consoleIAMBindingMemoryStore) unlock() { s.Unlock() }

func (s *consoleIAMBindingMemoryStore) rlock() { s.RLock() }

func (s *consoleIAMBindingMemoryStore) runlock() { s.RUnlock() }

func (*consoleIAMBindingMemoryStore) saveMappedPolicy(context.Context, string, UserType, bool, MappedPolicy, ...options) error {
	return nil
}

func (*consoleIAMBindingMemoryStore) deleteMappedPolicy(context.Context, string, UserType, bool) error {
	return nil
}

func (*consoleIAMBindingMemoryStore) savePolicyDoc(context.Context, string, iampolicy.Policy) error {
	return nil
}

func (*consoleIAMBindingMemoryStore) saveUserIdentity(context.Context, string, UserType, UserIdentity, ...options) error {
	return nil
}

func (*consoleIAMBindingMemoryStore) deleteUserIdentity(context.Context, string, UserType) error {
	return nil
}

func (*consoleIAMBindingMemoryStore) saveGroupInfo(context.Context, string, GroupInfo) error {
	return nil
}

func (*consoleIAMBindingMemoryStore) deleteGroupInfo(context.Context, string) error { return nil }

func TestConsoleIAMBindingsCASUsesLegacyStoreLock(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	if err := sys.CreateUser("binding-user", admin.UserInfo{SecretKey: "binding-user-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	var policy iampolicy.Policy
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}`), &policy); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"binding-one", "binding-two"} {
		if err := sys.SetPolicy(name, policy); err != nil {
			t.Fatal(err)
		}
	}
	initial, err := sys.NativeBindings("user", "binding-user")
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.PolicyDBSet("binding-user", "binding-one", false); err != nil {
		t.Fatal(err)
	}
	if _, err := sys.ReplaceNativeBindings("user", "binding-user", initial.Revision, []string{"binding-two"}); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("legacy writer bypassed revision: %v", err)
	}
	current, err := sys.NativeBindings("user", "binding-user")
	if err != nil {
		t.Fatal(err)
	}
	var wait sync.WaitGroup
	errorsCh := make(chan error, 2)
	for _, policies := range [][]string{{"binding-two"}, {}} {
		wait.Add(1)
		go func(policies []string) {
			defer wait.Done()
			_, err := sys.ReplaceNativeBindings("user", "binding-user", current.Revision, policies)
			errorsCh <- err
		}(policies)
	}
	wait.Wait()
	close(errorsCh)
	successes, conflicts := 0, 0
	for err := range errorsCh {
		if err == nil {
			successes++
		} else if errors.Is(err, ErrBindingConflict) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("CAS accepted competing replacements: success=%d conflicts=%d", successes, conflicts)
	}
	if _, err := sys.NativeBindings("user", sys.rootCreds.AccessKey); err == nil {
		t.Fatal("root credentials became mutable IAM target")
	}
}

func TestConsoleIAMBindingsRevisionCoversIdentityAndMembershipChanges(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	if err := sys.CreateUser("binding-user", admin.UserInfo{SecretKey: "original-user-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	previous, err := sys.NativeBindings("user", "binding-user")
	if err != nil {
		t.Fatal(err)
	}
	changes := []func() error{
		func() error { return sys.SetUserSecretKey("binding-user", "replacement-user-secret") },
		func() error { return sys.SetUserStatus("binding-user", admin.AccountDisabled) },
		func() error { return sys.AddUsersToGroup("binding-group", []string{"binding-user"}) },
		func() error { return sys.SetGroupStatus("binding-group", false) },
		func() error {
			if err := sys.DeleteUser("binding-user"); err != nil {
				return err
			}
			return sys.CreateUser("binding-user", admin.UserInfo{SecretKey: "recreated-user-secret", Status: admin.AccountEnabled})
		},
	}
	for _, change := range changes {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		current, err := sys.NativeBindings("user", "binding-user")
		if err != nil {
			t.Fatal(err)
		}
		if current.Revision == previous.Revision {
			t.Fatal("identity or membership change did not invalidate draft")
		}
		if _, err := sys.ReplaceNativeBindings("user", "binding-user", previous.Revision, []string{}); !errors.Is(err, ErrBindingConflict) {
			t.Fatalf("old identity draft accepted: %v", err)
		}
		previous = current
	}
}

func TestConsoleIAMBindingsCreateOnlyNeverOverwritesConcurrentTargets(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	var wait sync.WaitGroup
	results := make(chan error, 2)
	for _, secret := range []string{"first-user-secret", "second-user-secret"} {
		wait.Add(1)
		go func(secret string) {
			defer wait.Done()
			results <- sys.CreateNativeIAM("user", "created-user", CreateRequest{SecretKey: secret})
		}(secret)
	}
	wait.Wait()
	close(results)
	wins, conflicts := 0, 0
	for err := range results {
		if err == nil {
			wins++
		} else if errors.Is(err, ErrCreateExists) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("create raced with rotation: wins=%d conflicts=%d", wins, conflicts)
	}
	credential, _ := sys.GetUser("created-user")
	if err := sys.CreateNativeIAM("user", "created-user", CreateRequest{SecretKey: "overwrite-secret"}); !errors.Is(err, ErrCreateExists) {
		t.Fatalf("existing user accepted: %v", err)
	}
	after, _ := sys.GetUser("created-user")
	if after.SecretKey != credential.SecretKey {
		t.Fatal("rejected creation changed existing secret")
	}
	for _, member := range []string{"member-one", "member-two"} {
		if err := sys.CreateUser(member, admin.UserInfo{SecretKey: "member-user-secret", Status: admin.AccountEnabled}); err != nil {
			t.Fatal(err)
		}
	}
	results = make(chan error, 2)
	for _, member := range []string{"member-one", "member-two"} {
		wait.Add(1)
		go func(member string) {
			defer wait.Done()
			results <- sys.CreateNativeIAM("group", "created-group", CreateRequest{Members: []string{member}})
		}(member)
	}
	wait.Wait()
	close(results)
	wins, conflicts = 0, 0
	for err := range results {
		if err == nil {
			wins++
		} else if errors.Is(err, ErrCreateExists) {
			conflicts++
		} else {
			t.Fatal(err)
		}
	}
	group, err := sys.GetGroupDescription("created-group")
	if err != nil {
		t.Fatal(err)
	}
	if wins != 1 || conflicts != 1 || len(group.Members) != 1 {
		t.Fatalf("creation merged concurrent group members: %v wins=%d conflicts=%d", group.Members, wins, conflicts)
	}
}

func TestConsoleIAMBindingsSecretRotationPreservesCurrentStatusAndExistingType(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	if err := sys.CreateUser("rotate-user", admin.UserInfo{SecretKey: "original-user-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err := sys.AddUsersToGroup("rotate-group", []string{"rotate-user"}); err != nil {
		t.Fatal(err)
	}
	// This status change happens after the browser's user list was loaded.
	if err := sys.SetUserStatus("rotate-user", admin.AccountDisabled); err != nil {
		t.Fatal(err)
	}
	if err := sys.RotateNativeIAMSecret("rotate-user", "replacement-user-secret"); err != nil {
		t.Fatal(err)
	}
	credential, _ := sys.GetUser("rotate-user")
	if credential.Status != auth.AccountOff || credential.SecretKey != "replacement-user-secret" || !sys.iamUserGroupMemberships["rotate-user"].Contains("rotate-group") {
		t.Fatal("rotation changed authoritative status/membership")
	}
	if err := sys.DeleteUser("rotate-user"); err != nil {
		t.Fatal(err)
	}
	if err := sys.RotateNativeIAMSecret("rotate-user", "recreate-secret"); !errors.Is(err, types.ErrNoSuchUser) {
		t.Fatalf("rotation recreated deleted target: %v", err)
	}
	sys.iamUsersMap["rotate-user"] = NewUserIdentity(auth.Credentials{AccessKey: "rotate-user", SecretKey: "service-secret", ParentUser: "parent-user", SessionToken: "service-token"})
	if err := sys.RotateNativeIAMSecret("rotate-user", "convert-service-secret"); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("rotation converted service account: %v", err)
	}
	sys.iamUsersMap["rotate-user"] = NewUserIdentity(auth.Credentials{AccessKey: "rotate-user", SecretKey: "sts-secret", SessionToken: "sts-token", Expiration: time.Now().Add(time.Hour)})
	if err := sys.RotateNativeIAMSecret("rotate-user", "convert-temp-secret"); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("rotation converted temporary credential: %v", err)
	}
}

func TestConsoleIAMMutationGuardRejectsCredentialAndPolicyChanges(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	if err := sys.CreateUser("guard-user", admin.UserInfo{SecretKey: "guard-user-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	var policy iampolicy.Policy
	if err := json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`), &policy); err != nil {
		t.Fatal(err)
	}
	if err := sys.SetPolicy("guard-policy", policy); err != nil {
		t.Fatal(err)
	}
	if err := sys.PolicyDBSet("guard-user", "guard-policy", false); err != nil {
		t.Fatal(err)
	}
	guard := MutationGuard{Credential: sys.iamUsersMap["guard-user"].Credentials, Args: authz.Args{AccountName: "guard-user", Action: iampolicy.CreateUserAdminAction}}
	if err := sys.CreateNativeIAM("user", "guard-created", CreateRequest{SecretKey: "created-user-secret"}, guard); err != nil {
		t.Fatalf("authorized guard: %v", err)
	}
	// A policy revoked after HTTP authorization must prevent persistence.
	if err := sys.PolicyDBSet("guard-user", "", false); err != nil {
		t.Fatal(err)
	}
	if err := sys.CreateNativeIAM("user", "guard-denied", CreateRequest{SecretKey: "created-user-secret"}, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("revoked policy accepted: %v", err)
	}
	if _, ok := sys.iamUsersMap["guard-denied"]; ok {
		t.Fatal("rejected mutation persisted")
	}
	if err := sys.PolicyDBSet("guard-user", "guard-policy", false); err != nil {
		t.Fatal(err)
	}
	cred := sys.iamUsersMap["guard-user"]
	cred.Credentials.SecretKey = "changed-user-secret"
	sys.iamUsersMap["guard-user"] = cred
	if err := sys.RotateNativeIAMSecret("guard-created", "new-created-secret", guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("stale signed credential accepted: %v", err)
	}
	cred.Credentials.SecretKey = guard.Credential.SecretKey
	cred.Credentials.Status = auth.AccountOff
	sys.iamUsersMap["guard-user"] = cred
	if err := sys.CreateNativeIAM("user", "disabled-denied", CreateRequest{SecretKey: "created-user-secret"}, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("disabled caller accepted: %v", err)
	}
	guard.Credential.SessionToken = "temporary-token"
	if err := sys.CreateNativeIAM("user", "temporary-denied", CreateRequest{SecretKey: "created-user-secret"}, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("temporary caller accepted: %v", err)
	}
}

func TestConsoleIAMMutationGuardGroupDenyAndRoot(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	if err := sys.CreateUser("group-guard-user", admin.UserInfo{SecretKey: "group-guard-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	for name, effect := range map[string]string{"group-allow": "Allow", "group-deny": "Deny"} {
		var policy iampolicy.Policy
		data := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"` + effect + `","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`)
		if err := json.Unmarshal(data, &policy); err != nil {
			t.Fatal(err)
		}
		if err := sys.SetPolicy(name, policy); err != nil {
			t.Fatal(err)
		}
	}
	if err := sys.AddUsersToGroup("guard-group", []string{"group-guard-user"}); err != nil {
		t.Fatal(err)
	}
	if err := sys.PolicyDBSet("guard-group", "group-allow", true); err != nil {
		t.Fatal(err)
	}
	guard := MutationGuard{Credential: sys.iamUsersMap["group-guard-user"].Credentials, Args: authz.Args{AccountName: "group-guard-user", Action: iampolicy.CreateUserAdminAction}}
	if err := sys.ValidateMutationGuard(guard); err != nil {
		t.Fatalf("group allow rejected: %v", err)
	}
	if err := sys.PolicyDBSet("group-guard-user", "group-deny", false); err != nil {
		t.Fatal(err)
	}
	if err := sys.ValidateMutationGuard(guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatalf("direct Deny lost to group Allow: %v", err)
	}
	oldRoot := sys.rootCreds
	defer func() { sys.rootCreds = oldRoot }()
	sys.rootCreds = auth.Credentials{AccessKey: "guard-root", SecretKey: "guard-root-secret", Status: auth.AccountOn}
	root := MutationGuard{Credential: sys.rootCreds, Args: authz.Args{AccountName: "guard-root", Action: iampolicy.CreateUserAdminAction}}
	if err := sys.CreateNativeIAM("user", "root-created", CreateRequest{SecretKey: "root-created-secret"}, root); err != nil {
		t.Fatalf("root mutation rejected: %v", err)
	}
}

type groupPartialDeleteStore struct {
	consoleIAMBindingMemoryStore
	failDeleteGroup bool
	mappedDeleted   bool
}

func (s *groupPartialDeleteStore) deleteMappedPolicy(context.Context, string, UserType, bool) error {
	s.mappedDeleted = true
	return nil
}

func (s *groupPartialDeleteStore) deleteGroupInfo(context.Context, string) error {
	if s.failDeleteGroup {
		return errors.New("injected group persistence failure")
	}
	return nil
}

func relationshipGroupFixture(t *testing.T) (*Sys, MutationGuard) {
	t.Helper()
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	for _, user := range []string{"group-parent", "group-added"} {
		if err := sys.CreateUser(user, admin.UserInfo{SecretKey: user + "-secret", Status: admin.AccountEnabled}); err != nil {
			t.Fatal(err)
		}
	}
	sys.iamUsersMap["parent-service"] = NewUserIdentity(auth.Credentials{AccessKey: "parent-service", SecretKey: "parent-service-secret", ParentUser: "group-parent", Status: auth.AccountOn})
	sys.iamUsersMap["added-sts"] = NewUserIdentity(auth.Credentials{AccessKey: "added-sts", SecretKey: "added-sts-secret", ParentUser: "group-added", SessionToken: "token", Expiration: time.Now().Add(time.Hour), Status: auth.AccountOn})
	sys.AddUsersToGroup("mutable-group", []string{"group-parent"})
	old := sys.rootCreds
	t.Cleanup(func() { sys.rootCreds = old })
	sys.rootCreds = auth.Credentials{AccessKey: "group-root", SecretKey: "group-root-secret", Status: auth.AccountOn}
	return sys, MutationGuard{Credential: sys.rootCreds, Args: authz.Args{AccountName: sys.rootCreds.AccessKey}}
}

func groupRelation(t *testing.T, sys *Sys, name string) RelationshipsSnapshot {
	t.Helper()
	sys.store.rlock()
	defer sys.store.runlock()
	snapshot, err := sys.nativeRelationshipsLocked("group", name, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestConsoleIAMRelationshipGroupsUnionImpactAndStatus(t *testing.T) {
	sys, guard := relationshipGroupFixture(t)
	relation := groupRelation(t, sys, "mutable-group")
	result, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.add-members", Target: "mutable-group", Members: []string{"group-added"}}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || len(result.Impact.AffectedAccessKeys) != 4 || len(result.Group.Members) != 2 || result.Group.Status != StatusEnabled {
		t.Fatalf("add parent/child impact: %v %+v", err, result)
	}
	relation = groupRelation(t, sys, "mutable-group")
	result, err = sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.remove-members", Target: "mutable-group", Members: []string{"group-parent"}}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || len(result.Impact.AffectedAccessKeys) != 4 || len(result.Group.Members) != 1 || sys.iamUserGroupMemberships["group-parent"].Contains("mutable-group") {
		t.Fatal("removal dropped pre-change parent/child impact")
	}
	relation = groupRelation(t, sys, "mutable-group")
	result, err = sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.disable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || result.Group.Status != StatusDisabled || len(result.Impact.AffectedAccessKeys) != 2 {
		t.Fatal("disable inheritance impact missing")
	}
	relation = groupRelation(t, sys, "mutable-group")
	if _, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.delete", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, guard); !errors.Is(err, types.ErrGroupNotEmpty) {
		t.Fatal("nonempty delete accepted")
	}
	relation = groupRelation(t, sys, "mutable-group")
	result, err = sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.enable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || result.Group.Status != StatusEnabled {
		t.Fatal("enable rejected")
	}
	sys.AddUsersToGroup("empty-group", nil)
	relation = groupRelation(t, sys, "empty-group")
	result, err = sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.delete", Target: "empty-group"}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || result.Group.Status != "deleted" || result.Impact.AffectedAccessKeys == nil || len(result.Impact.AffectedAccessKeys) != 0 || result.Group.Members == nil {
		t.Fatal("known-empty deletion acknowledgement lost")
	}
	if _, ok := sys.iamGroupsMap["empty-group"]; ok {
		t.Fatal("deleted group retained")
	}
}

func TestConsoleIAMRelationshipGroupsGraphRaceAndPartialDelete(t *testing.T) {
	sys, guard := relationshipGroupFixture(t)
	relation := groupRelation(t, sys, "mutable-group")
	sys.AddUsersToGroup("mutable-group", []string{"group-added"})
	if _, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.disable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("legacy member change bypassed graph CAS")
	}
	relation = groupRelation(t, sys, "mutable-group")
	var wg sync.WaitGroup
	var mu sync.Mutex
	success, conflict := 0, 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.disable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, guard)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				success++
			} else if errors.Is(err, ErrBindingConflict) {
				conflict++
			} else {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if success != 1 || conflict != 1 {
		t.Fatal("concurrent group writes both committed")
	}
	store := &groupPartialDeleteStore{failDeleteGroup: true}
	sys.store = store
	sys.AddUsersToGroup("partial-empty", nil)
	sys.SetPolicy("group-policy", iampolicy.ReadOnly)
	sys.PolicyDBSet("partial-empty", "group-policy", true)
	relation = groupRelation(t, sys, "partial-empty")
	_, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.delete", Target: "partial-empty"}, relation.Revision, relation.ExpiresAt, guard)
	if !errors.Is(err, ErrRelationshipCommitted) || !store.mappedDeleted {
		t.Fatal("partial commit did not become unknown")
	}
	if _, ok := sys.iamGroupPolicyMap["partial-empty"]; ok {
		t.Fatal("memory retained already-deleted policy mapping")
	}
	if _, ok := sys.iamGroupsMap["partial-empty"]; !ok {
		t.Fatal("failed group deletion disappeared from memory")
	}
}

func TestConsoleIAMRelationshipGroupsDenyAndUnknownNativeMembers(t *testing.T) {
	sys, guard := relationshipGroupFixture(t)
	sys.CreateUser("group-manager", admin.UserInfo{SecretKey: "group-manager-secret", Status: admin.AccountEnabled})
	var policy iampolicy.Policy
	json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:DisableGroup","admin:GetGroup","admin:ListUsers"],"Resource":["arn:aws:s3:::*"]}]}`), &policy)
	sys.SetPolicy("group-manager-allow", policy)
	sys.PolicyDBSet("group-manager", "group-manager-allow", false)
	nativeGuard := MutationGuard{Credential: sys.iamUsersMap["group-manager"].Credentials, Args: authz.Args{AccountName: "group-manager"}}
	relation := groupRelation(t, sys, "mutable-group")
	if _, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.disable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, nativeGuard); err != nil {
		t.Fatal(err)
	}
	json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:DisableGroup"],"Resource":["arn:aws:s3:::*"]}]}`), &policy)
	sys.SetPolicy("group-manager-deny", policy)
	sys.AddUsersToGroup("manager-deny-group", []string{"group-manager"})
	sys.PolicyDBSet("manager-deny-group", "group-manager-deny", true)
	relation = groupRelation(t, sys, "mutable-group")
	if _, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.disable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, nativeGuard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("group deny ignored")
	}
	relation = groupRelation(t, sys, "mutable-group")
	if _, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.add-members", Target: "mutable-group", Members: []string{"parent-service"}}, relation.Revision, relation.ExpiresAt, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("service child became native group member")
	}
	bad := guard
	bad.Credential = sys.iamUsersMap["parent-service"].Credentials
	if _, err := sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.disable", Target: "mutable-group"}, relation.Revision, relation.ExpiresAt, bad); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("service child inherited manager role")
	}
}

func TestConsoleIAMGroupReplacementInvalidatesRelationship(t *testing.T) {
	for _, deletion := range []string{"legacy", "conditional"} {
		for _, creation := range []string{"legacy", "conditional"} {
			t.Run(deletion+"/"+creation, func(t *testing.T) {
				sys, guard := relationshipGroupFixture(t)
				if err := sys.AddUsersToGroup("replace-empty", nil); err != nil {
					t.Fatal(err)
				}
				relation := groupRelation(t, sys, "replace-empty")
				var err error
				if deletion == "legacy" {
					err = sys.RemoveUsersFromGroup("replace-empty", nil)
				} else {
					_, err = sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.delete", Target: "replace-empty"}, relation.Revision, relation.ExpiresAt, guard)
				}
				if err != nil {
					t.Fatal(err)
				}
				if creation == "legacy" {
					err = sys.AddUsersToGroup("replace-empty", nil)
				} else {
					err = sys.CreateNativeIAM("group", "replace-empty", CreateRequest{})
				}
				if err != nil {
					t.Fatal(err)
				}
				_, err = sys.MutateNativeRelationshipGroup(context.Background(), RelationshipGroupRequest{Action: "group.delete", Target: "replace-empty"}, relation.Revision, relation.ExpiresAt, guard)
				if !errors.Is(err, ErrBindingConflict) {
					t.Fatalf("old proof accepted replacement group: %v", err)
				}
				if _, ok := sys.iamGroupsMap["replace-empty"]; !ok {
					t.Fatal("replacement group deleted")
				}
			})
		}
	}
}

func TestConsoleIAMRelationshipMutationCouplesGraphAndBindingRevision(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	sys.CreateUser("impact-parent", admin.UserInfo{SecretKey: "impact-parent-secret", Status: admin.AccountEnabled})
	sys.AddUsersToGroup("impact-group", []string{"impact-parent"})
	sys.iamUsersMap["impact-service"] = NewUserIdentity(auth.Credentials{AccessKey: "impact-service", SecretKey: "impact-service-secret", ParentUser: "impact-parent", Status: auth.AccountOn})
	sys.SetPolicy("impact-policy", iampolicy.ReadOnly)
	oldRoot := sys.rootCreds
	defer func() { sys.rootCreds = oldRoot }()
	sys.rootCreds = auth.Credentials{AccessKey: "impact-root", SecretKey: "impact-root-secret", Status: auth.AccountOn}
	guard := MutationGuard{Credential: sys.rootCreds, Args: authz.Args{AccountName: sys.rootCreds.AccessKey, Action: iampolicy.AttachPolicyAdminAction}}
	bindings, _ := sys.NativeBindings("group", "impact-group")
	sys.store.rlock()
	relation, _ := sys.nativeRelationshipsLocked("group", "impact-group", time.Now())
	sys.store.runlock()
	// Child credential change is invisible to the old group bindings fingerprint,
	// but must conflict with the coupled graph snapshot and leave bindings intact.
	sys.store.lock()
	cred := sys.iamUsersMap["impact-service"]
	cred.Credentials.SecretKey = "changed-impact-secret"
	sys.iamUsersMap[cred.Credentials.AccessKey] = cred
	sys.store.unlock()
	if _, err := sys.ReplaceNativeRelationshipBindings("group", "impact-group", bindings.Revision, relation.Revision, relation.ExpiresAt, []string{"impact-policy"}, guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatalf("child race accepted: %v", err)
	}
	current, _ := sys.NativeBindings("group", "impact-group")
	if len(current.Policies) != 0 {
		t.Fatal("conflict persisted mutation")
	}
	sys.store.rlock()
	relation, _ = sys.nativeRelationshipsLocked("group", "impact-group", time.Now())
	sys.store.runlock()
	if _, err := sys.ReplaceNativeRelationshipBindings("group", "impact-group", bindings.Revision, relation.Revision, relation.ExpiresAt.Add(time.Second), []string{"impact-policy"}, guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("expiry extension accepted")
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	success, conflict := 0, 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := sys.ReplaceNativeRelationshipBindings("group", "impact-group", bindings.Revision, relation.Revision, relation.ExpiresAt, []string{"impact-policy"}, guard)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				success++
				if result.Outcome != "confirmed" || len(result.Impact.AffectedAccessKeys) != 2 {
					t.Error("actual parent/child impact missing")
				}
				data, _ := json.Marshal(result)
				if strings.Contains(string(data), "secret") {
					t.Error("credential data leaked")
				}
			} else if errors.Is(err, ErrBindingConflict) {
				conflict++
			} else {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if success != 1 || conflict != 1 {
		t.Fatalf("atomic concurrency: %d successes, %d conflicts", success, conflict)
	}
	expired := relation
	expired.ExpiresAt = time.Now().Add(-time.Second)
	if _, err := sys.ReplaceNativeRelationshipBindings("group", "impact-group", bindings.Revision, expired.Revision, expired.ExpiresAt, nil, guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("expired condition accepted")
	}
}

func relationshipServiceFixture(t *testing.T) (*Sys, MutationGuard) {
	t.Helper()
	sys, guard := relationshipGroupFixture(t)
	for _, key := range []string{"managed-service", "sibling-service"} {
		if _, err := sys.NewServiceAccount(context.Background(), "group-parent", nil, NewServiceAccountOpts{AccessKey: key, SecretKey: key + "-secret"}); err != nil {
			t.Fatal(err)
		}
	}
	return sys, guard
}

func serviceRelation(t *testing.T, sys *Sys) RelationshipsSnapshot {
	t.Helper()
	sys.store.rlock()
	defer sys.store.runlock()
	result, err := sys.nativeRelationshipsLocked("service-account", "managed-service", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestConsoleIAMRelationshipServiceStatusSecretDelete(t *testing.T) {
	sys, guard := relationshipServiceFixture(t)
	original := sys.iamUsersMap["managed-service"]
	for _, action := range []string{"service-account.disable", "service-account.rotate", "service-account.enable", "service-account.delete"} {
		relation := serviceRelation(t, sys)
		args := RelationshipServiceRequest{Action: action, Target: "managed-service"}
		if action == "service-account.rotate" {
			args.NewSecretKey = "replacement-service-secret"
		}
		result, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), args, relation.Revision, relation.ExpiresAt, guard)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		if len(result.Impact.AffectedAccessKeys) != 1 || result.Impact.AffectedAccessKeys[0] != "managed-service" || result.Impact.NativeParent != "group-parent" {
			t.Fatal("scope expanded or native parent lost")
		}
		if _, ok := sys.iamUsersMap["sibling-service"]; !ok {
			t.Fatal("sibling changed")
		}
		if action == "service-account.rotate" {
			current := sys.iamUsersMap["managed-service"]
			if current.Credentials.Status != auth.AccountOff || current.Credentials.SessionToken != original.Credentials.SessionToken || current.Credentials.SecretKey != args.NewSecretKey {
				t.Fatal("rotation changed status/restriction")
			}
		}
		if action == "service-account.delete" && result.ServiceAccount.Status != "deleted" {
			t.Fatal("delete ack missing")
		}
	}
	if _, ok := sys.iamUsersMap["managed-service"]; ok {
		t.Fatal("deleted credential retained")
	}
}

func TestConsoleIAMRelationshipServiceCASAndRevokedActor(t *testing.T) {
	sys, guard := relationshipServiceFixture(t)
	relation := serviceRelation(t, sys)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, action := range []string{"concurrent-secret-one", "concurrent-secret-two"} {
		wg.Add(1)
		go func(action string) {
			defer wg.Done()
			_, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.rotate", Target: "managed-service", NewSecretKey: action}, relation.Revision, relation.ExpiresAt, guard)
			errs <- err
		}(action)
	}
	wg.Wait()
	close(errs)
	success, conflict := 0, 0
	for err := range errs {
		if err == nil {
			success++
		} else if errors.Is(err, ErrBindingConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("unexpected outcomes")
	}
	relation = serviceRelation(t, sys)
	revoked := guard
	revoked.Credential.SecretKey = "retired-root-secret"
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.disable", Target: "managed-service"}, relation.Revision, relation.ExpiresAt, revoked); err == nil {
		t.Fatal("retired signing credential accepted")
	}
	sys.store.lock()
	c := sys.iamUsersMap["group-parent"]
	c.Credentials.SecretKey = "changed-parent-secret"
	sys.iamUsersMap["group-parent"] = c
	sys.store.unlock()
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.disable", Target: "managed-service"}, relation.Revision, relation.ExpiresAt, guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("parent graph change not coupled")
	}
}

func TestConsoleIAMRelationshipServicePolicyRestriction(t *testing.T) {
	sys, guard := relationshipServiceFixture(t)
	allowed := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::allowed/*"]}]}`
	policy, err := iampolicy.ParseConfig(strings.NewReader(allowed))
	if err != nil {
		t.Fatal(err)
	}
	sys.iamPolicyDocsMap["parent-data"] = *policy
	sys.iamUserPolicyMap["group-parent"] = NewMappedPolicy("parent-data")
	relation := serviceRelation(t, sys)
	result, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.policy", Target: "managed-service", Policy: allowed}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || result.ServiceAccount.ImpliedPolicy || result.ServiceAccount.Policy == "" {
		t.Fatalf("valid restriction failed: %v", err)
	}
	if sys.iamUserPolicyMap["group-parent"].Policies != "parent-data" {
		t.Fatal("parent policy changed")
	}
	token := sys.iamUsersMap["managed-service"].Credentials.SessionToken
	relation = serviceRelation(t, sys)
	widened := strings.ReplaceAll(allowed, "allowed/*", "forbidden/*")
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.policy", Target: "managed-service", Policy: widened}, relation.Revision, relation.ExpiresAt, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("parent escalation accepted")
	}
	if sys.iamUsersMap["managed-service"].Credentials.SessionToken != token {
		t.Fatal("rejected restriction changed credential")
	}
	sys.store.lock()
	c := sys.iamUsersMap["managed-service"]
	c.Credentials.ParentUser = "external-subject"
	sys.iamUsersMap[c.Credentials.AccessKey] = c
	sys.store.unlock()
	sys.store.rlock()
	_, err = sys.nativeRelationshipsLocked("service-account", "managed-service", time.Now())
	sys.store.runlock()
	if err == nil {
		t.Fatal("external parent inferred")
	}
}

func TestConsoleIAMRelationshipServiceNativeManagerDeny(t *testing.T) {
	sys, guard := relationshipServiceFixture(t)
	sys.CreateUser("service-manager", admin.UserInfo{SecretKey: "service-manager-secret", Status: admin.AccountEnabled})
	policy, err := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:UpdateServiceAccount","admin:GetUser","admin:ListUsers","admin:ListServiceAccounts"],"Resource":["arn:aws:s3:::*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	sys.SetPolicy("service-manager-allow", *policy)
	sys.PolicyDBSet("service-manager", "service-manager-allow", false)
	manager := MutationGuard{Credential: sys.iamUsersMap["service-manager"].Credentials, Args: authz.Args{AccountName: "service-manager"}}
	relation := serviceRelation(t, sys)
	args := RelationshipServiceRequest{Action: "service-account.disable", Target: "managed-service"}
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), args, relation.Revision, relation.ExpiresAt, manager); err != nil {
		t.Fatal(err)
	}
	deny, err := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:UpdateServiceAccount"],"Resource":["arn:aws:s3:::*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	sys.SetPolicy("service-manager-deny", *deny)
	sys.AddUsersToGroup("service-manager-deny-group", []string{"service-manager"})
	sys.PolicyDBSet("service-manager-deny-group", "service-manager-deny", true)
	relation = serviceRelation(t, sys)
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), args, relation.Revision, relation.ExpiresAt, manager); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("inherited native deny ignored")
	}
	child := guard
	child.Credential = sys.iamUsersMap["sibling-service"].Credentials
	child.Args.AccountName = child.Credential.AccessKey
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), args, relation.Revision, relation.ExpiresAt, child); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("service actor gained management")
	}
}

func TestConsoleIAMRelationshipServicePolicyDelegationRequiresParent(t *testing.T) {
	sys, root := relationshipServiceFixture(t)
	permission := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:UpdateServiceAccount","admin:GetUser","admin:ListUsers","admin:ListServiceAccounts"],"Resource":["arn:aws:s3:::*"]},{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::allowed/*"]}]}`
	parsed, err := iampolicy.ParseConfig(strings.NewReader(permission))
	if err != nil {
		t.Fatal(err)
	}
	sys.SetPolicy("parent-full", *parsed)
	sys.PolicyDBSet("group-parent", "parent-full", false)
	parent := MutationGuard{Credential: sys.iamUsersMap["group-parent"].Credentials, Args: authz.Args{AccountName: "group-parent"}}
	candidate := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::allowed/foo*"]}]}`
	for _, actor := range []MutationGuard{parent, root} {
		relation := serviceRelation(t, sys)
		if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.policy", Target: "managed-service", Policy: candidate}, relation.Revision, relation.ExpiresAt, actor); err != nil {
			t.Fatalf("parent/root valid restriction denied: %v", err)
		}
	}
	sys.CreateUser("delegation-manager", admin.UserInfo{SecretKey: "delegation-manager-secret", Status: admin.AccountEnabled})
	for _, limited := range []string{
		strings.ReplaceAll(permission, "allowed/*", "allowed/foo?"),
		strings.ReplaceAll(permission, `"Resource":["arn:aws:s3:::allowed/*"]`, `"Resource":["arn:aws:s3:::allowed/*"],"Condition":{"Bool":{"aws:SecureTransport":["true"]}}`),
	} {
		policy, err := iampolicy.ParseConfig(strings.NewReader(limited))
		if err != nil {
			t.Fatal(err)
		}
		sys.SetPolicy("delegate-limited", *policy)
		sys.PolicyDBSet("delegation-manager", "delegate-limited", false)
		manager := MutationGuard{Credential: sys.iamUsersMap["delegation-manager"].Credentials, Args: authz.Args{AccountName: "delegation-manager", ConditionValues: map[string][]string{"SecureTransport": {"true"}}}}
		relation := serviceRelation(t, sys)
		before := sys.iamUsersMap["managed-service"].Credentials.SessionToken
		if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.policy", Target: "managed-service", Policy: candidate}, relation.Revision, relation.ExpiresAt, manager); !errors.Is(err, types.ErrIAMActionNotAllowed) {
			t.Fatal("nonparent manager delegated wildcard/condition scope")
		}
		if sys.iamUsersMap["managed-service"].Credentials.SessionToken != before {
			t.Fatal("refused policy changed JWT")
		}
	}
	relation := serviceRelation(t, sys)
	sys.store.lock()
	disabled := sys.iamUsersMap["group-parent"]
	disabled.Credentials.Status = auth.AccountOff
	sys.iamUsersMap["group-parent"] = disabled
	sys.store.unlock()
	if _, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.policy", Target: "managed-service", Policy: candidate}, relation.Revision, relation.ExpiresAt, parent); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("disabled parent modified restriction")
	}
}

type serviceDeletionStore struct {
	consoleIAMBindingMemoryStore
	mapping      map[string]MappedPolicy
	failIdentity bool
	failMapping  bool
}

func (s *serviceDeletionStore) deleteMappedPolicy(_ context.Context, key string, kind UserType, group bool) error {
	if kind != RegularUser || group {
		return errors.New("wrong service mapping namespace")
	}
	if s.failMapping {
		return errors.New("injected mapping deletion failure")
	}
	delete(s.mapping, key)
	return nil
}

func (s *serviceDeletionStore) deleteUserIdentity(context.Context, string, UserType) error {
	if s.failIdentity {
		return errors.New("injected identity deletion failure")
	}
	return nil
}

func TestConsoleIAMRelationshipServiceDeletePersistedMapping(t *testing.T) {
	for _, failure := range []string{"none", "mapping", "identity"} {
		t.Run(failure, func(t *testing.T) {
			sys, guard := relationshipServiceFixture(t)
			store := &serviceDeletionStore{mapping: map[string]MappedPolicy{"managed-service": NewMappedPolicy("old-policy")}, failMapping: failure == "mapping", failIdentity: failure == "identity"}
			sys.store = store
			sys.iamUserPolicyMap["managed-service"] = store.mapping["managed-service"]
			relation := serviceRelation(t, sys)
			_, err := sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.delete", Target: "managed-service"}, relation.Revision, relation.ExpiresAt, guard)
			if failure != "none" {
				if !errors.Is(err, ErrRelationshipCommitted) {
					t.Fatalf("partial deletion not reported: %v", err)
				}
				if _, ok := sys.iamUsersMap["managed-service"]; !ok {
					t.Fatal("key freed before mapping and identity deletion completed")
				}
				return
			}
			if err != nil || len(store.mapping) != 0 {
				t.Fatalf("persisted mapping retained: %v", err)
			}
			if err := sys.CreateUser("managed-service", admin.UserInfo{SecretKey: "replacement-secret", Status: admin.AccountEnabled}); err != nil {
				t.Fatal(err)
			}
			// Simulate reloading the persisted mappings after access-key reuse.
			for key, policy := range store.mapping {
				sys.iamUserPolicyMap[key] = policy
			}
			if _, ok := sys.iamUserPolicyMap["managed-service"]; ok {
				t.Fatal("recreated user inherited service account policy")
			}
		})
	}
}

func TestNativeServiceCreationRejectsDeletedServiceProof(t *testing.T) {
	for _, deletion := range []string{"legacy", "conditional"} {
		t.Run(deletion, func(t *testing.T) {
			sys, guard := relationshipServiceFixture(t)
			actor := sys.iamUsersMap["group-parent"].Credentials
			proof, err := sys.CaptureNativeServiceCreation(actor)
			if err != nil {
				t.Fatal(err)
			}
			proof, err = sys.CaptureNativeServiceParent(proof, actor.AccessKey)
			if err != nil {
				t.Fatal(err)
			}
			if deletion == "legacy" {
				err = sys.DeleteServiceAccount(context.Background(), "managed-service")
			} else {
				relation := serviceRelation(t, sys)
				_, err = sys.MutateNativeRelationshipServiceAccount(context.Background(), RelationshipServiceRequest{Action: "service-account.delete", Target: "managed-service"}, relation.Revision, relation.ExpiresAt, guard)
			}
			if err != nil {
				t.Fatal(err)
			}
			args := authz.Args{AccountName: actor.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction, DenyOnly: true}
			_, err = sys.CreateNativeServiceAccount(context.Background(), proof, nil, NewServiceAccountOpts{AccessKey: "managed-service", SecretKey: "replacement-secret"}, MutationGuard{Credential: actor, Args: args}, args)
			if !errors.Is(err, types.ErrIAMActionNotAllowed) {
				t.Fatalf("deleted key resurrected: %v", err)
			}
			if _, ok := sys.iamUsersMap["managed-service"]; ok {
				t.Fatal("deleted service recreated")
			}
		})
	}
}

func TestConsoleIAMRelationshipUserSecretAtomicStatusAndCaller(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	for _, name := range []string{"secret-manager", "secret-target"} {
		if err := sys.CreateUser(name, admin.UserInfo{SecretKey: name + "-old-secret", Status: admin.AccountEnabled}); err != nil {
			t.Fatal(err)
		}
	}
	var allowed iampolicy.Policy
	json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:CreateUser","admin:GetUser","admin:ListUsers"],"Resource":["arn:aws:s3:::*"]}]}`), &allowed)
	sys.SetPolicy("secret-admin", allowed)
	sys.PolicyDBSet("secret-manager", "secret-admin", false)
	sys.SetUserStatus("secret-target", admin.AccountDisabled)
	sys.iamUsersMap["secret-child"] = NewUserIdentity(auth.Credentials{AccessKey: "secret-child", SecretKey: "child-old-secret", ParentUser: "secret-target", Status: auth.AccountOn})
	guard := MutationGuard{Credential: sys.iamUsersMap["secret-manager"].Credentials, Args: authz.Args{AccountName: "secret-manager", Action: iampolicy.CreateUserAdminAction}}
	snapshots := func(target string) (BindingSnapshot, RelationshipsSnapshot) {
		binding, err := sys.NativeBindings("user", target)
		if err != nil {
			t.Fatal(err)
		}
		sys.store.rlock()
		relation, err := sys.nativeRelationshipsLocked("user", target, time.Now())
		sys.store.runlock()
		if err != nil {
			t.Fatal(err)
		}
		return binding, relation
	}
	binding, relation := snapshots("secret-target")
	result, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "target-new-secret", guard)
	if err != nil || result.Outcome != "confirmed" || len(result.Impact.AffectedAccessKeys) != 2 || sys.iamUsersMap["secret-target"].Credentials.Status != auth.AccountOff || sys.iamUsersMap["secret-target"].Credentials.SecretKey != "target-new-secret" {
		t.Fatalf("disabled target not preserved: %v", err)
	}
	serialized, _ := json.Marshal(result)
	if strings.Contains(string(serialized), "target-new-secret") || strings.Contains(string(serialized), "child-old-secret") {
		t.Fatal("secret leaked in acknowledgement")
	}
	if _, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "another-secret", guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("stale target secret revision accepted")
	}
	// Caller secret rotation after HTTP authentication is a conclusive rejection.
	binding, relation = snapshots("secret-target")
	callerIdentity := sys.iamUsersMap["secret-manager"]
	callerIdentity.Credentials.SecretKey = "manager-changed-secret"
	sys.iamUsersMap[callerIdentity.Credentials.AccessKey] = callerIdentity
	if _, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "rejected-secret", guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("stale caller accepted")
	}
	guard.Credential = callerIdentity.Credentials
	binding, relation = snapshots("secret-target")
	// A new child invalidates the graph even if target bindings did not change.
	sys.iamUsersMap["new-child"] = NewUserIdentity(auth.Credentials{AccessKey: "new-child", SecretKey: "new-child-secret", ParentUser: "secret-target", Status: auth.AccountOn})
	if _, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "rejected-secret", guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("child creation raced through target CAS")
	}
	if sys.iamUsersMap["secret-target"].Credentials.SecretKey != "target-new-secret" {
		t.Fatal("rejected rotation persisted")
	}
	// Two simultaneous rotations using one authoritative plan cannot both commit.
	binding, relation = snapshots("secret-target")
	var wg sync.WaitGroup
	var mu sync.Mutex
	success, conflict := 0, 0
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "concurrent-new-secret", guard)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				success++
			} else if errors.Is(err, ErrBindingConflict) {
				conflict++
			} else {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if success != 1 || conflict != 1 {
		t.Fatal("secret mutation not atomic")
	}
	// Native manager may rotate its own credential without changing its policies.
	binding, relation = snapshots("secret-manager")
	if _, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-manager", binding.Revision, relation.Revision, relation.ExpiresAt, "manager-self-secret", guard); err != nil {
		t.Fatalf("self rotation: %v", err)
	}
	guard.Credential = sys.iamUsersMap["secret-manager"].Credentials
	var deny iampolicy.Policy
	json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:CreateUser"],"Resource":["arn:aws:s3:::*"]}]}`), &deny)
	sys.SetPolicy("secret-deny", deny)
	sys.AddUsersToGroup("secret-deny-group", []string{"secret-manager"})
	sys.PolicyDBSet("secret-deny-group", "secret-deny", true)
	binding, relation = snapshots("secret-target")
	if _, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "deny-secret", guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("group deny lost to direct allow")
	}
	service := guard
	service.Credential = sys.iamUsersMap["secret-child"].Credentials
	if _, err := sys.RotateNativeRelationshipUserSecret(context.Background(), "secret-target", binding.Revision, relation.Revision, relation.ExpiresAt, "service-secret", service); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("service child inherited manager capability")
	}
}

func userRelation(t *testing.T, sys *Sys) RelationshipsSnapshot {
	t.Helper()
	sys.store.rlock()
	defer sys.store.runlock()
	r, err := sys.nativeRelationshipsLocked("user", "group-parent", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func userFixture(t *testing.T) (*Sys, MutationGuard) {
	sys, guard := relationshipServiceFixture(t)
	sys.iamUsersMap["parent-sts"] = NewUserIdentity(auth.Credentials{AccessKey: "parent-sts", SecretKey: "parent-sts-secret", ParentUser: "group-parent", SessionToken: "sts-token", Expiration: time.Now().Add(time.Hour), Status: auth.AccountOn})
	return sys, guard
}

func TestConsoleIAMRelationshipUserStatusAndCascade(t *testing.T) {
	sys, guard := userFixture(t)
	original := sys.iamUsersMap["group-parent"]
	for _, action := range []string{"user.disable", "user.enable", "user.delete"} {
		r := userRelation(t, sys)
		result, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: action, Target: "group-parent"}, r.Revision, r.ExpiresAt, guard)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Impact.AffectedAccessKeys) != 5 || result.Impact.AffectedAccessKeys[0] != "group-parent" {
			t.Fatalf("child impact lost: %+v", result.Impact)
		}
		if action != "user.delete" {
			current := sys.iamUsersMap["group-parent"]
			if current.Credentials.SecretKey != original.Credentials.SecretKey || current.Credentials.SessionToken != original.Credentials.SessionToken || len(sys.iamGroupsMap["mutable-group"].Members) != 1 {
				t.Fatal("status changed secret/token/group")
			}
		}
	}
	for _, key := range []string{"group-parent", "parent-service", "managed-service", "sibling-service", "parent-sts"} {
		if _, ok := sys.iamUsersMap[key]; ok {
			t.Fatal("cascade credential retained")
		}
	}
	if len(sys.iamGroupsMap["mutable-group"].Members) != 0 {
		t.Fatal("deleted user retained groupmembership")
	}
}

type userCascadeFailStore struct {
	consoleIAMBindingMemoryStore
	failKey string
}

func (s *userCascadeFailStore) deleteUserIdentity(_ context.Context, key string, _ UserType) error {
	if key == s.failKey {
		return errors.New("injected cascade failure")
	}
	return nil
}

func TestConsoleIAMRelationshipUserPartialCascadeUnknown(t *testing.T) {
	sys, guard := userFixture(t)
	sys.store = &userCascadeFailStore{failKey: "parent-sts"}
	r := userRelation(t, sys)
	_, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.delete", Target: "group-parent"}, r.Revision, r.ExpiresAt, guard)
	if !errors.Is(err, ErrRelationshipCommitted) {
		t.Fatal("partial cascade was definitive rejection")
	}
	if _, ok := sys.iamUsersMap["managed-service"]; ok {
		t.Fatal("already deleted child retained memory")
	}
	if _, ok := sys.iamUsersMap["parent-sts"]; !ok {
		t.Fatal("failed child deletion omitted memory")
	}
	if _, ok := sys.iamUsersMap["group-parent"]; !ok {
		t.Fatal("unreached parent deletion omitted")
	}
	if len(sys.iamGroupsMap["mutable-group"].Members) != 0 {
		t.Fatal("successful group step omitted")
	}
}

func TestConsoleIAMRelationshipUserCASAndFreshActor(t *testing.T) {
	sys, guard := userFixture(t)
	r := userRelation(t, sys)
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.disable", Target: "group-parent"}, r.Revision, r.ExpiresAt, guard)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	success, conflict := 0, 0
	for err := range errs {
		if err == nil {
			success++
		} else if errors.Is(err, ErrBindingConflict) {
			conflict++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatal("graphCAS allowed both mutations")
	}
	r = userRelation(t, sys)
	if _, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.enable", Target: "group-parent"}, r.Revision, r.ExpiresAt.Add(time.Second), guard); !errors.Is(err, ErrBindingConflict) {
		t.Fatal("expiry extension accepted")
	}
	sys.CreateUser("status-manager", admin.UserInfo{SecretKey: "status-manager-secret", Status: admin.AccountEnabled})
	p, err := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:EnableUser","admin:DisableUser","admin:DeleteUser","admin:GetUser","admin:ListUsers"],"Resource":["arn:aws:s3:::*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	sys.SetPolicy("status-manager-allow", *p)
	sys.PolicyDBSet("status-manager", "status-manager-allow", false)
	manager := MutationGuard{Credential: sys.iamUsersMap["status-manager"].Credentials, Args: authz.Args{AccountName: "status-manager"}}
	r = userRelation(t, sys)
	if _, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.enable", Target: "group-parent"}, r.Revision, r.ExpiresAt, manager); err != nil {
		t.Fatal(err)
	}
	r = userRelation(t, sys)
	for _, change := range []string{"secret", "status", "deny"} {
		old := sys.iamUsersMap["status-manager"]
		if change == "secret" {
			c := old
			c.Credentials.SecretKey = "revoked-manager-secret"
			sys.iamUsersMap[c.Credentials.AccessKey] = c
		}
		if change == "status" {
			c := old
			c.Credentials.Status = auth.AccountOff
			sys.iamUsersMap[c.Credentials.AccessKey] = c
		}
		if change == "deny" {
			p, _ := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:DisableUser"],"Resource":["arn:aws:s3:::*"]}]}`))
			sys.SetPolicy("status-manager-deny", *p)
			sys.AddUsersToGroup("status-deny", []string{"status-manager"})
			sys.PolicyDBSet("status-deny", "status-manager-deny", true)
		}
		if _, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.disable", Target: "group-parent"}, r.Revision, r.ExpiresAt, manager); !errors.Is(err, types.ErrIAMActionNotAllowed) {
			t.Fatalf("stale %s actor authorized: %v", change, err)
		}
		sys.iamUsersMap[old.Credentials.AccessKey] = old
	}
}

func TestConsoleIAMRelationshipUserRejectsUnknownCascadeAndNonNative(t *testing.T) {
	sys, guard := userFixture(t)
	sys.iamUsersMap["unrecognized-child"] = NewUserIdentity(auth.Credentials{AccessKey: "unrecognized-child", SecretKey: "unrecognized-child-secret", ParentUser: "group-parent", Status: auth.AccountOn, Expiration: time.Now().Add(time.Hour)})
	// A linked temporary identity is valid; a malformed linked identity must not
	// be silently dropped or reclassified as a native user by the cascade.
	child := sys.iamUsersMap["unrecognized-child"]
	child.Credentials.SessionToken = ""
	sys.iamUsersMap[child.Credentials.AccessKey] = child
	r := userRelation(t, sys)
	for _, action := range []string{"user.enable", "user.disable", "user.delete"} {
		if _, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: action, Target: "group-parent"}, r.Revision, r.ExpiresAt, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
			t.Fatalf("unknown linked credential changed by %s", action)
		}
	}

	if len(sys.iamGroupsMap["mutable-group"].Members) != 1 {
		t.Fatal("preflight rejection changed group")
	}
	delete(sys.iamUsersMap, child.Credentials.AccessKey)
	for _, target := range []string{"managed-service", "parent-sts", sys.rootCreds.AccessKey} {
		if target == sys.rootCreds.AccessKey {
			sys.iamUsersMap[target] = NewUserIdentity(sys.rootCreds)
		}
		// Exact token expiry must be retained; mutation still refuses target kind.
		expiry := time.Now().Add(20 * time.Second)
		sys.store.rlock()
		token, err := sys.nativeRelationshipTokenLocked("user", target, expiry)
		sys.store.runlock()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.disable", Target: target}, token, expiry, guard); !errors.Is(err, types.ErrIAMActionNotAllowed) {
			t.Fatalf("non-native/root target accepted: %s %v", target, err)
		}
	}
}

func TestConsoleIAMRelationshipUserEnableDisablePermissions(t *testing.T) {
	for _, granted := range []string{"admin:EnableUser", "admin:DisableUser"} {
		for _, action := range []string{"user.enable", "user.disable"} {
			t.Run(granted+"/"+action, func(t *testing.T) {
				sys, _ := relationshipGroupFixture(t)
				if err := sys.CreateUser("status-delegate", admin.UserInfo{SecretKey: "delegate-secret", Status: admin.AccountEnabled}); err != nil {
					t.Fatal(err)
				}
				policy, err := iampolicy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["` + granted + `","admin:GetUser","admin:ListUsers"],"Resource":["arn:aws:s3:::*"]}]}`))
				if err != nil {
					t.Fatal(err)
				}
				if err := sys.SetPolicy("delegate-status", *policy); err != nil {
					t.Fatal(err)
				}
				if err := sys.PolicyDBSet("status-delegate", "delegate-status", false); err != nil {
					t.Fatal(err)
				}
				guard := MutationGuard{Credential: sys.iamUsersMap["status-delegate"].Credentials, Args: authz.Args{AccountName: "status-delegate"}}
				relation := userRelation(t, sys)
				before := sys.iamUsersMap["group-parent"].Credentials.Status
				_, err = sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: action, Target: "group-parent"}, relation.Revision, relation.ExpiresAt, guard)
				allowed := (granted == "admin:EnableUser" && action == "user.enable") || (granted == "admin:DisableUser" && action == "user.disable")
				if allowed && err != nil {
					t.Fatalf("matching permission denied: %v", err)
				}
				if !allowed && (!errors.Is(err, types.ErrIAMActionNotAllowed) || sys.iamUsersMap["group-parent"].Credentials.Status != before) {
					t.Fatalf("wrong permission changed status: %v", err)
				}
			})
		}
	}
}

func TestConsoleIAMRelationshipUserCascadeDeletesServiceMappings(t *testing.T) {
	sys, guard := userFixture(t)
	store := &serviceDeletionStore{mapping: map[string]MappedPolicy{"managed-service": NewMappedPolicy("old-policy")}}
	sys.store = store
	sys.iamUserPolicyMap["managed-service"] = store.mapping["managed-service"]
	relation := userRelation(t, sys)
	_, err := sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.delete", Target: "group-parent"}, relation.Revision, relation.ExpiresAt, guard)
	if err != nil || len(store.mapping) != 0 {
		t.Fatalf("cascade retained persisted service mapping: %v", err)
	}
	if err := sys.CreateUser("managed-service", admin.UserInfo{SecretKey: "replacement-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	for key, policy := range store.mapping {
		sys.iamUserPolicyMap[key] = policy
	}
	if _, ok := sys.iamUserPolicyMap["managed-service"]; ok {
		t.Fatal("reused cascade key inherited stale policy")
	}
}

func TestConsoleIAMRelationshipsNativeGraphAndKnownEmpty(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	if err := sys.CreateUser("relation-parent", admin.UserInfo{SecretKey: "relation-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err := sys.AddUsersToGroup("empty-relations", nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	initial, err := sys.nativeRelationshipsLocked("group", "empty-relations", now)
	if err != nil || initial.AffectedAccessKeys == nil || len(initial.AffectedAccessKeys) != 0 || len(initial.Revision) != 64 {
		t.Fatal("known empty lost")
	}
	sys.iamUsersMap["relation-service"] = NewUserIdentity(auth.Credentials{AccessKey: "relation-service", SecretKey: "relation-service-secret", ParentUser: "relation-parent", Status: auth.AccountOn})
	sys.iamUsersMap["relation-sts"] = NewUserIdentity(auth.Credentials{AccessKey: "relation-sts", SecretKey: "relation-sts-secret", SessionToken: "token", ParentUser: "relation-parent", Expiration: now.Add(time.Hour), Status: auth.AccountOn})
	parent, err := sys.nativeRelationshipsLocked("user", "relation-parent", now)
	if err != nil || len(parent.AffectedAccessKeys) != 3 || parent.Revision == initial.Revision {
		t.Fatalf("child impact omitted: %+v %v", parent, err)
	}
	service, err := sys.nativeRelationshipsLocked("service-account", "relation-service", now)
	if err != nil || service.NativeParent != "relation-parent" || len(service.AffectedAccessKeys) != 1 {
		t.Fatal("native parent missing")
	}
	if err := sys.AddUsersToGroup("empty-relations", []string{"relation-parent"}); err != nil {
		t.Fatal(err)
	}
	group, err := sys.nativeRelationshipsLocked("group", "empty-relations", now)
	if err != nil || len(group.AffectedAccessKeys) != 3 || group.Revision == parent.Revision {
		t.Fatal("group/child relation omitted")
	}
	for _, change := range []func(){func() {
		cred := sys.iamUsersMap["relation-service"]
		cred.Credentials.SecretKey = "new-child-secret"
		sys.iamUsersMap["relation-service"] = cred
	}, func() { sys.iamUserPolicyMap["relation-parent"] = NewMappedPolicy("policy") }, func() { sys.iamPolicyDocsMap["policy"] = iampolicy.ReadOnly }, func() { sys.iamGroupPolicyMap["empty-relations"] = NewMappedPolicy("policy") }} {
		before, _ := sys.nativeRelationshipsRevisionLocked()
		change()
		after, _ := sys.nativeRelationshipsRevisionLocked()
		if before == after {
			t.Fatal("IAM graph change did not invalidate revision")
		}
	}
	sys.iamUsersMap["unknown-service"] = NewUserIdentity(auth.Credentials{AccessKey: "unknown-service", ParentUser: "external-subject", SecretKey: "unknown-service-secret"})
	if _, err := sys.nativeRelationshipsLocked("service-account", "unknown-service", now); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("unknown external parent inferred native")
	}
	for i := 0; i < 4097; i++ {
		sys.iamGroupsMap[time.Unix(int64(i), 0).String()] = GroupInfo{}
	}
	if _, err := sys.nativeRelationshipsLocked("user", "relation-parent", now); !errors.Is(err, types.ErrIAMActionNotAllowed) {
		t.Fatal("oversized graph accepted")
	}
}

func TestConsoleIAMRelationshipsConcurrentLegacyMembership(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	sys.CreateUser("concurrent-parent", admin.UserInfo{SecretKey: "concurrent-secret", Status: admin.AccountEnabled})
	sys.AddUsersToGroup("concurrent-group", nil)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			sys.AddUsersToGroup("concurrent-group", []string{"concurrent-parent"})
			sys.RemoveUsersFromGroup("concurrent-group", []string{"concurrent-parent"})
		}
	}()
	for i := 0; i < 100; i++ {
		sys.store.rlock()
		snapshot, err := sys.nativeRelationshipsLocked("group", "concurrent-group", time.Now())
		revision, revisionErr := sys.nativeRelationshipTokenLocked("group", "concurrent-group", snapshot.ExpiresAt)
		sys.store.runlock()
		if err != nil || revisionErr != nil || snapshot.Revision != revision || len(snapshot.AffectedAccessKeys) > 1 {
			t.Fatal("mixed relation/revision snapshot")
		}
	}
	wg.Wait()
}

func TestConsoleIAMRelationshipsRevisionCanonicalPolicySets(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	var policy iampolicy.Policy
	data := []byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:DeleteObject"],"Resource":["arn:aws:s3:::a/*","arn:aws:s3:::b/*"]}]}`)
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	sys.SetPolicy("unordered-policy", policy)
	first, err := sys.nativeRelationshipsRevisionLocked()
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 100; index++ {
		revision, err := sys.nativeRelationshipsRevisionLocked()
		if err != nil || revision != first {
			t.Fatal("unchanged set order invalidated graph revision")
		}
	}
	// Different array ordering encodes the same IAM graph meaning; numbers must
	// retain precision rather than becoming float64 during canonicalization.
	a, err := canonicalGraphJSON([]byte(`{"Users":{"u":{"groups":["z","a"]}},"n":9007199254740993}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := canonicalGraphJSON([]byte(`{"n":9007199254740993,"Users":{"u":{"groups":["a","z"]}}}`))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("canonical graph order/number changed")
	}
	sys.SetPolicy("unordered-policy", iampolicy.ReadOnly)
	changed, err := sys.nativeRelationshipsRevisionLocked()
	if err != nil || changed == first {
		t.Fatal("actual policy modification failed to invalidate graph")
	}
}

func TestConsoleIAMRelationshipsCanonicalPreservesUnknownArrayOrder(t *testing.T) {
	first, _ := canonicalGraphJSON([]byte(`{"unknown":["z","a"],"Policies":{"p":{"Statement":[{"Sid":"second"},{"Sid":"first"}]}}}`))
	var parsed struct {
		Unknown  []string `json:"unknown"`
		Policies map[string]struct {
			Statements []struct {
				SID string `json:"Sid"`
			} `json:"Statement"`
		} `json:"Policies"`
	}
	if json.Unmarshal(first, &parsed) != nil || parsed.Unknown[0] != "z" || parsed.Policies["p"].Statements[0].SID != "second" {
		t.Fatal("ordered/unknown arrays were reordered")
	}
}

func TestConsoleIAMRelationshipsCoversEffectiveMembershipIndex(t *testing.T) {
	sys := newTestSys()
	sys.store = &consoleIAMBindingMemoryStore{}
	sys.CreateUser("index-user", admin.UserInfo{SecretKey: "index-user-secret", Status: admin.AccountEnabled})
	sys.AddUsersToGroup("index-group", nil)
	before, _ := sys.nativeRelationshipsRevisionLocked()
	sys.iamUserGroupMemberships["index-user"] = set.CreateStringSet("index-group")
	after, _ := sys.nativeRelationshipsRevisionLocked()
	if before == after {
		t.Fatal("effective policy index missing from graph CAS")
	}
	relation, err := sys.nativeRelationshipsLocked("group", "index-group", time.Now())
	if err != nil || len(relation.AffectedAccessKeys) != 1 || relation.AffectedAccessKeys[0] != "index-user" {
		t.Fatal("effective inherited user omitted from group impact")
	}
}

func TestNativeServiceCreationRejectsStaleParentAndActor(t *testing.T) {
	for _, change := range []string{"parent-disable", "parent-rotate", "parent-delete", "parent-recreate", "parent-disable-enable", "actor-rotate", "actor-disable", "collision"} {
		t.Run(change, func(t *testing.T) {
			sys, _ := relationshipGroupFixture(t)
			actor := sys.iamUsersMap["group-parent"].Credentials
			proof, err := sys.CaptureNativeServiceCreation(actor)
			if err != nil {
				t.Fatal(err)
			}
			proof, err = sys.CaptureNativeServiceParent(proof, "group-parent")
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "parent-disable", "actor-disable":
				err = sys.SetUserStatus("group-parent", admin.AccountDisabled)
			case "parent-rotate", "actor-rotate":
				err = sys.SetUserSecretKey("group-parent", "replacement-secret")
			case "parent-delete":
				err = sys.DeleteUser("group-parent")
			case "parent-recreate":
				err = sys.DeleteUser("group-parent")
				if err == nil {
					err = sys.CreateUser("group-parent", admin.UserInfo{SecretKey: actor.SecretKey, Status: admin.AccountEnabled})
				}
			case "parent-disable-enable":
				err = sys.SetUserStatus("group-parent", admin.AccountDisabled)
				if err == nil {
					err = sys.SetUserStatus("group-parent", admin.AccountEnabled)
				}
			case "collision":
				sys.iamUsersMap["new-service-key"] = NewUserIdentity(auth.Credentials{AccessKey: "new-service-key", SecretKey: "existing-secret", Status: auth.AccountOn})
			}
			if err != nil {
				t.Fatal(err)
			}
			args := authz.Args{AccountName: actor.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction, DenyOnly: true}
			_, err = sys.CreateNativeServiceAccount(context.Background(), proof, nil, NewServiceAccountOpts{AccessKey: "new-service-key", SecretKey: "new-service-secret"}, MutationGuard{Credential: actor, Args: args}, args)
			if err == nil {
				t.Fatal("stale identity or existing key accepted")
			}
			if c, ok := sys.iamUsersMap["new-service-key"]; ok && (change != "collision" || c.Credentials.SecretKey != "existing-secret") {
				t.Fatal("failed creation changed identity")
			}
		})
	}
}

func TestNativeServiceCreationSelfDenyOnlyAndMissingParent(t *testing.T) {
	sys, _ := relationshipGroupFixture(t)
	actor := sys.iamUsersMap["group-parent"].Credentials
	proof, err := sys.CaptureNativeServiceCreation(actor)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = sys.CaptureNativeServiceParent(proof, actor.AccessKey)
	if err != nil {
		t.Fatal(err)
	}
	args := authz.Args{AccountName: actor.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction, DenyOnly: true}
	credential, err := sys.CreateNativeServiceAccount(context.Background(), proof, nil, NewServiceAccountOpts{AccessKey: "self-service-key", SecretKey: "self-service-secret"}, MutationGuard{Credential: actor, Args: args}, args)
	if err != nil || credential.ParentUser != actor.AccessKey {
		t.Fatalf("own account default: %v", err)
	}
	if _, err = sys.NewServiceAccount(context.Background(), "missing-native", nil, NewServiceAccountOpts{}); err == nil {
		t.Fatal("orphan accepted")
	}
}

func TestNativeRelationshipRevisionRejectsIdenticalRecreate(t *testing.T) {
	sys, _ := relationshipGroupFixture(t)
	// Empty native parent removes group/child differences from the ABA proof.
	if err := sys.CreateUser("aba-native", admin.UserInfo{SecretKey: "same-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	sys.store.rlock()
	before, err := sys.nativeRelationshipsLocked("user", "aba-native", types.UTCNow())
	sys.store.runlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := sys.DeleteUser("aba-native"); err != nil {
		t.Fatal(err)
	}
	if err := sys.CreateUser("aba-native", admin.UserInfo{SecretKey: "same-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	sys.store.rlock()
	after, err := sys.nativeRelationshipTokenLocked("user", "aba-native", before.ExpiresAt)
	sys.store.runlock()
	if err != nil || after == before.Revision {
		t.Fatalf("identical reincarnation reused graph proof: %v", err)
	}
}

func TestNativeServiceCreationLockedCurrentGroupDeny(t *testing.T) {
	sys, _ := relationshipGroupFixture(t)
	actor := sys.iamUsersMap["group-parent"].Credentials
	proof, err := sys.CaptureNativeServiceCreation(actor)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = sys.CaptureNativeServiceParent(proof, actor.AccessKey)
	if err != nil {
		t.Fatal(err)
	}
	var deny iampolicy.Policy
	if err = json.Unmarshal([]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":["admin:CreateServiceAccount"],"Resource":["arn:aws:s3:::*"]}]}`), &deny); err != nil {
		t.Fatal(err)
	}
	if err = sys.SetPolicy("late-create-deny", deny); err != nil {
		t.Fatal(err)
	}
	if err = sys.PolicyDBSet("mutable-group", "late-create-deny", true); err != nil {
		t.Fatal(err)
	}
	args := authz.Args{AccountName: actor.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction, DenyOnly: true}
	_, err = sys.CreateNativeServiceAccount(context.Background(), proof, nil, NewServiceAccountOpts{AccessKey: "late-deny-child", SecretKey: "late-deny-secret"}, MutationGuard{Credential: actor, Args: args}, args)
	if err == nil {
		t.Fatal("current group explicit deny lost to own-account default")
	}
}

func TestNativeServiceCreationLegacyTemporarySelfBoundary(t *testing.T) {
	sys, _ := relationshipGroupFixture(t)
	temporary := auth.Credentials{AccessKey: "external-temp", SecretKey: "external-temp-secret", SessionToken: "token", Expiration: time.Now().Add(time.Hour), Status: auth.AccountOn}
	sys.iamUsersMap[temporary.AccessKey] = NewUserIdentity(temporary)
	if _, err := sys.NewServiceAccount(context.Background(), temporary.AccessKey, nil, NewServiceAccountOpts{}); err == nil {
		t.Fatal("arbitrary temporary parent accepted")
	}
	if _, err := sys.NewServiceAccount(context.Background(), temporary.AccessKey, nil, NewServiceAccountOpts{AllowExternalParent: true}); err != nil {
		t.Fatalf("legacy temporary self rejected: %v", err)
	}
	temporary.Expiration = time.Now().Add(-time.Hour)
	sys.iamUsersMap[temporary.AccessKey] = NewUserIdentity(temporary)
	if _, err := sys.NewServiceAccount(context.Background(), temporary.AccessKey, nil, NewServiceAccountOpts{AllowExternalParent: true}); err == nil {
		t.Fatal("expired temporary self accepted")
	}
}

func TestNativeServiceCreationPreservesRootParentRejection(t *testing.T) {
	sys, guard := relationshipGroupFixture(t)
	proof, err := sys.CaptureNativeServiceCreation(guard.Credential)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sys.CaptureNativeServiceParent(proof, sys.rootCreds.AccessKey); err == nil {
		t.Fatal("root parent accepted by native capture")
	}
	if _, err = sys.NewServiceAccount(context.Background(), sys.rootCreds.AccessKey, nil, NewServiceAccountOpts{}); err == nil {
		t.Fatal("legacy root parent rejection changed")
	}
}

func TestNativeServiceCreationReviewCASRejectsRecreatedParent(t *testing.T) {
	sys, guard := relationshipGroupFixture(t)
	if err := sys.CreateUser("review-parent", admin.UserInfo{SecretKey: "review-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	sys.store.rlock()
	relation, err := sys.nativeRelationshipsLocked("user", "review-parent", time.Now())
	sys.store.runlock()
	if err != nil {
		t.Fatal(err)
	}
	if err = sys.DeleteUser("review-parent"); err != nil {
		t.Fatal(err)
	}
	if err = sys.CreateUser("review-parent", admin.UserInfo{SecretKey: "review-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	// HTTP authentication observes the NEW identity; browser review is OLD.
	proof, err := sys.CaptureNativeServiceCreation(guard.Credential)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = sys.CaptureNativeServiceParent(proof, "review-parent")
	if err != nil {
		t.Fatal(err)
	}
	proof.Revision = relation.Revision
	proof.Expires = relation.ExpiresAt
	args := authz.Args{AccountName: guard.Credential.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction}
	_, err = sys.CreateNativeServiceAccount(context.Background(), proof, nil, NewServiceAccountOpts{AccessKey: "review-child", SecretKey: "review-child-secret"}, MutationGuard{Credential: guard.Credential, Args: args}, args)
	if err != ErrBindingConflict {
		t.Fatalf("old review reused new parent: %v", err)
	}
	if _, ok := sys.iamUsersMap["review-child"]; ok {
		t.Fatal("CAS rejection wrote child")
	}
}

func TestNativeServiceCreationPartialParentDeleteRejectsOldRequest(t *testing.T) {
	sys, guard := userFixture(t)
	sys.store = &userCascadeFailStore{failKey: "managed-service"}
	proof, err := sys.CaptureNativeServiceCreation(guard.Credential)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = sys.CaptureNativeServiceParent(proof, "group-parent")
	if err != nil {
		t.Fatal(err)
	}
	relation := userRelation(t, sys)
	_, err = sys.MutateNativeRelationshipUser(context.Background(), RelationshipUserRequest{Action: "user.delete", Target: "group-parent"}, relation.Revision, relation.ExpiresAt, guard)
	if err != ErrRelationshipCommitted {
		t.Fatalf("partial cascade classification: %v", err)
	}
	if len(sys.iamGroupsMap["mutable-group"].Members) != 0 {
		t.Fatal("successful unlink not reflected")
	}
	if _, ok := sys.iamUsersMap["managed-service"]; !ok {
		t.Fatal("first failed child was deleted")
	}
	args := authz.Args{AccountName: guard.Credential.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction}
	_, err = sys.CreateNativeServiceAccount(context.Background(), proof, nil, NewServiceAccountOpts{AccessKey: "partial-new-child", SecretKey: "partial-new-secret"}, MutationGuard{Credential: guard.Credential, Args: args}, args)
	if err == nil {
		t.Fatal("partially deleted parent accepted old request")
	}
}
