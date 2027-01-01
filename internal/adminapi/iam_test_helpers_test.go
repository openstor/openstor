// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package adminapi

import (
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
)

func newTestIAMSystem() *iam.Sys {
	sys, err := iam.NewSys(GlobalContext, iam.Deps{
		RootCreds:       serverState.activeCred,
		OIDCConfig:      globalOpenIDConfig,
		EncryptConfig:   serverState.configEncrypted,
		Logger:          globalLogger,
		Context:         GlobalContext,
		IsDistErasure:   globalIsDistErasure,
		RetriableError:  configRetriableErrors,
		RefreshInterval: 5 * time.Minute,
	})
	if err != nil {
		if globalLogger == nil {
			globalLogger = logger.NewRuntime()
		}
		panic(err)
	}
	return sys
}

func testIAMField[T any](sys *iam.Sys, name string) *T {
	v := reflect.ValueOf(sys).Elem().FieldByName(name)
	if !v.IsValid() {
		panic("missing IAM field " + name)
	}
	return (*T)(unsafe.Pointer(v.UnsafeAddr()))
}

func testIAMUsers(sys *iam.Sys) map[string]iam.UserIdentity {
	return *testIAMField[map[string]iam.UserIdentity](sys, "iamUsersMap")
}
func testIAMGroups(sys *iam.Sys) map[string]iam.GroupInfo {
	return *testIAMField[map[string]iam.GroupInfo](sys, "iamGroupsMap")
}
func testIAMPolicyDocs(sys *iam.Sys) map[string]iampolicy.Policy {
	return *testIAMField[map[string]iampolicy.Policy](sys, "iamPolicyDocsMap")
}
func testIAMUserPolicy(sys *iam.Sys) map[string]iam.MappedPolicy {
	return *testIAMField[map[string]iam.MappedPolicy](sys, "iamUserPolicyMap")
}
func testIAMGroupPolicy(sys *iam.Sys) map[string]iam.MappedPolicy {
	return *testIAMField[map[string]iam.MappedPolicy](sys, "iamGroupPolicyMap")
}
func testIAMMemberships(sys *iam.Sys) map[string]set.StringSet {
	return *testIAMField[map[string]set.StringSet](sys, "iamUserGroupMemberships")
}
func testIAMSetRoot(sys *iam.Sys, cred auth.Credentials) {
	*testIAMField[auth.Credentials](sys, "rootCreds") = cred
}
func testIAMEnsureLoaded(sys *iam.Sys) {
	ch := *(*chan struct{})(unsafe.Pointer(reflect.ValueOf(sys).Elem().FieldByName("configLoaded").UnsafeAddr()))
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func testIAMObjectStore(sys *iam.Sys) *iam.IAMObjectStore {
	v := reflect.ValueOf(sys).Elem().FieldByName("store")
	data := (*[2]unsafe.Pointer)(unsafe.Pointer(v.UnsafeAddr()))[1]
	return (*iam.IAMObjectStore)(data)
}

func testIAMStoreLock(sys *iam.Sys) {
	testIAMObjectStore(sys).Lock()
}

func testIAMStoreUnlock(sys *iam.Sys) {
	testIAMObjectStore(sys).Unlock()
}

func testIAMSetDistributed(sys *iam.Sys, value bool) {
	*testIAMField[bool](sys, "isDistErasure") = value
}

func cmdIAMRelation(t *testing.T, sys *iam.Sys, kind, target string) iam.RelationshipsSnapshot {
	t.Helper()
	snapshot, err := sys.NativeRelationships(kind, target, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func parseTestPolicy(t *testing.T, doc string) *iampolicy.Policy {
	t.Helper()
	p, err := iampolicy.ParseConfig(strings.NewReader(doc))
	if err != nil {
		t.Fatalf("invalid test policy: %v\n%s", err, doc)
	}
	return p
}
