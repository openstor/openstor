// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package iam

import (
	"context"
	"sync"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
)

type testMemoryStore struct {
	IAMStorageAPI
	sync.RWMutex
}

func (s *testMemoryStore) lock()    { s.Lock() }
func (s *testMemoryStore) unlock()  { s.Unlock() }
func (s *testMemoryStore) rlock()   { s.RLock() }
func (s *testMemoryStore) runlock() { s.RUnlock() }
func (s *testMemoryStore) saveIAMConfig(context.Context, interface{}, string, ...options) error {
	return nil
}
func (s *testMemoryStore) loadIAMConfig(context.Context, interface{}, string) error {
	return types.ErrConfigNotFound
}
func (s *testMemoryStore) deleteIAMConfig(context.Context, string) error {
	return types.ErrConfigNotFound
}
func (s *testMemoryStore) loadPolicyDoc(context.Context, string, map[string]iampolicy.Policy) error {
	return types.ErrNoSuchPolicy
}
func (s *testMemoryStore) loadPolicyDocs(context.Context, map[string]iampolicy.Policy) error {
	return nil
}
func (s *testMemoryStore) loadUser(context.Context, string, UserType, map[string]auth.Credentials) error {
	return types.ErrNoSuchUser
}
func (s *testMemoryStore) loadUsers(context.Context, UserType, map[string]auth.Credentials) error {
	return nil
}
func (s *testMemoryStore) loadGroup(context.Context, string, map[string]GroupInfo) error {
	return types.ErrNoSuchGroup
}
func (s *testMemoryStore) loadGroups(context.Context, map[string]GroupInfo) error { return nil }
func (s *testMemoryStore) loadMappedPolicy(context.Context, string, UserType, bool, map[string]MappedPolicy) error {
	return types.ErrNoSuchPolicy
}
func (s *testMemoryStore) loadMappedPolicies(context.Context, UserType, bool, map[string]MappedPolicy) error {
	return nil
}
func (s *testMemoryStore) loadAll(ctx context.Context, sys *Sys) error                   { return sys.Load(ctx, s) }
func (s *testMemoryStore) savePolicyDoc(context.Context, string, iampolicy.Policy) error { return nil }
func (s *testMemoryStore) saveMappedPolicy(context.Context, string, UserType, bool, MappedPolicy, ...options) error {
	return nil
}
func (s *testMemoryStore) saveUserIdentity(context.Context, string, UserType, UserIdentity, ...options) error {
	return nil
}
func (s *testMemoryStore) saveGroupInfo(context.Context, string, GroupInfo) error { return nil }
func (s *testMemoryStore) deletePolicyDoc(context.Context, string) error          { return nil }
func (s *testMemoryStore) deleteMappedPolicy(context.Context, string, UserType, bool) error {
	return nil
}
func (s *testMemoryStore) deleteUserIdentity(context.Context, string, UserType) error { return nil }
func (s *testMemoryStore) deleteGroupInfo(context.Context, string) error              { return nil }
func (s *testMemoryStore) watch(ctx context.Context, sys *Sys)                        {}

func newTestSys() *Sys {
	t := &testing.T{}
	_ = t
	sys, err := NewSys(context.Background(), Deps{Logger: logger.NewRuntime()})
	if err != nil {
		panic(err)
	}
	return sys
}
