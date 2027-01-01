/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package iam

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/types"
)

// IAMObjectStore implements IAMStorageAPI
type IAMObjectStore struct {
	// Protect assignment to objAPI
	sync.RWMutex

	objAPI        types.ObjectLayer
	rootCreds     auth.Credentials
	encryptConfig bool
}

func newIAMObjectStore(objAPI types.ObjectLayer, rootCreds auth.Credentials, encryptConfig bool) *IAMObjectStore {
	return &IAMObjectStore{objAPI: objAPI, rootCreds: rootCreds, encryptConfig: encryptConfig}
}

func (iamOS *IAMObjectStore) lock() {
	iamOS.Lock()
}

func (iamOS *IAMObjectStore) unlock() {
	iamOS.Unlock()
}

func (iamOS *IAMObjectStore) rlock() {
	iamOS.RLock()
}

func (iamOS *IAMObjectStore) runlock() {
	iamOS.RUnlock()
}

func (iamOS *IAMObjectStore) saveIAMConfig(ctx context.Context, item interface{}, path string, _ ...options) error {
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if iamOS.encryptConfig {
		data, err = admin.EncryptData(iamOS.rootCreds.String(), data)
		if err != nil {
			return err
		}
	}
	return types.SaveConfig(ctx, iamOS.objAPI, path, data)
}

func (iamOS *IAMObjectStore) loadIAMConfig(ctx context.Context, item interface{}, path string) error {
	data, err := types.ReadConfig(ctx, iamOS.objAPI, path)
	if err != nil {
		return err
	}
	if iamOS.encryptConfig && !utf8.Valid(data) {
		data, err = admin.DecryptData(iamOS.rootCreds.String(), bytes.NewReader(data))
		if err != nil {
			return err
		}
	}
	return json.Unmarshal(data, item)
}

func (iamOS *IAMObjectStore) deleteIAMConfig(ctx context.Context, path string) error {
	return types.DeleteConfig(ctx, iamOS.objAPI, path)
}

func (iamOS *IAMObjectStore) loadPolicyDoc(ctx context.Context, policy string, m map[string]iampolicy.Policy) error {
	var p iampolicy.Policy
	err := iamOS.loadIAMConfig(ctx, &p, getPolicyDocPath(policy))
	if err != nil {
		if err == types.ErrConfigNotFound {
			return types.ErrNoSuchPolicy
		}
		return err
	}
	m[policy] = p
	return nil
}

func (iamOS *IAMObjectStore) loadPolicyDocs(ctx context.Context, m map[string]iampolicy.Policy) error {
	for item := range listIAMConfigItems(ctx, iamOS.objAPI, iamConfigPoliciesPrefix) {
		if item.Err != nil {
			return item.Err
		}

		policyName := path.Dir(item.Item)
		if err := iamOS.loadPolicyDoc(ctx, policyName, m); err != nil && err != types.ErrNoSuchPolicy {
			return err
		}
	}
	return nil
}

func (iamOS *IAMObjectStore) loadUser(ctx context.Context, user string, userType UserType, m map[string]UserIdentity) error {
	var u UserIdentity
	err := iamOS.loadIAMConfig(ctx, &u, getUserIdentityPath(user, userType))
	if err != nil {
		if err == types.ErrConfigNotFound {
			return types.ErrNoSuchUser
		}
		return err
	}

	if u.Credentials.IsExpired() {
		// Delete expired identity - ignoring errors here.
		iamOS.deleteIAMConfig(ctx, getUserIdentityPath(user, userType))
		iamOS.deleteIAMConfig(ctx, getMappedPolicyPath(user, userType, false))
		return nil
	}

	if u.Credentials.AccessKey == "" {
		u.Credentials.AccessKey = user
	}
	if !u.normalizeLegacy(userType) {
		// Records missing required versioned identity fields fail closed.
		return nil
	}
	if userType == RegularUser && u.ParentEpoch == "" {
		epoch, genErr := newParentEpoch()
		if genErr != nil {
			return genErr
		}
		u.ParentEpoch = epoch
		if saveErr := iamOS.saveUserIdentity(ctx, user, userType, u); saveErr != nil {
			return saveErr
		}
	}
	if userType == STSUser && u.IssuedAt.IsZero() {
		u.IssuedAt = u.Credentials.Expiration.Add(-time.Hour)
	}

	m[user] = u
	return nil
}

func (iamOS *IAMObjectStore) loadUsers(ctx context.Context, userType UserType, m map[string]UserIdentity) error {
	var basePrefix string
	switch userType {
	case ServiceAccountUser:
		basePrefix = iamConfigServiceAccountsPrefix
	case STSUser:
		basePrefix = iamConfigSTSPrefix
	default:
		basePrefix = iamConfigUsersPrefix
	}

	for item := range listIAMConfigItems(ctx, iamOS.objAPI, basePrefix) {
		if item.Err != nil {
			return item.Err
		}

		userName := path.Dir(item.Item)
		if err := iamOS.loadUser(ctx, userName, userType, m); err != nil && err != types.ErrNoSuchUser {
			return err
		}
	}
	// A cancelled context mid-walk must never return partial results as success.
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func (iamOS *IAMObjectStore) loadGroup(ctx context.Context, group string, m map[string]GroupInfo) error {
	var g GroupInfo
	err := iamOS.loadIAMConfig(ctx, &g, getGroupInfoPath(group))
	if err != nil {
		if err == types.ErrConfigNotFound {
			return types.ErrNoSuchGroup
		}
		return err
	}
	m[group] = g
	return nil
}

func (iamOS *IAMObjectStore) loadGroups(ctx context.Context, m map[string]GroupInfo) error {
	for item := range listIAMConfigItems(ctx, iamOS.objAPI, iamConfigGroupsPrefix) {
		if item.Err != nil {
			return item.Err
		}

		group := path.Dir(item.Item)
		if err := iamOS.loadGroup(ctx, group, m); err != nil && err != types.ErrNoSuchGroup {
			return err
		}
	}
	return nil
}

func (iamOS *IAMObjectStore) loadMappedPolicy(ctx context.Context, name string, userType UserType, isGroup bool,
	m map[string]MappedPolicy) error {

	var p MappedPolicy
	err := iamOS.loadIAMConfig(ctx, &p, getMappedPolicyPath(name, userType, isGroup))
	if err != nil {
		if err == types.ErrConfigNotFound {
			return types.ErrNoSuchPolicy
		}
		return err
	}
	m[name] = p
	return nil
}

func (iamOS *IAMObjectStore) loadMappedPolicies(ctx context.Context, userType UserType, isGroup bool, m map[string]MappedPolicy) error {
	var basePath string
	if isGroup {
		basePath = iamConfigPolicyDBGroupsPrefix
	} else {
		switch userType {
		case ServiceAccountUser:
			basePath = iamConfigPolicyDBServiceAccountsPrefix
		case STSUser:
			basePath = iamConfigPolicyDBSTSUsersPrefix
		default:
			basePath = iamConfigPolicyDBUsersPrefix
		}
	}
	for item := range listIAMConfigItems(ctx, iamOS.objAPI, basePath) {
		if item.Err != nil {
			return item.Err
		}

		policyFile := item.Item
		userOrGroupName := strings.TrimSuffix(policyFile, ".json")
		if err := iamOS.loadMappedPolicy(ctx, userOrGroupName, userType, isGroup, m); err != nil && err != types.ErrNoSuchPolicy {
			return err
		}
	}
	return nil
}

// Refresh Sys. If an object layer is passed in use that, otherwise load from global.
func (iamOS *IAMObjectStore) loadAll(ctx context.Context, sys *Sys) error {
	return sys.Load(ctx, iamOS)
}

func (iamOS *IAMObjectStore) savePolicyDoc(ctx context.Context, policyName string, p iampolicy.Policy) error {
	return iamOS.saveIAMConfig(ctx, &p, getPolicyDocPath(policyName))
}

func (iamOS *IAMObjectStore) saveMappedPolicy(ctx context.Context, name string, userType UserType, isGroup bool, mp MappedPolicy, opts ...options) error {
	return iamOS.saveIAMConfig(ctx, mp, getMappedPolicyPath(name, userType, isGroup), opts...)
}

func (iamOS *IAMObjectStore) saveUserIdentity(ctx context.Context, name string, userType UserType, u UserIdentity, opts ...options) error {
	return iamOS.saveIAMConfig(ctx, u, getUserIdentityPath(name, userType), opts...)
}

func (iamOS *IAMObjectStore) saveGroupInfo(ctx context.Context, name string, gi GroupInfo) error {
	return iamOS.saveIAMConfig(ctx, gi, getGroupInfoPath(name))
}

func (iamOS *IAMObjectStore) deletePolicyDoc(ctx context.Context, name string) error {
	err := iamOS.deleteIAMConfig(ctx, getPolicyDocPath(name))
	if err == types.ErrConfigNotFound {
		err = types.ErrNoSuchPolicy
	}
	return err
}

func (iamOS *IAMObjectStore) deleteMappedPolicy(ctx context.Context, name string, userType UserType, isGroup bool) error {
	err := iamOS.deleteIAMConfig(ctx, getMappedPolicyPath(name, userType, isGroup))
	if err == types.ErrConfigNotFound {
		err = types.ErrNoSuchPolicy
	}
	return err
}

func (iamOS *IAMObjectStore) deleteUserIdentity(ctx context.Context, name string, userType UserType) error {
	err := iamOS.deleteIAMConfig(ctx, getUserIdentityPath(name, userType))
	if err == types.ErrConfigNotFound {
		err = types.ErrNoSuchUser
	}
	return err
}

func (iamOS *IAMObjectStore) deleteGroupInfo(ctx context.Context, name string) error {
	err := iamOS.deleteIAMConfig(ctx, getGroupInfoPath(name))
	if err == types.ErrConfigNotFound {
		err = types.ErrNoSuchGroup
	}
	return err
}

// helper type for listIAMConfigItems
type itemOrErr struct {
	Item string
	Err  error
}

// Lists files or dirs in the openstorMetaBucket at the given path
// prefix. If dirs is true, only directories are listed, otherwise
// only objects are listed. All returned items have the pathPrefix
// removed from their names.
func listIAMConfigItems(ctx context.Context, objAPI types.ObjectLayer, pathPrefix string) <-chan itemOrErr {
	// Buffer the terminal error slot so that when ctx is cancelled and the
	// consumer returns early, delivering the cancellation error never blocks
	// and leaks this producer goroutine.
	ch := make(chan itemOrErr, 16)

	go func() {
		defer close(ch)

		// Allocate new results channel to receive ObjectInfo.
		objInfoCh := make(chan types.ObjectInfo)

		if err := objAPI.Walk(ctx, types.OpenStorMetaBucket, pathPrefix, objInfoCh, types.ObjectOptions{}); err != nil {
			select {
			case ch <- itemOrErr{Err: err}:
			default:
			}
			return
		}
		if ctx.Err() != nil {
			ch <- itemOrErr{Err: ctx.Err()}
			return
		}

		for obj := range objInfoCh {
			item := strings.TrimPrefix(obj.Name, pathPrefix)
			item = strings.TrimSuffix(item, types.SlashSeparator)
			select {
			case ch <- itemOrErr{Item: item}:
			case <-ctx.Done():
				ch <- itemOrErr{Err: ctx.Err()}
				return
			}
		}
	}()

	return ch
}

func (iamOS *IAMObjectStore) watch(ctx context.Context, sys *Sys) {
	// Refresh Sys and periodically purge expired temporary credentials.
	const cleanupInterval = time.Minute
	refreshTimer := time.NewTimer(sys.refreshInterval)
	cleanupTimer := time.NewTimer(cleanupInterval)
	defer refreshTimer.Stop()
	defer cleanupTimer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-refreshTimer.C:
			if err := iamOS.loadAll(ctx, sys); err != nil {
				sys.logger.LogIf(ctx, err)
			}
			refreshTimer.Reset(sys.refreshInterval)
		case <-cleanupTimer.C:
			if err := sys.PurgeExpiredTemp(ctx); err != nil && ctx.Err() == nil {
				sys.logger.LogIf(ctx, fmt.Errorf("iam periodic expired-temp cleanup: %w", err))
			}
			cleanupTimer.Reset(cleanupInterval)
		}
	}
}

// TryLock attempts to acquire the store write lock without blocking.
func (iamOS *IAMObjectStore) TryLock() bool { return iamOS.RWMutex.TryLock() }

// Lock acquires the underlying write lock.
func (iamOS *IAMObjectStore) Lock() { iamOS.RWMutex.Lock() }

// Unlock releases the underlying write lock.
func (iamOS *IAMObjectStore) Unlock() { iamOS.RWMutex.Unlock() }
