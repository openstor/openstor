/*
 * MinIO Cloud Storage, (C) 2018-2019 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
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
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"time"

	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"

	humanize "github.com/dustin/go-humanize"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

const (
	// IAM configuration directory.
	iamConfigPrefix = "config/iam"

	// IAM users directory.
	iamConfigUsersPrefix = iamConfigPrefix + "/users/"

	// IAM service accounts directory.
	iamConfigServiceAccountsPrefix = iamConfigPrefix + "/service-accounts/"

	// IAM groups directory.
	iamConfigGroupsPrefix = iamConfigPrefix + "/groups/"

	// IAM policies directory.
	iamConfigPoliciesPrefix = iamConfigPrefix + "/policies/"

	// IAM sts directory.
	iamConfigSTSPrefix = iamConfigPrefix + "/sts/"

	// IAM Policy DB prefixes.
	iamConfigPolicyDBPrefix                = iamConfigPrefix + "/policydb/"
	iamConfigPolicyDBUsersPrefix           = iamConfigPolicyDBPrefix + "users/"
	iamConfigPolicyDBSTSUsersPrefix        = iamConfigPolicyDBPrefix + "sts-users/"
	iamConfigPolicyDBServiceAccountsPrefix = iamConfigPolicyDBPrefix + "service-accounts/"
	iamConfigPolicyDBGroupsPrefix          = iamConfigPolicyDBPrefix + "groups/"

	// IAM identity file which captures identity credentials.
	iamIdentityFile = "identity.json"

	// IAM policy file which provides policies for each users.
	iamPolicyFile = "policy.json"

	// IAM group members file
	iamGroupMembersFile = "members.json"

	// IAM format file
	iamFormatFile = "format.json"

	iamFormatVersion1 = 1
)

const (
	StatusEnabled  = "enabled"
	StatusDisabled = "disabled"
)

type iamFormat struct {
	Version int `json:"version"`
}

func newIAMFormatVersion1() iamFormat {
	return iamFormat{Version: iamFormatVersion1}
}

func getIAMFormatFilePath() string {
	return iamConfigPrefix + types.SlashSeparator + iamFormatFile
}

func getUserIdentityPath(user string, userType UserType) string {
	var basePath string
	switch userType {
	case ServiceAccountUser:
		basePath = iamConfigServiceAccountsPrefix
	case STSUser:
		basePath = iamConfigSTSPrefix
	default:
		basePath = iamConfigUsersPrefix
	}
	return types.PathJoin(basePath, user, iamIdentityFile)
}

func getGroupInfoPath(group string) string {
	return types.PathJoin(iamConfigGroupsPrefix, group, iamGroupMembersFile)
}

func getPolicyDocPath(name string) string {
	return types.PathJoin(iamConfigPoliciesPrefix, name, iamPolicyFile)
}

// getMappedPolicyPath returns the persistent storage key for a user/group
// policy mapping.
func getMappedPolicyPath(name string, userType UserType, isGroup bool) string {
	if isGroup {
		return types.PathJoin(iamConfigPolicyDBGroupsPrefix, name+".json")
	}
	switch userType {
	case ServiceAccountUser:
		return types.PathJoin(iamConfigPolicyDBServiceAccountsPrefix, name+".json")
	case STSUser:
		return types.PathJoin(iamConfigPolicyDBSTSUsersPrefix, name+".json")
	default:
		return types.PathJoin(iamConfigPolicyDBUsersPrefix, name+".json")
	}
}

// GroupInfo contains info about a group
type GroupInfo struct {
	Version int      `json:"version"`
	Status  string   `json:"status"`
	Members []string `json:"members"`
}

func NewGroupInfo(members []string) GroupInfo {
	return GroupInfo{Version: 1, Status: StatusEnabled, Members: members}
}

// MappedPolicy represents a policy name mapped to a user or group
type MappedPolicy struct {
	Version  int    `json:"version"`
	Policies string `json:"policy"`
	// SessionGeneration is set on temporary STS mapped policies so delayed
	// compensation/cleanup only deletes the generation that created them.
	SessionGeneration string `json:"sessionGeneration,omitempty"`
}

// converts a mapped policy into a slice of distinct policies
func (mp MappedPolicy) toSlice() []string {
	var policies []string
	for _, policy := range strings.Split(mp.Policies, ",") {
		policy = strings.TrimSpace(policy)
		if policy == "" {
			continue
		}
		policies = append(policies, policy)
	}
	return policies
}

func (mp MappedPolicy) policySet() set.StringSet {
	var policies []string
	for _, policy := range strings.Split(mp.Policies, ",") {
		policy = strings.TrimSpace(policy)
		if policy == "" {
			continue
		}
		policies = append(policies, policy)
	}
	return set.CreateStringSet(policies...)
}

func NewMappedPolicy(policy string) MappedPolicy {
	return MappedPolicy{Version: 1, Policies: policy}
}

// Sys - config system.
type Sys struct {
	sync.Mutex

	// map of policy names to policy definitions
	iamPolicyDocsMap map[string]iampolicy.Policy
	// map of usernames to credentials
	iamUsersMap map[string]UserIdentity
	// Protected by store lock; invalidates in-flight native identity proofs.
	nativeIdentityEpoch uint64
	// map of group names to group info
	iamGroupsMap map[string]GroupInfo
	// map of user names to groups they are a member of
	iamUserGroupMemberships map[string]set.StringSet
	// map of usernames/temporary access keys to policy names
	iamUserPolicyMap map[string]MappedPolicy
	// map of group names to policy names
	iamGroupPolicyMap map[string]MappedPolicy

	// Persistence layer for IAM subsystem
	store IAMStorageAPI

	// configLoaded will be closed and remain so after first load.
	configLoaded chan struct{}

	rootCreds            auth.Credentials
	rootEpoch            string
	revision             uint64
	maxSessionsPerParent int
	objectLayer          types.ObjectLayer
	encryptConfig        bool
	oidcMu               sync.RWMutex
	oidcConfig           openid.Config
	oidcTransport        *http.Transport
	logger               *logger.Runtime
	ctx                  context.Context
	isDistErasure        bool
	retriableError       func(error) bool
	refreshInterval      time.Duration
	peerRefresh          func(context.Context)
	acquireInitLock      func(context.Context, types.ObjectLayer) error
	providers            *oidcProviderRegistry
	logoutMu             sync.Mutex
	logoutReplay         map[string]time.Time
	// logoutPending holds in-progress back-channel jti reservations so a
	// concurrent identical logout cannot pass the check-then-set replay
	// sequence twice. A reservation is committed to logoutReplay only after the
	// peer invalidation succeeds, otherwise it is released for retry.
	logoutPending map[string]struct{}
	// logoutTargets retains back-channel target generations per jti across partial
	// failures so a retry still notifies peers about sessions already purged locally.
	logoutTargets map[string]logoutTargetSet
	// deniedTemp is a denied-generation tombstone cache keyed by
	// accessKey+"\x00"+SessionGeneration. When a durable delete of a revoked
	// temporary credential fails, the tombstone prevents a lazy reload from
	// resurrecting it. Access is guarded by the store lock.
	deniedTemp map[string]time.Time
}

type logoutTargetSet struct {
	sessions  []RevokedSession
	expiresAt time.Time
}

// UserType represents a user type inside OpenStor server
type UserType int

const (
	RegularUser UserType = iota
	STSUser
	ServiceAccountUser
)

// key options
type options struct {
	ttl int64 //expiry in seconds
}

// IAMStorageAPI defines an interface for the IAM persistence layer
type IAMStorageAPI interface {
	lock()
	unlock()

	rlock()
	runlock()

	loadPolicyDoc(ctx context.Context, policy string, m map[string]iampolicy.Policy) error
	loadPolicyDocs(ctx context.Context, m map[string]iampolicy.Policy) error

	loadUser(ctx context.Context, user string, userType UserType, m map[string]UserIdentity) error
	loadUsers(ctx context.Context, userType UserType, m map[string]UserIdentity) error

	loadGroup(ctx context.Context, group string, m map[string]GroupInfo) error
	loadGroups(ctx context.Context, m map[string]GroupInfo) error

	loadMappedPolicy(ctx context.Context, name string, userType UserType, isGroup bool, m map[string]MappedPolicy) error
	loadMappedPolicies(ctx context.Context, userType UserType, isGroup bool, m map[string]MappedPolicy) error

	loadAll(context.Context, *Sys) error

	saveIAMConfig(ctx context.Context, item interface{}, path string, opts ...options) error
	loadIAMConfig(ctx context.Context, item interface{}, path string) error
	deleteIAMConfig(ctx context.Context, path string) error

	savePolicyDoc(ctx context.Context, policyName string, p iampolicy.Policy) error
	saveMappedPolicy(ctx context.Context, name string, userType UserType, isGroup bool, mp MappedPolicy, opts ...options) error
	saveUserIdentity(ctx context.Context, name string, userType UserType, u UserIdentity, opts ...options) error
	saveGroupInfo(ctx context.Context, group string, gi GroupInfo) error

	deletePolicyDoc(ctx context.Context, policyName string) error
	deleteMappedPolicy(ctx context.Context, name string, userType UserType, isGroup bool) error
	deleteUserIdentity(ctx context.Context, name string, userType UserType) error
	deleteGroupInfo(ctx context.Context, name string) error

	watch(context.Context, *Sys)
}

// LoadGroup - loads a specific group from storage, and updates the
// memberships cache. If the specified group does not exist in
// storage, it is removed from in-memory maps as well - this
// simplifies the implementation for group removal. This is called
// only via IAM notifications.
func (sys *Sys) LoadGroup(_ types.ObjectLayer, group string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	err := sys.store.loadGroup(context.Background(), group, sys.iamGroupsMap)
	if err != nil && err != types.ErrNoSuchGroup {
		return err
	}

	if err == types.ErrNoSuchGroup {
		// group does not exist - so remove from memory.
		sys.removeGroupFromMembershipsMap(group)
		delete(sys.iamGroupsMap, group)
		delete(sys.iamGroupPolicyMap, group)
		return nil
	}

	gi := sys.iamGroupsMap[group]

	// Updating the group memberships cache happens in two steps:
	//
	// 1. Remove the group from each user's list of memberships.
	// 2. Add the group to each member's list of memberships.
	//
	// This ensures that regardless of members being added or
	// removed, the cache stays current.
	sys.removeGroupFromMembershipsMap(group)
	sys.updateGroupMembershipsMap(group, &gi)
	return nil
}

// LoadPolicy reloads a canned policy from backend storage.
func (sys *Sys) LoadPolicy(_ types.ObjectLayer, policyName string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	return sys.store.loadPolicyDoc(context.Background(), policyName, sys.iamPolicyDocsMap)
}

// LoadPolicyMapping - loads the mapped policy for a user or group
// from storage into server memory.
func (sys *Sys) LoadPolicyMapping(_ types.ObjectLayer, userOrGroup string, isGroup bool) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	var err error
	if isGroup {
		err = sys.store.loadMappedPolicy(context.Background(), userOrGroup, RegularUser, isGroup, sys.iamGroupPolicyMap)
	} else {
		err = sys.store.loadMappedPolicy(context.Background(), userOrGroup, RegularUser, isGroup, sys.iamUserPolicyMap)
	}

	// Ignore policy not mapped error
	if err != nil && err != types.ErrNoSuchPolicy {
		return err
	}

	return nil
}

// LoadUser reloads a user from backend storage.
func (sys *Sys) LoadUser(_ types.ObjectLayer, accessKey string, userType UserType) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	err := sys.store.loadUser(context.Background(), accessKey, userType, sys.iamUsersMap)
	if err != nil {
		return err
	}
	err = sys.store.loadMappedPolicy(context.Background(), accessKey, userType, false, sys.iamUserPolicyMap)
	// Ignore policy not mapped error
	if err != nil && err != types.ErrNoSuchPolicy {
		return err
	}

	return nil
}

// LoadServiceAccount reloads a service account from backend storage.
func (sys *Sys) LoadServiceAccount(accessKey string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	err := sys.store.loadUser(context.Background(), accessKey, ServiceAccountUser, sys.iamUsersMap)
	if err != nil {
		return err
	}

	return nil
}

// InitStore initializes IAM stores
func (sys *Sys) InitStore(objAPI types.ObjectLayer) {
	sys.Lock()
	sys.store = newIAMObjectStore(objAPI, sys.rootCreds, sys.encryptConfig)
	sys.Unlock()
	// NewSys ran SetOIDCConfig before the durable store was attached; reconcile
	// the current OIDC profile against persisted provider state now so rotated
	// ProviderRevisions are preserved on restart.
	if sys.providers != nil {
		sys.oidcMu.RLock()
		cfg := sys.oidcConfig
		sys.oidcMu.RUnlock()
		if err := sys.SetOIDCConfig(cfg); err != nil {
			sys.logger.LogIf(sys.ctx, err)
		}
	}
}

// Reload loads IAM state from the configured store.
func (sys *Sys) Reload(ctx context.Context) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	return sys.Load(ctx, sys.store)
}

// Initialized check if IAM is initialized
func (sys *Sys) Initialized() bool {
	if sys == nil {
		return false
	}
	sys.Lock()
	defer sys.Unlock()
	return sys.store != nil
}

// Load - loads all credentials with revision-checked generation merge.
func (sys *Sys) Load(ctx context.Context, store IAMStorageAPI) error {
	for attempt := 0; attempt < 3; attempt++ {
		iamUsersMap := make(map[string]UserIdentity)
		iamGroupsMap := make(map[string]GroupInfo)
		iamUserPolicyMap := make(map[string]MappedPolicy)
		iamGroupPolicyMap := make(map[string]MappedPolicy)
		iamPolicyDocsMap := make(map[string]iampolicy.Policy)

		startRev := sys.Revision()
		if err := store.loadPolicyDocs(ctx, iamPolicyDocsMap); err != nil {
			return err
		}
		setDefaultCannedPolicies(iamPolicyDocsMap)
		if err := store.loadUsers(ctx, RegularUser, iamUsersMap); err != nil {
			return err
		}
		if err := store.loadGroups(ctx, iamGroupsMap); err != nil {
			return err
		}
		if err := store.loadMappedPolicies(ctx, RegularUser, false, iamUserPolicyMap); err != nil {
			return err
		}
		if err := store.loadMappedPolicies(ctx, RegularUser, true, iamGroupPolicyMap); err != nil {
			return err
		}
		if err := store.loadUsers(ctx, ServiceAccountUser, iamUsersMap); err != nil {
			return err
		}
		if err := store.loadUsers(ctx, STSUser, iamUsersMap); err != nil {
			return err
		}
		if err := store.loadMappedPolicies(ctx, STSUser, false, iamUserPolicyMap); err != nil {
			return err
		}
		if sys.Revision() != startRev {
			continue
		}

		store.lock()
		if sys.revision != startRev {
			store.unlock()
			continue
		}
		if _, err := sys.ensureRootEpochLocked(ctx); err != nil {
			store.unlock()
			return err
		}
		for k, v := range iamPolicyDocsMap {
			sys.iamPolicyDocsMap[k] = v
		}
		// Remove temporary generations absent from the authoritative snapshot;
		// a stable revision guarantees this is not an intervening revocation.
		for k, existing := range sys.iamUsersMap {
			if existing.IsTemp() {
				if _, ok := iamUsersMap[k]; !ok {
					delete(sys.iamUsersMap, k)
					delete(sys.iamUserPolicyMap, k)
				}
			}
		}
		for k, v := range iamUsersMap {
			sys.iamUsersMap[k] = v
		}
		for k, v := range iamUserPolicyMap {
			sys.iamUserPolicyMap[k] = v
		}
		// purge any expired entries which became expired now.
		now := types.UTCNow()
		var expiredEntries []string
		for k, v := range sys.iamUsersMap {
			if v.IsTemp() && (v.Credentials.Expiration.IsZero() || !v.Credentials.Expiration.After(now)) {
				delete(sys.iamUsersMap, k)
				delete(sys.iamUserPolicyMap, k)
				expiredEntries = append(expiredEntries, k)
			}
		}
		for _, v := range sys.iamUsersMap {
			if v.IsServiceAccount() {
				for _, accessKey := range expiredEntries {
					if v.Credentials.ParentUser == accessKey {
						_ = store.deleteUserIdentity(ctx, v.Credentials.AccessKey, ServiceAccountUser)
						delete(sys.iamUsersMap, v.Credentials.AccessKey)
					}
				}
			}
		}
		for k, v := range iamGroupPolicyMap {
			sys.iamGroupPolicyMap[k] = v
		}
		for k, v := range iamGroupsMap {
			sys.iamGroupsMap[k] = v
		}
		sys.buildUserGroupMemberships()
		select {
		case <-sys.configLoaded:
		default:
			close(sys.configLoaded)
		}
		store.unlock()
		return nil
	}
	return errors.New("iam: concurrent mutation during snapshot load")
}

// Init - initializes config system by reading entries from config/iam
func (sys *Sys) Init(ctx context.Context, objAPI types.ObjectLayer) {
	// Initialize IAM store
	sys.InitStore(objAPI)

	retryCtx, cancel := context.WithCancel(ctx)

	// Indicate to our routine to exit cleanly upon return.
	defer cancel()

	// Hold the initialization lock for migration only.
	if sys.acquireInitLock != nil {
		if err := sys.acquireInitLock(retryCtx, objAPI); err != nil {
			return
		}
	}

	r := rand.New(rand.NewSource(time.Now().UnixNano()))

	for {
		err := sys.store.loadAll(ctx, sys)
		if err == nil && sys.providers != nil {
			// Reconcile OIDC provider state from durable store inside the retriable
			// startup loop so transient storage errors before peers are ready cannot
			// leave an un-reconciled pre-store provider profile active.
			sys.oidcMu.RLock()
			oidcCfg := sys.oidcConfig
			sys.oidcMu.RUnlock()
			err = sys.providers.setConfig(retryCtx, oidcCfg, types.UTCNow())
		}
		if err != nil {
			if sys.retriableError != nil && sys.retriableError(err) {
				sys.logger.Info("Waiting for all OpenStor IAM sub-system to be initialized.. possible cause (%v)", err)
				wait := time.Duration(r.Float64()*float64(5*time.Second)) + time.Second
				select {
				case <-retryCtx.Done():
					return
				case <-time.After(wait):
				}
				continue
			}
			if err != nil {
				sys.logger.LogIf(ctx, fmt.Errorf("Unable to initialize IAM sub-system, some users may not be available %w", err))
			}
		}
		break
	}

	// Invalidate the old cred always, even upon error to avoid any leakage.
	go sys.store.watch(ctx, sys)

	sys.logger.Info("IAM initialization complete")
}

// DeletePolicy deletes a canned policy from backend storage.
func (sys *Sys) DeletePolicy(policyName string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	if policyName == "" {
		return types.ErrInvalidArgument
	}

	sys.store.lock()
	defer sys.store.unlock()

	err := sys.store.deletePolicyDoc(context.Background(), policyName)
	if err == types.ErrNoSuchPolicy {
		// Ignore error if policy is already deleted.
		err = nil
	}

	delete(sys.iamPolicyDocsMap, policyName)

	// Delete user-policy mappings that will no longer apply
	for u, mp := range sys.iamUserPolicyMap {
		pset := mp.policySet()
		if pset.Contains(policyName) {
			cr, ok := sys.iamUsersMap[u]
			if !ok {
				// This case can happen when an temporary account
				// is deleted or expired, removed it from userPolicyMap.
				delete(sys.iamUserPolicyMap, u)
				continue
			}
			pset.Remove(policyName)
			// User is from STS if the cred are temporary
			if cr.IsTemp() {
				sys.policyDBSet(u, strings.Join(pset.ToSlice(), ","), STSUser, false)
			} else {
				sys.policyDBSet(u, strings.Join(pset.ToSlice(), ","), RegularUser, false)
			}
		}
	}

	// Delete group-policy mappings that will no longer apply
	for g, mp := range sys.iamGroupPolicyMap {
		pset := mp.policySet()
		if pset.Contains(policyName) {
			pset.Remove(policyName)
			sys.policyDBSet(g, strings.Join(pset.ToSlice(), ","), RegularUser, true)
		}
	}

	return err
}

// InfoPolicy - expands the canned policy into its JSON structure.
func (sys *Sys) InfoPolicy(policyName string) (iampolicy.Policy, error) {
	if !sys.Initialized() {
		return iampolicy.Policy{}, types.ErrServerNotInitialized
	}

	sys.store.rlock()
	defer sys.store.runlock()

	v, ok := sys.iamPolicyDocsMap[policyName]
	if !ok {
		return iampolicy.Policy{}, types.ErrNoSuchPolicy
	}

	return v, nil
}

// ListPolicies - lists all canned policies.
func (sys *Sys) ListPolicies() (map[string]iampolicy.Policy, error) {
	if !sys.Initialized() {
		return nil, types.ErrServerNotInitialized
	}

	<-sys.configLoaded

	sys.store.rlock()
	defer sys.store.runlock()

	policyDocsMap := make(map[string]iampolicy.Policy, len(sys.iamPolicyDocsMap))
	for k, v := range sys.iamPolicyDocsMap {
		policyDocsMap[k] = v
	}

	return policyDocsMap, nil
}

// SetPolicy - sets a new name policy.
func (sys *Sys) SetPolicy(policyName string, p iampolicy.Policy) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	if p.IsEmpty() || policyName == "" {
		return types.ErrInvalidArgument
	}

	sys.store.lock()
	defer sys.store.unlock()

	if err := sys.store.savePolicyDoc(context.Background(), policyName, p); err != nil {
		return err
	}

	sys.iamPolicyDocsMap[policyName] = p
	return nil
}

// DeleteUser - delete user (only for long-term users not STS users).
func (sys *Sys) DeleteUser(accessKey string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	userInfo, getErr := sys.GetUserInfo(accessKey)
	if getErr != nil {
		return getErr
	}
	for _, group := range userInfo.MemberOf {
		if removeErr := sys.RemoveUsersFromGroup(group, []string{accessKey}); removeErr != nil {
			return removeErr
		}
	}
	// Revoke every temporary generation under this parent before deleting the
	// parent record, rotating its epoch so a recreated identity cannot revive
	// old children. Propagate the parent-lock and deletion errors instead of
	// discarding them and retrying the delete outside the lock.
	return sys.withParentLock(context.Background(), "iam:"+accessKey, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		var accessKeys []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == accessKey {
				accessKeys = append(accessKeys, k)
			} else if id.IsServiceAccount() && id.Credentials.ParentUser == accessKey {
				if err := sys.store.deleteUserIdentity(lockCtx, k, ServiceAccountUser); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
					return err
				}
				delete(sys.iamUsersMap, k)
				sys.nativeIdentityEpoch++
			}
		}
		for _, k := range accessKeys {
			if _, err := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); err != nil {
				sys.logger.LogIf(sys.ctx, err)
			}
		}
		_ = sys.store.deleteMappedPolicy(lockCtx, accessKey, RegularUser, false)
		err := sys.store.deleteUserIdentity(lockCtx, accessKey, RegularUser)
		if errors.Is(err, types.ErrNoSuchUser) {
			err = nil
		}
		delete(sys.iamUsersMap, accessKey)
		delete(sys.iamUserPolicyMap, accessKey)
		if err == nil {
			sys.nativeIdentityEpoch++
			sys.bumpRevisionLocked()
		}
		return err
	})
}

// CurrentPolicies - returns comma separated policy string, from
// an input policy after validating if there are any current
// policies which exist on OpenStor corresponding to the input.
func (sys *Sys) CurrentPolicies(policyName string) string {
	if !sys.Initialized() {
		return ""
	}

	sys.store.rlock()
	defer sys.store.runlock()

	var policies []string
	mp := NewMappedPolicy(policyName)
	for _, policy := range mp.toSlice() {
		_, found := sys.iamPolicyDocsMap[policy]
		if found {
			policies = append(policies, policy)
		}
	}
	return strings.Join(policies, ",")
}

// ParentProof carries the authenticated parent's proof-of-knowledge captured at
// authentication time. Issuance re-verifies it under the parent lock so that a
// request authenticated with a since-rotated secret (root/native) or a
// superseded provider revision (OIDC) cannot mint a fresh child.
type ParentProof struct {
	SecretKey        string
	ProviderRevision string
}

// SetTempUser persists one temporary credential generation. It validates the
// expiry, parent generation, active-session cap and compensates a policy-only
// write on failure.
func (sys *Sys) SetTempUser(accessKey string, cred auth.Credentials, policyName string, proof ParentProof) error {
	_, err := sys.SetTempUserWithCredentials(accessKey, cred, policyName, proof)
	return err
}

// SetTempUserWithCredentials persists one generation and returns the stored
// credentials with any generated versioned metadata re-signed into the token.
func (sys *Sys) SetTempUserWithCredentials(accessKey string, cred auth.Credentials, policyName string, proof ParentProof) (auth.Credentials, error) {
	if !sys.Initialized() {
		return auth.Credentials{}, types.ErrServerNotInitialized
	}
	now := types.UTCNow()
	if accessKey == "" || cred.AccessKey != accessKey || !cred.IsTemp() ||
		cred.Expiration.IsZero() || cred.Expiration.Equal(time.Unix(0, 0).UTC()) ||
		!cred.Expiration.After(now) || cred.ParentUser == "" {
		return auth.Credentials{}, ErrInvalidTempCredential
	}
	var m map[string]interface{}
	claims, err := serverauth.ExtractClaims(cred.SessionToken, sys.rootCreds.SecretKey)
	if err != nil {
		return auth.Credentials{}, ErrInvalidTempCredential
	}
	m = claims.Map()
	// Always generate a fresh session generation at issuance; never trust an
	// external assertion's sessionGeneration claim for internal lifecycle state.
	generation, err := newSessionGeneration()
	if err != nil {
		return auth.Credentials{}, err
	}
	parentKind := ParentKind(stringClaim(m, ClaimParentKind))
	providerID := stringClaim(m, ClaimProviderID)
	providerRevision := stringClaim(m, ClaimProviderRevision)
	sid := stringClaim(m, ClaimSID)
	if parentKind == "" {
		switch {
		case isRootParent(cred.ParentUser, sys.rootCreds.AccessKey):
			parentKind = ParentKindRoot
		case providerID != "":
			parentKind = ParentKindOIDC
		default:
			parentKind = ParentKindIAM
		}
	}
	scope := "iam:" + cred.ParentUser
	switch parentKind {
	case ParentKindRoot:
		scope = "root"
	case ParentKindOIDC:
		scope = "oidc:" + providerID + ":" + cred.ParentUser
	}
	// IssuedAt is always set at issuance time; an external issuedAt claim cannot
	// defeat the back-channel logout iat predicate.
	issuedAt := now
	var policyNameSet string
	if policyName != "" {
		mp := NewMappedPolicy(policyName)
		combined := sys.GetCombinedPolicy(mp.toSlice()...)
		if combined.IsEmpty() {
			return auth.Credentials{}, fmt.Errorf("specified policy %s, not found %w", policyName, types.ErrNoSuchPolicy)
		}
		policyNameSet = policyName
	}
	var stored UserIdentity
	err = sys.withParentLock(context.Background(), scope, func(lockCtx context.Context) error {
		// In distributed mode load durable STS records under the parent lock but
		// BEFORE taking the global store lock so storage listing latency never
		// blocks concurrent GetUser authentications.
		var durableSTS map[string]UserIdentity
		if sys.isDistErasure {
			durableSTS = make(map[string]UserIdentity)
			if err := sys.store.loadUsers(lockCtx, STSUser, durableSTS); err != nil {
				return err
			}
		}
		sys.store.lock()
		defer sys.store.unlock()
		sys.purgeExpiredTempLocked(lockCtx, now)
		var parentEpoch string
		switch parentKind {
		case ParentKindRoot:
			// Re-verify the root secret captured at authentication time under the
			// parent lock, so a request signed with a rotated-out root secret
			// cannot mint a fresh child.
			if subtle.ConstantTimeCompare([]byte(sys.rootCreds.SecretKey), []byte(proof.SecretKey)) != 1 {
				return ErrInvalidTempCredential
			}
			epoch, rootErr := sys.ensureRootEpochLocked(lockCtx)
			if rootErr != nil {
				return rootErr
			}
			parentEpoch = epoch
		case ParentKindIAM:
			parent, ok := sys.iamUsersMap[cred.ParentUser]
			if !ok {
				var loaded = make(map[string]UserIdentity)
				if loadErr := sys.store.loadUser(lockCtx, cred.ParentUser, RegularUser, loaded); loadErr == nil {
					if p, exists := loaded[cred.ParentUser]; exists {
						sys.iamUsersMap[cred.ParentUser] = p
						parent, ok = p, true
					}
				}
			}
			if !ok || !parent.IsValid() || !parent.Credentials.IsValid() || parent.IsTemp() || parent.IsServiceAccount() || parent.CredentialKind != CredentialKindLongTerm {
				return types.ErrNoSuchUser
			}
			// Re-verify the parent secret captured at authentication time under
			// the parent lock, rejecting issuance when the secret was rotated.
			if subtle.ConstantTimeCompare([]byte(parent.Credentials.SecretKey), []byte(proof.SecretKey)) != 1 {
				return ErrInvalidTempCredential
			}
			parentEpoch = parent.ParentEpoch
			if parentEpoch == "" {
				return ErrInvalidIdentity
			}
		case ParentKindOIDC:
			if sys.providers == nil {
				return ErrInvalidIdentity
			}
			profile, provErr := sys.providers.issuanceProfile(providerID)
			if provErr != nil {
				return provErr
			}
			// Reject issuance when the provider revision validated at
			// authentication time has since been rotated or superseded.
			if proof.ProviderRevision == "" || profile.Revision != proof.ProviderRevision {
				return ErrInvalidTempCredential
			}
			providerRevision = profile.Revision
		default:
			return ErrInvalidIdentity
		}
		maxSessions := sys.maxSessionsPerParent
		if maxSessions <= 0 {
			maxSessions = 64
		}
		count, countErr := sys.countActiveChildrenAuthoritativeLocked(lockCtx, cred.ParentUser, parentKind, durableSTS)
		if countErr != nil {
			// Fail closed: never admit a session when the authoritative count
			// could not be established.
			return countErr
		}
		if count >= maxSessions {
			return ErrSessionLimitExceeded
		}
		u := UserIdentity{
			Version: 1, Credentials: cred, CredentialKind: CredentialKindTemp,
			ParentKind: parentKind, ParentEpoch: parentEpoch, SessionGeneration: generation,
			ProviderID: providerID, ProviderRevision: providerRevision, SID: sid, IssuedAt: issuedAt,
		}
		if !u.validShape(STSUser) {
			return ErrInvalidIdentity
		}
		m[ClaimSessionGeneration] = generation
		m[ClaimParentKind] = string(parentKind)
		if parentEpoch != "" {
			m[ClaimParentEpoch] = parentEpoch
		} else {
			delete(m, ClaimParentEpoch)
		}
		if providerID != "" {
			m[ClaimProviderID] = providerID
			m[ClaimProviderRevision] = providerRevision
		} else {
			delete(m, ClaimProviderID)
			delete(m, ClaimProviderRevision)
		}
		if sid != "" {
			m[ClaimSID] = sid
		} else {
			delete(m, ClaimSID)
		}
		m[ClaimIssuedAt] = issuedAt.UTC().Format(time.RFC3339)
		token, signErr := serverauth.JWTSignWithAccessKey(accessKey, m, sys.rootCreds.SecretKey)
		if signErr != nil {
			return signErr
		}
		if token != u.Credentials.SessionToken {
			u.Credentials.SessionToken = token
		}
		ttl := int64(cred.Expiration.Sub(types.UTCNow()).Seconds())
		if ttl <= 0 {
			ttl = 1
		}
		savedPolicy := false
		if policyNameSet != "" {
			mp := NewMappedPolicy(policyNameSet)
			mp.SessionGeneration = generation
			if saveErr := sys.store.saveMappedPolicy(lockCtx, accessKey, STSUser, false, mp, options{ttl: ttl}); saveErr != nil {
				return saveErr
			}
			savedPolicy = true
			sys.iamUserPolicyMap[accessKey] = mp
		}
		if saveErr := sys.store.saveUserIdentity(lockCtx, accessKey, STSUser, u, options{ttl: ttl}); saveErr != nil {
			if savedPolicy {
				// Generation-checked compensation: never delete a successor's policy.
				if delErr := sys.deleteMappedPolicyGenerationLocked(lockCtx, accessKey, generation); delErr != nil && !errors.Is(delErr, types.ErrNoSuchPolicy) {
					return errors.Join(saveErr, delErr)
				}
			}
			return saveErr
		}
		sys.iamUsersMap[accessKey] = u
		stored = u
		sys.bumpRevisionLocked()
		sys.revalidateIssuedLocked(lockCtx, accessKey)
		return nil
	})
	if err != nil {
		return auth.Credentials{}, err
	}
	if stored.Credentials.AccessKey == "" {
		return auth.Credentials{}, ErrInvalidIdentity
	}
	return stored.Credentials, nil
}

// revalidateIssuedLocked re-checks the authoritative parent after persistence;
// on mismatch the just-issued generation is removed fail closed.
func (sys *Sys) revalidateIssuedLocked(ctx context.Context, accessKey string) {
	id, ok := sys.iamUsersMap[accessKey]
	if !ok || !id.IsTemp() {
		return
	}
	valid := true
	switch id.ParentKind {
	case ParentKindRoot:
		valid = id.ParentEpoch == sys.rootEpoch
	case ParentKindIAM:
		parent, exists := sys.iamUsersMap[id.Credentials.ParentUser]
		valid = exists && parent.Credentials.IsValid() && !parent.IsTemp() && !parent.IsServiceAccount() && parent.ParentEpoch == id.ParentEpoch
	case ParentKindOIDC:
		valid = sys.providers != nil && sys.providers.currentRevision(id.ProviderID) == id.ProviderRevision
	}
	if !valid {
		_, _ = sys.purgeTempExactLocked(ctx, accessKey, id.SessionGeneration)
	}
}

// ListUsers - list all users.
func (sys *Sys) ListUsers() (map[string]admin.UserInfo, error) {
	if !sys.Initialized() {
		return nil, types.ErrServerNotInitialized
	}

	<-sys.configLoaded

	sys.store.rlock()
	defer sys.store.runlock()

	var users = make(map[string]admin.UserInfo)

	for k, v := range sys.iamUsersMap {
		if !v.IsTemp() && !v.IsServiceAccount() {
			users[k] = admin.UserInfo{
				PolicyName: sys.iamUserPolicyMap[k].Policies,
				Status: func() admin.AccountStatus {
					if v.IsValid() {
						return admin.AccountEnabled
					}
					return admin.AccountDisabled
				}(),
			}
		}
	}

	return users, nil
}

// IsTempUser - returns if given key is a temporary user.
func (sys *Sys) IsTempUser(name string) (bool, string, error) {
	if !sys.Initialized() {
		return false, "", types.ErrServerNotInitialized
	}

	sys.store.rlock()
	defer sys.store.runlock()

	cred, found := sys.iamUsersMap[name]
	if !found {
		return false, "", types.ErrNoSuchUser
	}

	if cred.IsTemp() {
		return true, cred.Credentials.ParentUser, nil
	}

	return false, "", nil
}

// IsServiceAccount - returns if given key is a service account
func (sys *Sys) IsServiceAccount(name string) (bool, string, error) {
	if !sys.Initialized() {
		return false, "", types.ErrServerNotInitialized
	}

	sys.store.rlock()
	defer sys.store.runlock()

	cred, found := sys.iamUsersMap[name]
	if !found {
		return false, "", types.ErrNoSuchUser
	}

	if cred.IsServiceAccount() {
		return true, cred.Credentials.ParentUser, nil
	}

	return false, "", nil
}

// GetUserInfo - get info on a user.
func (sys *Sys) GetUserInfo(name string) (u admin.UserInfo, err error) {
	if !sys.Initialized() {
		return u, types.ErrServerNotInitialized
	}

	select {
	case <-sys.configLoaded:
	default:
		sys.loadUserFromStore(name)
	}

	sys.store.rlock()
	defer sys.store.runlock()

	cred, found := sys.iamUsersMap[name]
	if !found {
		return u, types.ErrNoSuchUser
	}

	if cred.IsTemp() || cred.IsServiceAccount() {
		return u, types.ErrIAMActionNotAllowed
	}

	return admin.UserInfo{
		PolicyName: sys.iamUserPolicyMap[name].Policies,
		Status: func() admin.AccountStatus {
			if cred.IsValid() {
				return admin.AccountEnabled
			}
			return admin.AccountDisabled
		}(),
		MemberOf: sys.iamUserGroupMemberships[name].ToSlice(),
	}, nil

}

// loadDurableRegularUserLocked reads a regular user identity directly from the
// durable store (without taking the in-memory store mutex) for read-modify-write
// under the parent lock, avoiding stale-cache overwrites across nodes.
func (sys *Sys) loadDurableRegularUserLocked(ctx context.Context, accessKey string) (UserIdentity, error) {
	// When an object-backed durable store is attached (production always uses
	// IAMObjectStore backed by objAPI), reload from durable storage under the
	// parent lock. Pure in-memory test stores without an ObjectLayer keep their
	// map-only semantics and never dereference partial mock storage interfaces.
	if sys.lockObjectLayer() != nil {
		loaded := make(map[string]UserIdentity)
		if err := sys.store.loadUser(ctx, accessKey, RegularUser, loaded); err != nil {
			return UserIdentity{}, err
		}
		u, ok := loaded[accessKey]
		if !ok {
			return UserIdentity{}, types.ErrNoSuchUser
		}
		return u, nil
	}
	if u, ok := sys.iamUsersMap[accessKey]; ok {
		return u, nil
	}
	return UserIdentity{}, types.ErrNoSuchUser
}

// SetUserStatus - sets current user status, supports disabled or enabled.
func (sys *Sys) SetUserStatus(accessKey string, status admin.AccountStatus) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if status != admin.AccountEnabled && status != admin.AccountDisabled {
		return types.ErrInvalidArgument
	}
	return sys.withParentLock(context.Background(), "iam:"+accessKey, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		existing, err := sys.loadDurableRegularUserLocked(lockCtx, accessKey)
		if err != nil {
			return err
		}
		if existing.IsTemp() || existing.IsServiceAccount() {
			return types.ErrIAMActionNotAllowed
		}
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		uinfo := UserIdentity{
			Version:        1,
			CredentialKind: CredentialKindLongTerm,
			ParentEpoch:    epoch,
			Credentials: auth.Credentials{
				AccessKey: accessKey,
				Groups:    existing.Credentials.Groups,
				SecretKey: existing.Credentials.SecretKey,
				Status: func() string {
					if status == admin.AccountEnabled {
						return auth.AccountOn
					}
					return auth.AccountOff
				}(),
			},
		}
		if err := sys.store.saveUserIdentity(lockCtx, accessKey, RegularUser, uinfo); err != nil {
			return err
		}
		sys.iamUsersMap[accessKey] = uinfo
		var children []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == accessKey {
				children = append(children, k)
			}
		}
		for _, k := range children {
			if _, err := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); err != nil {
				sys.logger.LogIf(sys.ctx, err)
			}
		}
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		return nil
	})
}

// validateSubPolicyEscalation enforces that every Allow rule in subPolicy is
// itself permitted by the caller's effective policies. This is the upstream
// fix for the service-account sub-policy privilege-escalation issue tracked
// in MinIO RELEASE.2025-10-15: without this check a credential that is itself
// scoped down (e.g. an STS or service-account session) could mint a new
// service account whose sub-policy grants strictly more capabilities than the
// caller currently has, escalating to the parent's full privileges.
//
// The check expands each Allow statement into its (action, resource) tuples
// and asks Sys.IsAllowed - which already correctly walks Deny statements,
// caller-side session policies and group/user policy bindings - whether the
// caller has that exact (action, resource) tuple. Conditions on the caller
// side are honored via callerArgs.Conditions; conditions on the sub-policy
// side are intentionally ignored because they only narrow the SA further.
//
// Only Allow statements are inspected: a sub-policy that only adds Deny rules
// can never widen the caller's privileges and is harmless. Statements with
// admin actions are checked with an empty bucket/object (admin actions ignore
// resource matching), all other actions are checked against every concrete
// or wildcard resource declared in the statement.
func (sys *Sys) ValidateSubPolicyEscalation(callerArgs authz.Args, subPolicy *iampolicy.Policy) error {
	return validateSubPolicyEscalationWith(callerArgs, subPolicy, sys.IsAllowed)
}

// validateSubPolicyEscalationWith is the testable core of
// validateSubPolicyEscalation: it accepts the IsAllowed predicate as a
// dependency so unit tests can drive it without standing up a real Sys.
func validateSubPolicyEscalationWith(callerArgs authz.Args, subPolicy *iampolicy.Policy, isAllowed func(authz.Args) bool) error {
	if subPolicy == nil {
		return nil
	}
	for _, st := range subPolicy.Statements {
		if st.Effect != iampolicy.Allow {
			continue
		}
		if len(st.Resources) == 0 {
			// Admin statements: resource match is short-circuited
			// inside Statement.IsAllowed, so a single resource-less
			// probe per admin action is sufficient.
			for action := range st.Actions {
				probe := callerArgs
				probe.Action = action
				probe.BucketName = ""
				probe.ObjectName = ""
				probe.DenyOnly = false
				if !isAllowed(probe) {
					return fmt.Errorf("session policy grants %q which the caller is not allowed to delegate", action)
				}
			}
			continue
		}
		for action := range st.Actions {
			for r := range st.Resources {
				probe := callerArgs
				probe.Action = action
				probe.BucketName = r.BucketName
				if r.BucketName == "" || r.Pattern == r.BucketName {
					probe.ObjectName = ""
				} else {
					probe.ObjectName = strings.TrimPrefix(r.Pattern, r.BucketName+"/")
				}
				probe.DenyOnly = false
				if !isAllowed(probe) {
					return fmt.Errorf("session policy grants %q on %q which the caller is not allowed to delegate", action, r.String())
				}
			}
		}
	}
	return nil
}

type NewServiceAccountOpts struct {
	SessionPolicy *iampolicy.Policy
	AccessKey     string
	SecretKey     string
	// Set only by the authenticated legacy OpenID temporary-self path.
	AllowExternalParent bool
}

// NewServiceAccount - create a new service account
func (sys *Sys) NewServiceAccount(_ context.Context, parentUser string, groups []string, opts NewServiceAccountOpts) (auth.Credentials, error) {
	if !sys.Initialized() {
		return auth.Credentials{}, types.ErrServerNotInitialized
	}

	var policyBuf []byte
	if opts.SessionPolicy != nil {
		err := opts.SessionPolicy.Validate()
		if err != nil {
			return auth.Credentials{}, err
		}
		policyBuf, err = json.Marshal(opts.SessionPolicy)
		if err != nil {
			return auth.Credentials{}, err
		}
		if len(policyBuf) > 16*humanize.KiByte {
			return auth.Credentials{}, fmt.Errorf("Session policy should not exceed 16 KiB characters")
		}
	}

	sys.store.lock()
	defer sys.store.unlock()

	return sys.newServiceAccountLocked(parentUser, groups, opts, policyBuf)
}

// Caller holds the persistence write lock.
func (sys *Sys) newServiceAccountLocked(parentUser string, groups []string, opts NewServiceAccountOpts, policyBuf []byte) (auth.Credentials, error) {
	if parentUser == sys.rootCreds.AccessKey {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}

	cr, ok := sys.iamUsersMap[parentUser]
	externalTemporarySelf := opts.AllowExternalParent && ok && cr.IsTemp() && cr.Credentials.ParentUser == ""
	if !ok || !cr.Credentials.IsValid() || cr.Credentials.Status == auth.AccountOff || (!externalTemporarySelf && cr.IsTemp()) || cr.IsServiceAccount() || cr.Credentials.ParentUser != "" {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}

	// Disallow service accounts to further create more service accounts.
	if cr.IsServiceAccount() {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}

	m := make(map[string]interface{})
	m[ParentClaim] = parentUser

	if len(policyBuf) > 0 {
		m[iampolicy.SessionPolicyName] = base64.StdEncoding.EncodeToString(policyBuf)
		m[sys.claimNameSA()] = "embedded-policy"
	} else {
		m[sys.claimNameSA()] = "inherited-policy"
	}

	var (
		cred auth.Credentials
		err  error
	)

	if len(opts.AccessKey) > 0 {
		// Explicit keys must satisfy namespace absence before credential generation:
		// native user keys can exceed the generated service-key length limit.
		if opts.AccessKey == sys.rootCreds.AccessKey {
			return auth.Credentials{}, types.ErrIAMActionNotAllowed
		}
		if _, exists := sys.iamUsersMap[opts.AccessKey]; exists {
			return auth.Credentials{}, ErrCreateExists
		}
		cred, err = serverauth.CreateNewCredentialsWithMetadata(opts.AccessKey, opts.SecretKey, m, sys.rootCreds.SecretKey)
	} else {
		cred, err = serverauth.GetNewCredentialsWithMetadata(m, sys.rootCreds.SecretKey)
	}
	if err != nil {
		return auth.Credentials{}, err
	}
	if cred.AccessKey == sys.rootCreds.AccessKey {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}
	if _, exists := sys.iamUsersMap[cred.AccessKey]; exists {
		return auth.Credentials{}, ErrCreateExists
	}
	cred.ParentUser = parentUser
	cred.Groups = groups
	cred.Status = string(auth.AccountOn)

	u := NewUserIdentity(cred)

	if err := sys.store.saveUserIdentity(context.Background(), u.Credentials.AccessKey, ServiceAccountUser, u); err != nil {
		return auth.Credentials{}, err
	}

	sys.iamUsersMap[u.Credentials.AccessKey] = u

	return cred, nil
}

type UpdateServiceAccountOpts struct {
	SessionPolicy *iampolicy.Policy
	SecretKey     string
	Status        string
}

// UpdateServiceAccount - edit a service account
func (sys *Sys) UpdateServiceAccount(_ context.Context, accessKey string, opts UpdateServiceAccountOpts) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	cr, ok := sys.iamUsersMap[accessKey]
	if !ok || !cr.IsServiceAccount() {
		return types.ErrNoSuchServiceAccount
	}

	if opts.SecretKey != "" {
		cr.Credentials.SecretKey = opts.SecretKey
	}
	if opts.Status != "" {
		cr.Credentials.Status = opts.Status
	}

	if opts.SessionPolicy != nil {
		m := make(map[string]interface{})
		err := opts.SessionPolicy.Validate()
		if err != nil {
			return err
		}
		policyBuf, err := json.Marshal(opts.SessionPolicy)
		if err != nil {
			return err
		}
		if len(policyBuf) > 16*humanize.KiByte {
			return fmt.Errorf("Session policy should not exceed 16 KiB characters")
		}

		m[iampolicy.SessionPolicyName] = base64.StdEncoding.EncodeToString(policyBuf)
		m[sys.claimNameSA()] = "embedded-policy"
		m[ParentClaim] = cr.Credentials.ParentUser
		cr.Credentials.SessionToken, err = serverauth.JWTSignWithAccessKey(accessKey, m, sys.rootCreds.SecretKey)
		if err != nil {
			return err
		}
	}

	cr.CredentialKind = CredentialKindServiceAccount
	if err := sys.store.saveUserIdentity(context.Background(), cr.Credentials.AccessKey, ServiceAccountUser, cr); err != nil {
		return err
	}
	sys.iamUsersMap[cr.Credentials.AccessKey] = cr
	return nil
}

// ListServiceAccounts - lists all services accounts associated to a specific user
func (sys *Sys) ListServiceAccounts(_ context.Context, accessKey string) ([]auth.Credentials, error) {
	if !sys.Initialized() {
		return nil, types.ErrServerNotInitialized
	}

	<-sys.configLoaded

	sys.store.rlock()
	defer sys.store.runlock()

	var serviceAccounts []auth.Credentials
	for _, v := range sys.iamUsersMap {
		if v.IsServiceAccount() && v.Credentials.ParentUser == accessKey {
			cred := v.Credentials
			cred.SecretKey = ""
			cred.SessionToken = ""
			serviceAccounts = append(serviceAccounts, cred)
		}
	}

	return serviceAccounts, nil
}

// GetServiceAccount - gets information about a service account
func (sys *Sys) GetServiceAccount(_ context.Context, accessKey string) (auth.Credentials, *iampolicy.Policy, error) {
	if !sys.Initialized() {
		return auth.Credentials{}, nil, types.ErrServerNotInitialized
	}

	sys.store.rlock()
	defer sys.store.runlock()

	saIdentity, ok := sys.iamUsersMap[accessKey]
	if !ok || !saIdentity.IsServiceAccount() {
		return auth.Credentials{}, nil, types.ErrNoSuchServiceAccount
	}
	sa := saIdentity.Credentials

	var embeddedPolicy *iampolicy.Policy

	jwtClaims, err := serverauth.ExtractClaims(sa.SessionToken, sys.rootCreds.SecretKey)
	if err == nil {
		pt, ptok := jwtClaims.Lookup(sys.claimNameSA())
		sp, spok := jwtClaims.Lookup(iampolicy.SessionPolicyName)
		if ptok && spok && pt == "embedded-policy" {
			policyBytes, err := base64.StdEncoding.DecodeString(sp)
			if err == nil {
				p, err := iampolicy.ParseConfig(bytes.NewReader(policyBytes))
				if err == nil {
					policy := iampolicy.Policy{}.Merge(*p)
					embeddedPolicy = &policy
				}
			}
		}
	}

	// Hide secret & session keys
	sa.SecretKey = ""
	sa.SessionToken = ""

	return sa, embeddedPolicy, nil
}

// DeleteServiceAccount - delete a service account
func (sys *Sys) DeleteServiceAccount(_ context.Context, accessKey string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	sa, ok := sys.iamUsersMap[accessKey]
	if !ok || !sa.IsServiceAccount() {
		return nil
	}

	// It is ok to ignore deletion error on the mapped policy
	err := sys.store.deleteUserIdentity(context.Background(), accessKey, ServiceAccountUser)
	if err != nil && !errors.Is(err, types.ErrNoSuchUser) {
		return err
	}

	delete(sys.iamUsersMap, accessKey)
	sys.nativeIdentityEpoch++
	sys.bumpRevisionLocked()
	return nil
}

// CreateUser - create new user credentials and policy, if user already exists
// they shall be rewritten with new inputs.
// ErrUserAlreadyExists reports a create-only collision with an existing IAM user.
var ErrUserAlreadyExists = errors.New("IAM user already exists")

// CreateUser creates or updates a regular IAM user (upsert contract for CLI/SDK).
func (sys *Sys) CreateUser(accessKey string, uinfo admin.UserInfo) error {
	return sys.createUserWithOptions(accessKey, uinfo, false)
}

// CreateUserIfAbsent atomically creates a regular IAM user only when no regular
// user of that name exists; it never overwrites an existing secret or rotates
// an existing user's epoch on collision.
func (sys *Sys) CreateUserIfAbsent(accessKey string, uinfo admin.UserInfo) error {
	return sys.createUserWithOptions(accessKey, uinfo, true)
}

func (sys *Sys) createUserWithOptions(accessKey string, uinfo admin.UserInfo, createOnly bool) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if accessKey == sys.rootCreds.AccessKey {
		return types.ErrIAMActionNotAllowed
	}
	return sys.withParentLock(context.Background(), "iam:"+accessKey, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		existing, ok := sys.iamUsersMap[accessKey]
		if ok && (existing.IsTemp() || existing.IsServiceAccount()) {
			return types.ErrIAMActionNotAllowed
		}
		if createOnly {
			if ok {
				return ErrUserAlreadyExists
			}
			// Check durable store under parent lock so concurrent creates on
			// different nodes are serialized and never overwrite each other.
			if sys.lockObjectLayer() != nil {
				// Read raw durable config directly so even a record failing
				// normalizeLegacy still counts as present and is never overwritten.
				var probe UserIdentity
				err := sys.store.loadIAMConfig(lockCtx, &probe, getUserIdentityPath(accessKey, RegularUser))
				if err == nil {
					return ErrUserAlreadyExists
				}
				if !errors.Is(err, types.ErrConfigNotFound) {
					// Fail closed on transient read/decode failures.
					return err
				}
			}
		}
		if !ok && sys.lockObjectLayer() != nil {
			// On an object-backed store also reject overwriting a durable
			// service-account record even if uncached, avoiding conflicting files.
			loaded := make(map[string]UserIdentity)
			if err := sys.store.loadUser(lockCtx, accessKey, ServiceAccountUser, loaded); err == nil {
				if _, saExists := loaded[accessKey]; saExists {
					return types.ErrIAMActionNotAllowed
				}
			} else if !errors.Is(err, types.ErrNoSuchUser) {
				return err
			}
		}
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		u := UserIdentity{
			Version:        1,
			CredentialKind: CredentialKindLongTerm,
			ParentEpoch:    epoch,
			Credentials: auth.Credentials{
				AccessKey: accessKey,
				SecretKey: uinfo.SecretKey,
				Status: func() string {
					if uinfo.Status == admin.AccountEnabled {
						return auth.AccountOn
					}
					return auth.AccountOff
				}(),
			},
		}
		if err := sys.store.saveUserIdentity(lockCtx, accessKey, RegularUser, u); err != nil {
			return err
		}
		sys.iamUsersMap[accessKey] = u
		// Purge existing temporary children when updating an existing user so a
		// rotated secret via CreateUser also revokes old sessions consistently.
		var children []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == accessKey {
				children = append(children, k)
			}
		}
		for _, k := range children {
			if _, err := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); err != nil {
				sys.logger.LogIf(sys.ctx, err)
			}
		}
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		return nil
	})
}

// SetUserSecretKey - sets user secret key
func (sys *Sys) SetUserSecretKey(accessKey string, secretKey string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	return sys.withParentLock(context.Background(), "iam:"+accessKey, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		cred, err := sys.loadDurableRegularUserLocked(lockCtx, accessKey)
		if err != nil {
			return err
		}
		if accessKey == sys.rootCreds.AccessKey || cred.IsTemp() || cred.IsServiceAccount() {
			return types.ErrIAMActionNotAllowed
		}
		cred.Credentials.SecretKey = secretKey
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		cred.ParentEpoch = epoch
		if err := sys.store.saveUserIdentity(lockCtx, accessKey, RegularUser, cred); err != nil {
			return err
		}
		sys.iamUsersMap[accessKey] = cred
		// Purge existing temporary children so a rotated secret revokes their
		// sessions instead of leaving stale records consuming the session cap.
		var children []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == accessKey {
				children = append(children, k)
			}
		}
		for _, k := range children {
			if _, err := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); err != nil {
				sys.logger.LogIf(sys.ctx, err)
			}
		}
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		return nil
	})
}

func (sys *Sys) loadUserFromStore(accessKey string) {
	sys.store.lock()
	// If user is already found proceed.
	if _, found := sys.iamUsersMap[accessKey]; !found {
		sys.store.loadUser(context.Background(), accessKey, RegularUser, sys.iamUsersMap)
		if _, found = sys.iamUsersMap[accessKey]; found {
			// found user, load its mapped policies
			sys.store.loadMappedPolicy(context.Background(), accessKey, RegularUser, false, sys.iamUserPolicyMap)
		} else {
			sys.store.loadUser(context.Background(), accessKey, ServiceAccountUser, sys.iamUsersMap)
			if svc, found := sys.iamUsersMap[accessKey]; found {
				// Found service account, load its parent user and its mapped policies.
				sys.store.loadUser(context.Background(), svc.Credentials.ParentUser, RegularUser, sys.iamUsersMap)

				sys.store.loadMappedPolicy(context.Background(), svc.Credentials.ParentUser, RegularUser, false, sys.iamUserPolicyMap)
			} else {
				// None found fall back to STS users.
				sys.store.loadUser(context.Background(), accessKey, STSUser, sys.iamUsersMap)
				if _, found = sys.iamUsersMap[accessKey]; found {
					// STS user found, load its mapped policy.
					sys.store.loadMappedPolicy(context.Background(), accessKey, STSUser, false, sys.iamUserPolicyMap)
				}
			}
		}
	}

	// Load associated policies if any.
	for _, policy := range sys.iamUserPolicyMap[accessKey].toSlice() {
		if _, found := sys.iamPolicyDocsMap[policy]; !found {
			sys.store.loadPolicyDoc(context.Background(), policy, sys.iamPolicyDocsMap)
		}
	}

	sys.buildUserGroupMemberships()
	sys.store.unlock()
}

// GetUser - get user credentials. Temporary identities validate their typed
// parent generation; root children resolve through the root branch without a
// synthetic IAM user record.
func (sys *Sys) GetUser(accessKey string) (cred auth.Credentials, ok bool) {
	if !sys.Initialized() {
		return cred, false
	}
	fallback := false
	select {
	case <-sys.configLoaded:
	default:
		sys.loadUserFromStore(accessKey)
		fallback = true
	}
	sys.store.rlock()
	defer sys.store.runlock()
	id, found := sys.iamUsersMap[accessKey]
	if !found && !fallback {
		sys.store.runlock()
		sys.loadUserFromStore(accessKey)
		sys.store.rlock()
		id, found = sys.iamUsersMap[accessKey]
	}
	if !found {
		return cred, false
	}
	if !id.Credentials.IsValid() {
		return id.Credentials, false
	}
	if id.IsTemp() {
		// A denied-generation tombstone from a failed durable delete must not be
		// resurrected by the lazy reload above.
		if sys.isDeniedTempLocked(accessKey, id.SessionGeneration) {
			return cred, false
		}
		switch id.ParentKind {
		case ParentKindRoot:
			if !isRootParent(id.Credentials.ParentUser, sys.rootCreds.AccessKey) || id.ParentEpoch == "" || id.ParentEpoch != sys.rootEpoch || id.SessionGeneration == "" {
				return cred, false
			}
		case ParentKindIAM:
			parent, exists := sys.iamUsersMap[id.Credentials.ParentUser]
			if !exists || !parent.Credentials.IsValid() || parent.IsTemp() || parent.IsServiceAccount() || parent.ParentEpoch == "" || parent.ParentEpoch != id.ParentEpoch || id.SessionGeneration == "" {
				return cred, false
			}
		case ParentKindOIDC:
			if id.ProviderID == "" || id.ProviderRevision == "" || id.SessionGeneration == "" || sys.providers == nil || sys.providers.currentRevision(id.ProviderID) != id.ProviderRevision {
				return cred, false
			}
		default:
			return cred, false
		}
		return id.Credentials, true
	}
	if id.IsServiceAccount() {
		if id.Credentials.ParentUser == sys.rootCreds.AccessKey {
			return id.Credentials, true
		}
		if _, exists := sys.iamUsersMap[id.Credentials.ParentUser]; !exists {
			return cred, false
		}
		return id.Credentials, true
	}
	return id.Credentials, true
}

// AddUsersToGroup - adds users to a group, creating the group if
// needed. No error if user(s) already are in the group.
func (sys *Sys) AddUsersToGroup(group string, members []string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	if group == "" {
		return types.ErrInvalidArgument
	}

	sys.store.lock()
	defer sys.store.unlock()

	// Validate that all members exist.
	for _, member := range members {
		cr, ok := sys.iamUsersMap[member]
		if !ok {
			return types.ErrNoSuchUser
		}
		if cr.IsTemp() {
			return types.ErrIAMActionNotAllowed
		}
	}

	gi, ok := sys.iamGroupsMap[group]
	if !ok {
		// Set group as enabled by default when it doesn't
		// exist.
		gi = NewGroupInfo(members)
	} else {
		mergedMembers := append(gi.Members, members...)
		uniqMembers := set.CreateStringSet(mergedMembers...).ToSlice()
		gi.Members = uniqMembers
	}

	if err := sys.store.saveGroupInfo(context.Background(), group, gi); err != nil {
		return err
	}

	sys.iamGroupsMap[group] = gi
	if !ok {
		sys.nativeIdentityEpoch++
	}

	// update user-group membership map
	for _, member := range members {
		gset := sys.iamUserGroupMemberships[member]
		if gset == nil {
			gset = set.CreateStringSet(group)
		} else {
			gset.Add(group)
		}
		sys.iamUserGroupMemberships[member] = gset
	}

	return nil
}

// RemoveUsersFromGroup - remove users from group. If no users are
// given, and the group is empty, deletes the group as well.
func (sys *Sys) RemoveUsersFromGroup(group string, members []string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	if group == "" {
		return types.ErrInvalidArgument
	}

	sys.store.lock()
	defer sys.store.unlock()

	// Validate that all members exist.
	for _, member := range members {
		cr, ok := sys.iamUsersMap[member]
		if !ok {
			return types.ErrNoSuchUser
		}
		if cr.IsTemp() {
			return types.ErrIAMActionNotAllowed
		}
	}

	gi, ok := sys.iamGroupsMap[group]
	if !ok {
		return types.ErrNoSuchGroup
	}

	// Check if attempting to delete a non-empty group.
	if len(members) == 0 && len(gi.Members) != 0 {
		return types.ErrGroupNotEmpty
	}

	if len(members) == 0 {
		// len(gi.Members) == 0 here.

		// Remove the group from storage. First delete the
		// mapped policy. No-mapped-policy case is ignored.
		if err := sys.store.deleteMappedPolicy(context.Background(), group, RegularUser, true); err != nil && err != types.ErrNoSuchPolicy {
			return err
		}
		if err := sys.store.deleteGroupInfo(context.Background(), group); err != nil && err != types.ErrNoSuchGroup {
			return err
		}

		// Delete from server memory
		delete(sys.iamGroupsMap, group)
		sys.nativeIdentityEpoch++
		delete(sys.iamGroupPolicyMap, group)
		return nil
	}

	// Only removing members.
	s := set.CreateStringSet(gi.Members...)
	d := set.CreateStringSet(members...)
	gi.Members = s.Difference(d).ToSlice()

	err := sys.store.saveGroupInfo(context.Background(), group, gi)
	if err != nil {
		return err
	}
	sys.iamGroupsMap[group] = gi
	sys.nativeIdentityEpoch++

	// update user-group membership map
	for _, member := range members {
		gset := sys.iamUserGroupMemberships[member]
		if gset == nil {
			continue
		}
		gset.Remove(group)
		sys.iamUserGroupMemberships[member] = gset
	}

	return nil
}

// SetGroupStatus - enable/disabled a group
func (sys *Sys) SetGroupStatus(group string, enabled bool) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	if group == "" {
		return types.ErrInvalidArgument
	}

	gi, ok := sys.iamGroupsMap[group]
	if !ok {
		return types.ErrNoSuchGroup
	}

	if enabled {
		gi.Status = StatusEnabled
	} else {
		gi.Status = StatusDisabled
	}

	if err := sys.store.saveGroupInfo(context.Background(), group, gi); err != nil {
		return err
	}
	sys.iamGroupsMap[group] = gi
	return nil
}

// GetGroupDescription - builds up group description
func (sys *Sys) GetGroupDescription(group string) (gd admin.GroupDesc, err error) {
	if !sys.Initialized() {
		return gd, types.ErrServerNotInitialized
	}

	ps, err := sys.PolicyDBGet(group, true)
	if err != nil {
		return gd, err
	}

	policy := strings.Join(ps, ",")

	sys.store.rlock()
	defer sys.store.runlock()

	gi, ok := sys.iamGroupsMap[group]
	if !ok {
		return gd, types.ErrNoSuchGroup
	}

	return admin.GroupDesc{
		Name:    group,
		Status:  gi.Status,
		Members: gi.Members,
		Policy:  policy,
	}, nil
}

// ListGroups - lists groups.
func (sys *Sys) ListGroups() (r []string, err error) {
	if !sys.Initialized() {
		return r, types.ErrServerNotInitialized
	}

	<-sys.configLoaded

	sys.store.rlock()
	defer sys.store.runlock()

	r = make([]string, 0, len(sys.iamGroupsMap))
	for k := range sys.iamGroupsMap {
		r = append(r, k)
	}

	return r, nil
}

// PolicyDBSet - sets a policy for a user or group in the PolicyDB.
func (sys *Sys) PolicyDBSet(name, policy string, isGroup bool) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}

	sys.store.lock()
	defer sys.store.unlock()

	return sys.policyDBSet(name, policy, RegularUser, isGroup)
}

// policyDBSet - sets a policy for user in the policy db. Assumes that caller
// has sys.Lock(). If policy == "", then policy mapping is removed.
func (sys *Sys) policyDBSet(name, policyName string, userType UserType, isGroup bool) error {
	if name == "" {
		return types.ErrInvalidArgument
	}

	if !isGroup {
		if _, ok := sys.iamUsersMap[name]; !ok {
			return types.ErrNoSuchUser
		}
	} else {
		if _, ok := sys.iamGroupsMap[name]; !ok {
			return types.ErrNoSuchGroup
		}
	}

	// Handle policy mapping removal
	if policyName == "" {
		err := sys.store.deleteMappedPolicy(context.Background(), name, userType, isGroup)
		if err != nil && err != types.ErrNoSuchPolicy {
			return err
		}
		if !isGroup {
			delete(sys.iamUserPolicyMap, name)
		} else {
			delete(sys.iamGroupPolicyMap, name)
		}
		return nil
	}

	mp := NewMappedPolicy(policyName)
	for _, policy := range mp.toSlice() {
		if _, found := sys.iamPolicyDocsMap[policy]; !found {
			sys.logger.LogIf(sys.ctx, fmt.Errorf("%w: (%s)", types.ErrNoSuchPolicy, policy))
			return types.ErrNoSuchPolicy
		}
	}

	// Handle policy mapping set/update
	if err := sys.store.saveMappedPolicy(context.Background(), name, userType, isGroup, mp); err != nil {
		return err
	}
	if !isGroup {
		sys.iamUserPolicyMap[name] = mp
	} else {
		sys.iamGroupPolicyMap[name] = mp
	}
	return nil
}

// PolicyDBGet - gets policy set on a user or group. If a list of groups is
// given, policies associated with them are included as well.
func (sys *Sys) PolicyDBGet(name string, isGroup bool, groups ...string) ([]string, error) {
	if !sys.Initialized() {
		return nil, types.ErrServerNotInitialized
	}

	if name == "" {
		return nil, types.ErrInvalidArgument
	}

	sys.store.rlock()
	defer sys.store.runlock()

	policies, err := sys.policyDBGet(name, isGroup)
	if err != nil {
		return nil, err
	}

	if !isGroup {
		for _, group := range groups {
			ps, err := sys.policyDBGet(group, true)
			if err != nil {
				return nil, err
			}
			policies = append(policies, ps...)
		}
	}

	return policies, nil
}

// This call assumes that caller has the sys.RLock().
//
// If a group is passed, it returns policies associated with the group.
//
// If a user is passed, it returns policies of the user along with any groups
// that the server knows the user is a member of.
func (sys *Sys) policyDBGet(name string, isGroup bool) (policies []string, err error) {
	if isGroup {
		g, ok := sys.iamGroupsMap[name]
		if !ok {
			return nil, types.ErrNoSuchGroup
		}
		if g.Status == StatusDisabled {
			return nil, nil
		}
		return sys.iamGroupPolicyMap[name].toSlice(), nil
	}

	u, ok := sys.iamUsersMap[name]
	if !ok {
		return nil, types.ErrNoSuchUser
	}
	if !u.IsValid() {
		return nil, nil
	}

	mp, ok := sys.iamUserPolicyMap[name]
	if !ok {
		if u.Credentials.ParentUser != "" {
			mp = sys.iamUserPolicyMap[u.Credentials.ParentUser]
		}
	}

	// returned policy could be empty
	policies = append(policies, mp.toSlice()...)

	for _, group := range sys.iamUserGroupMemberships[name].ToSlice() {
		// Skip missing or disabled groups
		gi, ok := sys.iamGroupsMap[group]
		if !ok || gi.Status == StatusDisabled {
			continue
		}

		policies = append(policies, sys.iamGroupPolicyMap[group].toSlice()...)
	}

	return policies, nil
}

// IsAllowedServiceAccount - checks if the given service account is allowed to perform
// actions. The permission of the parent user is checked first
func (sys *Sys) IsAllowedServiceAccount(args authz.Args, parent string) bool {
	// Now check if we have a subject claim
	p, ok := args.Claims[ParentClaim]
	if ok {
		parentInClaim, ok := p.(string)
		if !ok {
			// Reject malformed/malicious requests.
			return false
		}
		// The parent claim in the session token should be equal
		// to the parent detected in the backend
		if parentInClaim != parent {
			return false
		}
	} else {
		// This is needed so a malicious user cannot
		// use a leaked session key of another user
		// to widen its privileges.
		return false
	}

	// Check policy for this service account.
	svcPolicies, err := sys.PolicyDBGet(parent, false, args.Groups...)
	if err != nil {
		sys.logger.LogIf(sys.ctx, err)
		return false
	}

	if len(svcPolicies) == 0 {
		return false
	}

	var availablePolicies []iampolicy.Policy

	// Policies were found, evaluate all of them.
	sys.store.rlock()
	for _, pname := range svcPolicies {
		p, found := sys.iamPolicyDocsMap[pname]
		if found {
			availablePolicies = append(availablePolicies, p)
		}
	}
	sys.store.runlock()

	if len(availablePolicies) == 0 {
		return false
	}

	combinedPolicy := availablePolicies[0]
	for i := 1; i < len(availablePolicies); i++ {
		combinedPolicy.Statements = append(combinedPolicy.Statements,
			availablePolicies[i].Statements...)
	}

	parentArgs := args
	parentArgs.AccountName = parent

	saPolicyClaim, ok := args.Claims[sys.claimNameSA()]
	if !ok {
		return false
	}

	saPolicyClaimStr, ok := saPolicyClaim.(string)
	if !ok {
		// Sub policy if set, should be a string reject
		// malformed/malicious requests.
		return false
	}

	if saPolicyClaimStr == "inherited-policy" {
		return authz.IsAllowed(combinedPolicy, parentArgs)
	}

	// Now check if we have a sessionPolicy.
	spolicy, ok := args.Claims[iampolicy.SessionPolicyName]
	if !ok {
		return false
	}

	spolicyStr, ok := spolicy.(string)
	if !ok {
		// Sub policy if set, should be a string reject
		// malformed/malicious requests.
		return false
	}

	// Check if policy is parseable.
	subPolicy, err := iampolicy.ParseConfig(bytes.NewReader([]byte(spolicyStr)))
	if err != nil {
		// Log any error in input session policy config.
		sys.logger.LogIf(sys.ctx, err)
		return false
	}

	// Policy without Version string value reject it.
	if subPolicy.Version == "" {
		return false
	}

	// SECURITY (GHSA-jjjj-jwhf-8rgr): the inline session (sub) policy must
	// positively ALLOW the action. The parent-level check may run with
	// DenyOnly set (own-account operations are allowed unless explicitly
	// denied), but that relaxation must never extend to the session policy:
	// otherwise a credential scoped down by a narrow session policy could
	// perform own-account actions - e.g. minting a new, less-restricted
	// service account - it was never granted, escalating to the parent's full
	// privileges. Force a positive allow check on the sub policy.
	subPolicyArgs := parentArgs
	subPolicyArgs.IsOwner = false
	subPolicyArgs.DenyOnly = false

	return authz.IsAllowed(combinedPolicy, parentArgs) && authz.IsAllowed(*subPolicy, subPolicyArgs)
}

// IsAllowedSTS is meant for STS based temporary credentials,
// which implements claims validation and verification other than
// applying policies.
func (sys *Sys) IsAllowedSTS(args authz.Args, parentUser string) bool {
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.isAllowedSTSLocked(args, parentUser)
}

// isAllowedSTSLocked is the lock-free core of IsAllowedSTS. The caller must
// hold the store lock (read or write). It is shared by the request-path
// IsAllowedSTS and the in-lock native mutation guard so that root/IAM/OIDC
// temporary children are authorized through one typed branch.
func (sys *Sys) isAllowedSTSLocked(args authz.Args, parentUser string) bool {
	child, exists := sys.iamUsersMap[args.AccountName]
	if !exists || !child.IsTemp() || !child.Credentials.IsValid() || child.SessionGeneration == "" {
		return false
	}
	if sys.isDeniedTempLocked(args.AccountName, child.SessionGeneration) {
		return false
	}
	if len(args.Claims) > 0 && !sys.sessionClaimsMatchLocked(child, args.Claims) {
		return false
	}
	switch child.ParentKind {
	case ParentKindRoot:
		if !isRootParent(child.Credentials.ParentUser, sys.rootCreds.AccessKey) || sys.rootEpoch == "" || child.ParentEpoch != sys.rootEpoch {
			return false
		}
		return sys.evaluateSessionPolicy(child, args, nil, true)
	case ParentKindIAM:
		if parentUser != child.Credentials.ParentUser {
			return false
		}
		parent, ok := sys.iamUsersMap[parentUser]
		if !ok || !parent.Credentials.IsValid() || parent.IsTemp() || parent.IsServiceAccount() || parent.CredentialKind != CredentialKindLongTerm || parent.ParentEpoch == "" || parent.ParentEpoch != child.ParentEpoch {
			return false
		}
		parentArgs := args
		parentArgs.AccountName = parentUser
		parentArgs.Groups = parent.Credentials.Groups
		parentArgs.ConditionValues = make(map[string][]string, len(args.ConditionValues)+2)
		for key, values := range args.ConditionValues {
			parentArgs.ConditionValues[key] = append([]string(nil), values...)
		}
		parentArgs.ConditionValues["username"] = []string{parentUser}
		parentArgs.ConditionValues["userid"] = []string{parentUser}
		if !sys.nativePolicyAllowsLocked(parentArgs) {
			return false
		}
		return sys.evaluateSTSPoliciesLocked(child, args)
	case ParentKindOIDC:
		if child.ProviderID == "" || child.ProviderRevision == "" || child.Credentials.ParentUser != parentUser {
			return false
		}
		if sys.providers == nil || !sys.providers.revocationAndIssuanceAllowed(child.ProviderID, child.ProviderRevision) {
			return false
		}
		return sys.evaluateSTSPoliciesLocked(child, args)
	default:
		return false
	}
}

func (sys *Sys) sessionClaimsMatchLocked(child UserIdentity, claims map[string]interface{}) bool {
	if stringClaim(claims, ClaimSessionGeneration) != child.SessionGeneration {
		return false
	}
	if kind := stringClaim(claims, ClaimParentKind); kind != "" && kind != string(child.ParentKind) {
		return false
	}
	if child.ParentKind != ParentKindOIDC {
		if epoch := stringClaim(claims, ClaimParentEpoch); epoch != "" && epoch != child.ParentEpoch {
			return false
		}
	}
	if child.ParentKind == ParentKindOIDC {
		if rev := stringClaim(claims, ClaimProviderRevision); rev != "" && rev != child.ProviderRevision {
			return false
		}
	}
	return true
}

func (sys *Sys) evaluateSTSPoliciesLocked(child UserIdentity, args authz.Args) bool {
	policies, ok := args.GetPolicies(sys.claimNameOpenID())
	if !ok || policies.IsEmpty() {
		return false
	}
	mp, ok := sys.iamUserPolicyMap[args.AccountName]
	if !ok || !policies.Equals(mp.policySet()) {
		return false
	}
	var availablePolicies []iampolicy.Policy
	for pname := range policies {
		p, found := sys.iamPolicyDocsMap[pname]
		if !found {
			sys.logger.LogIf(sys.ctx, fmt.Errorf("expected policy (%s) missing from the JWT claim %s, rejecting the request", pname, sys.claimNameOpenID()))
			return false
		}
		availablePolicies = append(availablePolicies, p)
	}
	if len(availablePolicies) == 0 {
		return false
	}
	combinedPolicy := availablePolicies[0]
	for i := 1; i < len(availablePolicies); i++ {
		combinedPolicy.Statements = append(combinedPolicy.Statements, availablePolicies[i].Statements...)
	}
	return sys.evaluateSessionPolicy(child, args, &combinedPolicy, false)
}

func (sys *Sys) evaluateSessionPolicy(_ UserIdentity, args authz.Args, combinedPolicy *iampolicy.Policy, ownerCapability bool) bool {
	if combinedPolicy != nil && !authz.IsAllowed(*combinedPolicy, args) {
		return false
	}
	if raw, ok := args.Claims[iampolicy.SessionPolicyName]; ok {
		spolicyStr, ok := raw.(string)
		if !ok {
			return false
		}
		subPolicy, err := iampolicy.ParseConfig(bytes.NewReader([]byte(spolicyStr)))
		if err != nil {
			sys.logger.LogIf(sys.ctx, err)
			return false
		}
		if subPolicy.Version == "" {
			return false
		}
		subPolicyArgs := args
		subPolicyArgs.IsOwner = false
		subPolicyArgs.DenyOnly = false
		return authz.IsAllowed(*subPolicy, subPolicyArgs)
	}
	return ownerCapability || combinedPolicy != nil
}

// GetCombinedPolicy returns a combined policy combining all policies
func (sys *Sys) GetCombinedPolicy(policies ...string) iampolicy.Policy {
	// Policies were found, evaluate all of them.
	sys.store.rlock()
	defer sys.store.runlock()

	var availablePolicies []iampolicy.Policy
	for _, pname := range policies {
		p, found := sys.iamPolicyDocsMap[pname]
		if found {
			availablePolicies = append(availablePolicies, p)
		}
	}

	if len(availablePolicies) == 0 {
		return iampolicy.Policy{}
	}

	combinedPolicy := availablePolicies[0]
	for i := 1; i < len(availablePolicies); i++ {
		combinedPolicy.Statements = append(combinedPolicy.Statements,
			availablePolicies[i].Statements...)
	}

	return combinedPolicy
}

// IsAllowed - checks given policy args is allowed to continue the Rest API.
func (sys *Sys) IsAllowed(args authz.Args) bool {
	// Policies don't apply to the direct long-term owner credential.
	if args.IsOwner {
		return true
	}
	ok, parentUser, err := sys.IsTempUser(args.AccountName)
	if err != nil {
		return false
	}
	if ok {
		// All temporary credentials (root, IAM, OIDC) use the explicit typed STS
		// branch which never trusts the generic IsOwner early return.
		return sys.IsAllowedSTS(args, parentUser)
	}
	ok, parentUser, err = sys.IsServiceAccount(args.AccountName)
	if err != nil {
		return false
	}
	if ok {
		return sys.IsAllowedServiceAccount(args, parentUser)
	}
	policies, err := sys.PolicyDBGet(args.AccountName, false, args.Groups...)
	if err != nil {
		return false
	}
	if len(policies) == 0 {
		return false
	}
	return authz.IsAllowed(sys.GetCombinedPolicy(policies...), args)
}

// Set default canned policies only if not already overridden by users.
func setDefaultCannedPolicies(policies map[string]iampolicy.Policy) {
	_, ok := policies["writeonly"]
	if !ok {
		policies["writeonly"] = iampolicy.WriteOnly
	}
	_, ok = policies["readonly"]
	if !ok {
		policies["readonly"] = iampolicy.ReadOnly
	}
	_, ok = policies["readwrite"]
	if !ok {
		policies["readwrite"] = iampolicy.ReadWrite
	}
	_, ok = policies["diagnostics"]
	if !ok {
		policies["diagnostics"] = iampolicy.AdminDiagnostics
	}
	_, ok = policies["consoleAdmin"]
	if !ok {
		policies["consoleAdmin"] = iampolicy.Admin
	}
}

// buildUserGroupMemberships - builds the memberships map. IMPORTANT:
// Assumes that sys.Lock is held by caller.
func (sys *Sys) buildUserGroupMemberships() {
	for group, gi := range sys.iamGroupsMap {
		sys.updateGroupMembershipsMap(group, &gi)
	}
}

// updateGroupMembershipsMap - updates the memberships map for a
// group. IMPORTANT: Assumes sys.Lock() is held by caller.
func (sys *Sys) updateGroupMembershipsMap(group string, gi *GroupInfo) {
	if gi == nil {
		return
	}
	for _, member := range gi.Members {
		v := sys.iamUserGroupMemberships[member]
		if v == nil {
			v = set.CreateStringSet(group)
		} else {
			v.Add(group)
		}
		sys.iamUserGroupMemberships[member] = v
	}
}

// removeGroupFromMembershipsMap - removes the group from every member
// in the cache. IMPORTANT: Assumes sys.Lock() is held by caller.
func (sys *Sys) removeGroupFromMembershipsMap(group string) {
	for member, groups := range sys.iamUserGroupMemberships {
		if !groups.Contains(group) {
			continue
		}
		groups.Remove(group)
		sys.iamUserGroupMemberships[member] = groups
	}
}

// Deps carries the explicit collaborators and immutable identity inputs for the
// IAM subsystem.
type Deps struct {
	ObjectLayer     types.ObjectLayer
	RootCreds       auth.Credentials
	OIDCConfig      openid.Config
	OIDCTransport   *http.Transport
	EncryptConfig   bool
	PeerRefresh     func(context.Context)
	RefreshInterval time.Duration
	Logger          *logger.Runtime
	Context         context.Context
	IsDistErasure   bool
	RetriableError  func(error) bool
	AcquireInitLock func(context.Context, types.ObjectLayer) error
}

// NewSys constructs an IAM subsystem with explicit dependencies.
func NewSys(ctx context.Context, deps Deps) (*Sys, error) {
	if ctx == nil {
		return nil, fmt.Errorf("iam: nil context")
	}
	if deps.Logger == nil {
		return nil, fmt.Errorf("iam: nil logger")
	}
	if deps.RefreshInterval <= 0 {
		deps.RefreshInterval = 5 * time.Minute
	}
	maxSessions, err := MaxSessionsFromEnv()
	if err != nil {
		return nil, err
	}
	sys := &Sys{
		iamUsersMap:             make(map[string]UserIdentity),
		maxSessionsPerParent:    maxSessions,
		iamPolicyDocsMap:        make(map[string]iampolicy.Policy),
		iamUserPolicyMap:        make(map[string]MappedPolicy),
		iamGroupPolicyMap:       make(map[string]MappedPolicy),
		iamGroupsMap:            make(map[string]GroupInfo),
		iamUserGroupMemberships: make(map[string]set.StringSet),
		configLoaded:            make(chan struct{}),
		rootCreds:               deps.RootCreds,
		objectLayer:             deps.ObjectLayer,
		encryptConfig:           deps.EncryptConfig,
		oidcConfig:              deps.OIDCConfig,
		oidcTransport:           deps.OIDCTransport,
		logger:                  deps.Logger,
		ctx:                     ctx,
		isDistErasure:           deps.IsDistErasure,
		retriableError:          deps.RetriableError,
		refreshInterval:         deps.RefreshInterval,
		peerRefresh:             deps.PeerRefresh,
		acquireInitLock:         deps.AcquireInitLock,
	}
	if deps.ObjectLayer != nil {
		sys.store = newIAMObjectStore(deps.ObjectLayer, deps.RootCreds, deps.EncryptConfig)
	}
	sys.providers = newOIDCProviderRegistry(sys)
	if err := sys.SetOIDCConfig(deps.OIDCConfig); err != nil {
		return nil, err
	}
	return sys, nil
}

// SetOIDCConfig updates the OpenID claim mapping used for temporary
// credentials after configuration load or reload.
func (sys *Sys) SetOIDCConfig(cfg openid.Config) error {
	sys.oidcMu.Lock()
	sys.oidcConfig = cfg
	sys.oidcMu.Unlock()
	if sys.providers != nil {
		ctx := sys.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		return sys.providers.setConfig(ctx, cfg, types.UTCNow())
	}
	return nil
}

func (sys *Sys) claimNameOpenID() string {
	sys.oidcMu.RLock()
	cfg := sys.oidcConfig
	sys.oidcMu.RUnlock()
	return cfg.ClaimPrefix + cfg.ClaimName
}

func (sys *Sys) claimNameSA() string {
	return "sa-policy"
}

// ParentClaim is the JWT claim carrying a service/temporary credential parent.
const ParentClaim = "parent"

var ErrCreateExists = fmt.Errorf("IAM target already exists")

// RootCreds returns the root credential snapshot used by this subsystem.
func (sys *Sys) RootCreds() auth.Credentials { return sys.rootCreds }
