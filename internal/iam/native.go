/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package iam

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dustin/go-humanize"
	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/storage/types"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

var ErrBindingConflict = errors.New("IAM bindings changed")

// Revisions fingerprint identity bytes without exposing a dictionary oracle
// for weak secrets. The random process key never leaves the server; restarting
// invalidates open drafts. Native multi-writer deployments are unsupported.
var bindingRevisionKey = func() [32]byte {
	var key [32]byte
	if _, err := rand.Read(key[:]); err != nil {
		panic("cannot initialize IAM binding revision key")
	}
	return key
}()

type BindingSnapshot struct {
	Kind        string   `json:"kind"`
	Target      string   `json:"target"`
	Policies    []string `json:"policies"`
	Revision    string   `json:"revision"`
	Conditional bool     `json:"conditional"`
}

func SupportedFor(sys *Sys, distributed, externalStore bool) bool {
	if sys == nil || !sys.Initialized() || distributed || externalStore {
		return false
	}
	_, ok := sys.store.(*IAMObjectStore)
	return ok
}

func ValidBindingName(value string) bool {
	return value != "" && len(value) <= 128 && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsAny(value, "\x00\r\n/\\,")
}

func canonicalBindings(policies []string) ([]string, error) {
	if len(policies) > 100 {
		return nil, types.ErrInvalidArgument
	}
	result := append([]string{}, policies...)
	sort.Strings(result)
	for i, name := range result {
		if !ValidBindingName(name) || (i > 0 && name == result[i-1]) {
			return nil, types.ErrInvalidArgument
		}
	}
	return result, nil
}

func bindingsRevision(kind, target string, policies []string, identity any) string {
	data, _ := json.Marshal(struct {
		Kind, Target string
		Policies     []string
		Identity     any
	}{kind, target, policies, identity})
	hash := hmac.New(sha256.New, bindingRevisionKey[:])
	_, _ = hash.Write(data)
	return hex.EncodeToString(hash.Sum(nil))
}

// Caller holds the same store lock used by every legacy policy mutation.
func (sys *Sys) nativeBindingsLocked(kind, target string) (BindingSnapshot, error) {
	result := BindingSnapshot{Kind: kind, Target: target, Policies: []string{}, Conditional: true}
	var identity any
	if !ValidBindingName(target) {
		return result, types.ErrIAMActionNotAllowed
	}
	if kind == "user" {
		credential, ok := sys.iamUsersMap[target]
		if !ok {
			return result, types.ErrNoSuchUser
		}
		if target == sys.rootCreds.AccessKey || credential.IsTemp() || credential.IsServiceAccount() {
			return result, types.ErrIAMActionNotAllowed
		}
		result.Policies = sys.iamUserPolicyMap[target].toSlice()
		memberships := sys.iamUserGroupMemberships[target].ToSlice()
		sort.Strings(memberships)
		type groupSnapshot struct {
			Name     string
			Info     GroupInfo
			Policies []string
		}
		groupSnapshots := make([]groupSnapshot, 0, len(memberships))
		for _, group := range memberships {
			info := sys.iamGroupsMap[group]
			info.Members = append([]string{}, info.Members...)
			sort.Strings(info.Members)
			groupPolicies := sys.iamGroupPolicyMap[group].toSlice()
			sort.Strings(groupPolicies)
			groupSnapshots = append(groupSnapshots, groupSnapshot{group, info, groupPolicies})
		}
		identity = struct {
			Credential  any
			Memberships []string
			Groups      []groupSnapshot
		}{credential, memberships, groupSnapshots}
	} else if kind == "group" {
		if _, ok := sys.iamGroupsMap[target]; !ok {
			return result, types.ErrNoSuchGroup
		}
		result.Policies = sys.iamGroupPolicyMap[target].toSlice()
		group := sys.iamGroupsMap[target]
		group.Members = append([]string{}, group.Members...)
		sort.Strings(group.Members)
		identity = group
	} else {
		return result, types.ErrInvalidArgument
	}
	result.Policies = append([]string{}, result.Policies...)
	sort.Strings(result.Policies)
	result.Revision = bindingsRevision(kind, target, result.Policies, identity)
	return result, nil
}

func (sys *Sys) NativeBindings(kind, target string) (BindingSnapshot, error) {
	if !sys.Initialized() {
		return BindingSnapshot{}, types.ErrServerNotInitialized
	}
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.nativeBindingsLocked(kind, target)
}

func (sys *Sys) ReplaceNativeBindings(kind, target, revision string, policies []string, guards ...MutationGuard) (BindingSnapshot, error) {
	policies, err := canonicalBindings(policies)
	if err != nil {
		return BindingSnapshot{}, err
	}
	if !sys.Initialized() {
		return BindingSnapshot{}, types.ErrServerNotInitialized
	}
	sys.store.lock()
	defer sys.store.unlock()
	if err := sys.checkMutationGuardsLocked(guards); err != nil {
		return BindingSnapshot{}, err
	}
	current, err := sys.nativeBindingsLocked(kind, target)
	if err != nil {
		return current, err
	}
	if current.Revision != revision {
		return current, ErrBindingConflict
	}
	if err = sys.policyDBSet(target, strings.Join(policies, ","), RegularUser, kind == "group"); err != nil {
		return current, err
	}
	return sys.nativeBindingsLocked(kind, target)
}

type CreateRequest struct {
	SecretKey string   `json:"secretKey,omitempty"`
	Members   []string `json:"members,omitempty"`
}

// CreateNativeIAM checks absence and persists under the existing store lock.
// Legacy AddUser/UpdateGroupMembers are upserts and cannot express this intent.
func (sys *Sys) CreateNativeIAM(kind, target string, args CreateRequest, guards ...MutationGuard) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if !ValidBindingName(target) {
		return types.ErrIAMActionNotAllowed
	}
	sys.store.lock()
	defer sys.store.unlock()
	if err := sys.checkMutationGuardsLocked(guards); err != nil {
		return err
	}
	if kind == "user" {
		if target == sys.rootCreds.AccessKey || !auth.IsAccessKeyValid(target) || !auth.IsSecretKeyValid(args.SecretKey) || len(args.SecretKey) > 128 || len(args.Members) != 0 {
			return types.ErrInvalidArgument
		}
		if _, exists := sys.iamUsersMap[target]; exists {
			return ErrCreateExists
		}
		identity := NewUserIdentity(auth.Credentials{AccessKey: target, SecretKey: args.SecretKey, Status: auth.AccountOn})
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		identity.ParentEpoch = epoch
		if err := sys.store.saveUserIdentity(context.Background(), target, RegularUser, identity); err != nil {
			return err
		}
		sys.iamUsersMap[target] = identity
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		return nil
	}
	if kind != "group" || args.SecretKey != "" || len(args.Members) > 100 {
		return types.ErrInvalidArgument
	}
	if _, exists := sys.iamGroupsMap[target]; exists {
		return ErrCreateExists
	}
	members, err := canonicalBindings(args.Members)
	if err != nil {
		return err
	}
	for _, member := range members {
		credential, exists := sys.iamUsersMap[member]
		if !exists {
			return types.ErrNoSuchUser
		}
		if credential.IsTemp() || credential.IsServiceAccount() {
			return types.ErrIAMActionNotAllowed
		}
	}
	group := NewGroupInfo(members)
	if err := sys.store.saveGroupInfo(context.Background(), target, group); err != nil {
		return err
	}
	sys.iamGroupsMap[target] = group
	sys.nativeIdentityEpoch++
	for _, member := range members {
		membership := sys.iamUserGroupMemberships[member]
		if membership == nil {
			membership = set.CreateStringSet()
		}
		membership.Add(target)
		sys.iamUserGroupMemberships[member] = membership
	}
	return nil
}

func (sys *Sys) RotateNativeIAMSecret(target, secret string, guards ...MutationGuard) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if !ValidBindingName(target) || !auth.IsSecretKeyValid(secret) || len(secret) > 128 || !utf8.ValidString(secret) || strings.ContainsAny(secret, "\x00\r\n") {
		return types.ErrInvalidArgument
	}
	return sys.withParentLock(context.Background(), "iam:"+target, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		if err := sys.checkMutationGuardsLocked(guards); err != nil {
			return err
		}
		credential, exists := sys.iamUsersMap[target]
		if !exists {
			return types.ErrNoSuchUser
		}
		if target == sys.rootCreds.AccessKey || credential.IsTemp() || credential.IsServiceAccount() {
			return types.ErrIAMActionNotAllowed
		}
		// Copy the authoritative current credential under the lock; preserve its
		// status, memberships and type even after a concurrent administrator edit.
		credential.Credentials.SecretKey = secret
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		credential.ParentEpoch = epoch
		if err := sys.store.saveUserIdentity(lockCtx, target, RegularUser, credential); err != nil {
			return err
		}
		sys.iamUsersMap[target] = credential
		var children []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == target {
				children = append(children, k)
			}
		}
		for _, k := range children {
			if _, purgeErr := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); purgeErr != nil {
				sys.logger.LogIf(sys.ctx, purgeErr)
			}
		}
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		return nil
	})
}

// Production handlers always supply a guard. Recheck the authenticated
// credential and its current native policies inside the persistence lock.
// Temporary/service identities and external authorization have no safe native
// snapshot here, so this version rejects them rather than borrowing a parent.
type MutationGuard struct {
	Credential auth.Credentials
	Args       authz.Args
}

func (sys *Sys) checkMutationGuardsLocked(guards []MutationGuard) error {
	if len(guards) > 1 {
		return types.ErrIAMActionNotAllowed
	}
	for _, guard := range guards {
		if guard.Credential.IsTemp() {
			// Temporary credentials (root/IAM/OIDC children) are authorized
			// through the typed STS branch after re-verifying the stored child
			// secret under the persistence lock, instead of being rejected
			// outright. This lets a root child perform the Admin operations its
			// owner capability allows without borrowing the parent identity.
			if !sys.checkTempMutationGuardLocked(guard.Credential, guard.Args) {
				return types.ErrIAMActionNotAllowed
			}
			continue
		}
		if guard.Credential.IsServiceAccount() {
			return types.ErrIAMActionNotAllowed
		}
		current := sys.rootCreds
		owner := guard.Credential.AccessKey == current.AccessKey
		if !owner {
			identity, ok := sys.iamUsersMap[guard.Credential.AccessKey]
			if !ok {
				return types.ErrIAMActionNotAllowed
			}
			current = identity.Credentials
		}
		if !current.IsValid() || current.Status == auth.AccountOff || current.IsTemp() || current.IsServiceAccount() || subtle.ConstantTimeCompare([]byte(current.SecretKey), []byte(guard.Credential.SecretKey)) != 1 {
			return types.ErrIAMActionNotAllowed
		}
		if owner {
			continue
		}
		policies, err := sys.policyDBGet(current.AccessKey, false)
		if err != nil {
			return types.ErrIAMActionNotAllowed
		}
		combined := iampolicy.Policy{Version: iampolicy.DefaultVersion}
		for _, name := range policies {
			if policy, ok := sys.iamPolicyDocsMap[name]; ok {
				combined.Statements = append(combined.Statements, policy.Statements...)
			}
		}
		if !authz.IsAllowed(combined, guard.Args) {
			return types.ErrIAMActionNotAllowed
		}
	}
	return nil
}

// checkTempMutationGuardLocked re-verifies a temporary credential under the
// persistence lock and authorizes it through the typed STS branch. The caller
// must hold the store write lock.
func (sys *Sys) checkTempMutationGuardLocked(cred auth.Credentials, args authz.Args) bool {
	child, ok := sys.iamUsersMap[cred.AccessKey]
	if !ok || !child.IsTemp() || !child.Credentials.IsValid() || child.SessionGeneration == "" {
		return false
	}
	if subtle.ConstantTimeCompare([]byte(child.Credentials.SecretKey), []byte(cred.SecretKey)) != 1 {
		return false
	}
	// Guard Args from newIAMMutationGuard omit Claims; always source session
	// policy, generation and policy names from the stored server-signed session
	// token so inner guards enforce the child's restrictions for root, IAM and
	// OIDC children alike. Fail closed on any missing/invalid token claim.
	if child.Credentials.SessionToken == "" {
		return false
	}
	tokClaims, err := serverauth.ExtractClaims(child.Credentials.SessionToken, sys.rootCreds.SecretKey)
	if err != nil {
		return false
	}
	m := tokClaims.Map()
	merged := make(map[string]interface{}, len(args.Claims)+len(m))
	for k, v := range args.Claims {
		merged[k] = v
	}
	for _, k := range []string{iampolicy.SessionPolicyName, ClaimSessionGeneration, ClaimParentKind, ClaimParentEpoch, ClaimProviderID, ClaimProviderRevision, sys.claimNameOpenID()} {
		if v, ok := m[k]; ok {
			merged[k] = v
		} else {
			delete(merged, k)
		}
	}
	// Session tokens store session-policy base64-encoded (see ClaimsFromToken);
	// evaluateSessionPolicy expects the decoded JSON policy document.
	if rawSp, ok := merged[iampolicy.SessionPolicyName]; ok {
		spStr, isStr := rawSp.(string)
		if !isStr {
			return false
		}
		spBytes, decErr := base64.StdEncoding.DecodeString(spStr)
		if decErr != nil {
			return false
		}
		merged[iampolicy.SessionPolicyName] = string(spBytes)
	}
	args.Claims = merged
	return sys.isAllowedSTSLocked(args, child.Credentials.ParentUser)
}

func (sys *Sys) ValidateMutationGuard(guard MutationGuard) error {
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.checkMutationGuardsLocked([]MutationGuard{guard})
}

type RelationshipsSnapshot struct {
	CoupledServiceCreation bool      `json:"coupledServiceCreation"`
	CoupledUsers           bool      `json:"coupledUsers"`
	CoupledServiceAccounts bool      `json:"coupledServiceAccounts"`
	CoupledGroups          bool      `json:"coupledGroups"`
	CoupledUserSecret      bool      `json:"coupledUserSecret"`
	Kind                   string    `json:"kind"`
	Target                 string    `json:"target"`
	State                  string    `json:"state"`
	CoupledBindings        bool      `json:"coupledBindings"`
	Revision               string    `json:"revision"`
	ExpiresAt              time.Time `json:"expiresAt"`
	NativeParent           string    `json:"nativeParent,omitempty"`
	AffectedAccessKeys     []string  `json:"affectedAccessKeys"`
}

// A process-keyed fingerprint binds the entire native IAM graph, including
// policy documents, inherited group permissions and child credential bytes.
// Any legacy mutation invalidates a draft. This deliberately prefers conflicts
// over missing an indirect permission/identity change. Caller holds store lock.
func (sys *Sys) nativeRelationshipsRevisionLocked() (string, error) {
	if len(sys.iamUsersMap)+len(sys.iamGroupsMap)+len(sys.iamUserPolicyMap)+len(sys.iamGroupPolicyMap)+len(sys.iamPolicyDocsMap)+len(sys.iamUserGroupMemberships) > 4096 {
		return "", types.ErrIAMActionNotAllowed
	}
	data, err := json.Marshal(struct {
		NativeIdentityEpoch uint64
		Users               map[string]UserIdentity
		Groups              map[string]GroupInfo
		UserPolicies        map[string]MappedPolicy
		GroupPolicies       map[string]MappedPolicy
		Policies            map[string]iampolicy.Policy
		Memberships         map[string]set.StringSet
	}{sys.nativeIdentityEpoch, sys.iamUsersMap, sys.iamGroupsMap, sys.iamUserPolicyMap, sys.iamGroupPolicyMap, sys.iamPolicyDocsMap, sys.iamUserGroupMemberships})
	if err != nil || len(data) > 4<<20 {
		return "", types.ErrIAMActionNotAllowed
	}
	data, err = canonicalGraphJSON(data)
	if err != nil {
		return "", types.ErrIAMActionNotAllowed
	}
	digest := hmac.New(sha256.New, bindingRevisionKey[:])
	digest.Write([]byte("native-relationships:v1\x00"))
	digest.Write(data)
	return hex.EncodeToString(digest.Sum(nil)), nil
}

// Caller holds store lock. Returned arrays are copied; no credential material
// leaves this function. Empty group impact is authoritative, absent is an error.
func (sys *Sys) nativeRelationshipsLocked(kind, target string, now time.Time) (RelationshipsSnapshot, error) {
	result := RelationshipsSnapshot{Kind: kind, Target: target, State: "known", CoupledServiceCreation: true, CoupledUsers: true, CoupledBindings: true, CoupledGroups: true, CoupledServiceAccounts: true, CoupledUserSecret: true, ExpiresAt: now.Add(30 * time.Second), AffectedAccessKeys: []string{}}
	if !ValidBindingName(target) {
		return result, types.ErrIAMActionNotAllowed
	}
	if len(sys.iamUsersMap)+len(sys.iamGroupsMap)+len(sys.iamPolicyDocsMap)+len(sys.iamUserGroupMemberships) > 4096 {
		return result, types.ErrIAMActionNotAllowed
	}
	parents := map[string]bool{}
	switch kind {
	case "user":
		credential, ok := sys.iamUsersMap[target]
		if !ok {
			return result, types.ErrNoSuchUser
		}
		if credential.IsTemp() || credential.IsServiceAccount() || target == sys.rootCreds.AccessKey {
			return result, types.ErrIAMActionNotAllowed
		}
		parents[target] = true
	case "group":
		group, ok := sys.iamGroupsMap[target]
		if !ok {
			return result, types.ErrNoSuchGroup
		}
		for _, member := range group.Members {
			credential, ok := sys.iamUsersMap[member]
			if !ok || credential.IsTemp() || credential.IsServiceAccount() {
				return result, types.ErrIAMActionNotAllowed
			}
			parents[member] = true
		}
		// Effective policy evaluation also consults this index. Include its
		// members conservatively even if a stale group description omitted one.
		for user, memberships := range sys.iamUserGroupMemberships {
			if memberships.Contains(target) {
				credential, ok := sys.iamUsersMap[user]
				if !ok || credential.IsTemp() || credential.IsServiceAccount() {
					return result, types.ErrIAMActionNotAllowed
				}
				parents[user] = true
			}
		}
	case "service-account":
		credential, ok := sys.iamUsersMap[target]
		if !ok {
			return result, types.ErrNoSuchUser
		}
		if !credential.IsServiceAccount() || credential.Credentials.ParentUser == "" {
			return result, types.ErrIAMActionNotAllowed
		}
		parent, ok := sys.iamUsersMap[credential.Credentials.ParentUser]
		if !ok || parent.IsTemp() || parent.IsServiceAccount() {
			return result, types.ErrIAMActionNotAllowed
		}
		result.NativeParent = credential.Credentials.ParentUser
		result.AffectedAccessKeys = append(result.AffectedAccessKeys, target)
	default:
		return result, types.ErrInvalidArgument
	}
	for key, credential := range sys.iamUsersMap {
		if parents[key] || (credential.Credentials.ParentUser != "" && parents[credential.Credentials.ParentUser]) {
			result.AffectedAccessKeys = append(result.AffectedAccessKeys, key)
		}
	}
	sort.Strings(result.AffectedAccessKeys)
	revision, err := sys.nativeRelationshipTokenLocked(kind, target, result.ExpiresAt)
	if err != nil {
		return result, err
	}
	result.Revision = revision
	return result, nil
}

// Bind query identity and server-issued expiry to the graph fingerprint. A
// requester cannot extend a draft lifetime by editing its signed expiry header.
func (sys *Sys) nativeRelationshipTokenLocked(kind, target string, expires time.Time) (string, error) {
	graph, err := sys.nativeRelationshipsRevisionLocked()
	if err != nil {
		return "", err
	}
	return bindingsRevision("native-relationships:"+kind, target, []string{graph, expires.UTC().Format(time.RFC3339Nano)}, nil), nil
}

// IAM policy ActionSet/ResourceSet marshal map-backed sets as arrays in random
// order. Normalize only fields with known set semantics: credential groups,
// group members and policy action/resource/condition alternatives. Statement
// ordering and any unknown arrays retain their original ordering.
func canonicalGraphJSON(data []byte) ([]byte, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	var canonicalize func(any, []string) error
	canonicalize = func(value any, path []string) error {
		switch typed := value.(type) {
		case map[string]any:
			for key, item := range typed {
				if err := canonicalize(item, append(append([]string{}, path...), key)); err != nil {
					return err
				}
			}
		case []any:
			type encodedValue struct {
				value   any
				encoded string
			}
			encoded := make([]encodedValue, len(typed))
			for index, item := range typed {
				if err := canonicalize(item, append(append([]string{}, path...), "[]")); err != nil {
					return err
				}
				data, err := json.Marshal(item)
				if err != nil {
					return err
				}
				encoded[index] = encodedValue{item, string(data)}
			}
			if graphArrayIsSet(path) {
				sort.Slice(encoded, func(i, j int) bool { return encoded[i].encoded < encoded[j].encoded })
			}
			for index, item := range encoded {
				typed[index] = item.value
			}
		}
		return nil
	}
	if err := canonicalize(value, nil); err != nil {
		return nil, err
	}
	return json.Marshal(value)
}

func graphArrayIsSet(path []string) bool {
	if len(path) == 3 && (path[0] == "Users" && path[2] == "groups" || path[0] == "Groups" && path[2] == "members") {
		return true
	}
	if len(path) == 5 && path[0] == "Policies" && path[2] == "Statement" && path[3] == "[]" && (path[4] == "Action" || path[4] == "Resource") {
		return true
	}
	return len(path) == 7 && path[0] == "Policies" && path[2] == "Statement" && path[3] == "[]" && path[4] == "Condition"
}

var ErrRelationshipCommitted = errors.New("IAM mutation committed but acknowledgement incomplete")

type RelationshipMutationResult struct {
	Outcome  string                `json:"outcome"`
	Bindings BindingSnapshot       `json:"bindings"`
	Impact   RelationshipsSnapshot `json:"impact"`
}

// Caller may only replace direct named bindings. Both the legacy binding CAS
// and authoritative identity graph token are checked under the same write lock.
func (sys *Sys) ReplaceNativeRelationshipBindings(kind, target, bindingRevision, impactRevision string, expires time.Time, policies []string, guard MutationGuard) (RelationshipMutationResult, error) {
	var result RelationshipMutationResult
	policies, err := canonicalBindings(policies)
	if err != nil {
		return result, err
	}
	if !sys.Initialized() {
		return result, types.ErrServerNotInitialized
	}
	sys.store.lock()
	defer sys.store.unlock()
	if err := sys.checkMutationGuardsLocked([]MutationGuard{guard}); err != nil {
		return result, err
	}
	list := guard
	list.Args.Action = iampolicy.ListUsersAdminAction
	if err := sys.checkMutationGuardsLocked([]MutationGuard{list}); err != nil {
		return result, err
	}
	detail := guard
	detail.Args.Action = iampolicy.GetUserAdminAction
	if kind == "group" {
		detail.Args.Action = iampolicy.GetGroupAdminAction
	}
	if err := sys.checkMutationGuardsLocked([]MutationGuard{detail}); err != nil {
		return result, err
	}
	now := time.Now().UTC()
	if !expires.After(now) || expires.After(now.Add(30*time.Second)) {
		return result, ErrBindingConflict
	}
	currentToken, err := sys.nativeRelationshipTokenLocked(kind, target, expires)
	if err != nil {
		return result, err
	}
	if currentToken != impactRevision {
		return result, ErrBindingConflict
	}
	current, err := sys.nativeBindingsLocked(kind, target)
	if err != nil {
		return result, err
	}
	if current.Revision != bindingRevision {
		return result, ErrBindingConflict
	}
	impact, err := sys.nativeRelationshipsLocked(kind, target, now)
	if err != nil {
		return result, err
	}
	if err := sys.policyDBSet(target, strings.Join(policies, ","), RegularUser, kind == "group"); err != nil {
		return result, err
	}
	result.Bindings, err = sys.nativeBindingsLocked(kind, target)
	if err != nil {
		return result, ErrRelationshipCommitted
	}
	// Binding changes do not alter relationship membership. The impact contains
	// the exact pre-commit affected principals, with a fresh post-commit graph token.
	impact.Revision, err = sys.nativeRelationshipTokenLocked(kind, target, impact.ExpiresAt)
	if err != nil {
		return result, ErrRelationshipCommitted
	}
	result.Impact = impact
	result.Outcome = "confirmed"
	return result, nil
}

type RelationshipGroupRequest struct {
	Action  string   `json:"action"`
	Target  string   `json:"target"`
	Members []string `json:"members,omitempty"`
}

type RelationshipGroupInfo struct {
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Members  []string `json:"members"`
	Policies []string `json:"policies"`
}

type RelationshipGroupResult struct {
	Outcome string                `json:"outcome"`
	Group   RelationshipGroupInfo `json:"group"`
	Impact  RelationshipsSnapshot `json:"impact"`
}

func RelationshipGroupAction(action string) (iampolicy.AdminAction, bool) {
	switch action {
	case "group.add-members":
		return iampolicy.AddUserToGroupAdminAction, true
	case "group.remove-members", "group.delete":
		return iampolicy.RemoveUserFromGroupAdminAction, true
	case "group.enable":
		return iampolicy.EnableGroupAdminAction, true
	case "group.disable":
		return iampolicy.DisableGroupAdminAction, true
	default:
		return "", false
	}
}

func DecodeRelationshipGroupBody(data []byte) (RelationshipGroupRequest, error) {
	var result RelationshipGroupRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	seen := map[string]bool{}
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return result, types.ErrInvalidArgument
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return result, types.ErrInvalidArgument
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return result, types.ErrInvalidArgument
		}
		seen[name] = true
		switch name {
		case "action":
			err = decoder.Decode(&result.Action)
		case "target":
			err = decoder.Decode(&result.Target)
		case "members":
			err = decoder.Decode(&result.Members)
		default:
			return result, types.ErrInvalidArgument
		}
		if err != nil {
			return result, types.ErrInvalidArgument
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF || !seen["action"] || !seen["target"] {
		return result, types.ErrInvalidArgument
	}
	action, ok := RelationshipGroupAction(result.Action)
	if !ok || action == "" || !ValidBindingName(result.Target) {
		return result, types.ErrInvalidArgument
	}
	membership := result.Action == "group.add-members" || result.Action == "group.remove-members"
	if membership && len(result.Members) == 0 {
		return result, types.ErrInvalidArgument
	}
	if !membership && len(result.Members) != 0 {
		return result, types.ErrInvalidArgument
	}
	members, err := canonicalBindings(result.Members)
	if err != nil {
		return result, err
	}
	result.Members = members
	return result, nil
}

func (sys *Sys) MutateNativeRelationshipGroup(ctx context.Context, args RelationshipGroupRequest, revision string, expires time.Time, guard MutationGuard) (RelationshipGroupResult, error) {
	var result RelationshipGroupResult
	action, ok := RelationshipGroupAction(args.Action)
	if !ok || !ValidBindingName(args.Target) {
		return result, types.ErrInvalidArgument
	}
	// Enforce the same body constraints for non-HTTP callers/tests.
	encoded, _ := json.Marshal(args)
	validated, err := DecodeRelationshipGroupBody(encoded)
	if err != nil {
		return result, err
	}
	args = validated
	if !sys.Initialized() {
		return result, types.ErrServerNotInitialized
	}
	sys.store.lock()
	defer sys.store.unlock()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	for _, permission := range []iampolicy.AdminAction{action, iampolicy.GetGroupAdminAction, iampolicy.ListUsersAdminAction} {
		checked := guard
		checked.Args.Action = iampolicy.Action(permission)
		if err := sys.checkMutationGuardsLocked([]MutationGuard{checked}); err != nil {
			return result, err
		}
	}
	now := time.Now().UTC()
	if !expires.After(now) || expires.After(now.Add(30*time.Second)) {
		return result, ErrBindingConflict
	}
	token, err := sys.nativeRelationshipTokenLocked("group", args.Target, expires)
	if err != nil {
		return result, err
	}
	if token != revision {
		return result, ErrBindingConflict
	}
	before, err := sys.nativeRelationshipsLocked("group", args.Target, now)
	if err != nil {
		return result, err
	}
	group := sys.iamGroupsMap[args.Target]
	group.Members = append([]string{}, group.Members...)
	for _, member := range args.Members {
		credential, ok := sys.iamUsersMap[member]
		if !ok {
			return result, types.ErrNoSuchUser
		}
		if credential.IsTemp() || credential.IsServiceAccount() {
			return result, types.ErrIAMActionNotAllowed
		}
	}
	policies := append([]string{}, sys.iamGroupPolicyMap[args.Target].toSlice()...)
	sort.Strings(policies)
	if args.Action == "group.delete" {
		if len(group.Members) != 0 {
			return result, types.ErrGroupNotEmpty
		}
		if err := sys.store.deleteMappedPolicy(ctx, args.Target, RegularUser, true); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
			return result, err
		}
		// Reflect the first persisted step even if group deletion later fails.
		delete(sys.iamGroupPolicyMap, args.Target)
		if err := sys.store.deleteGroupInfo(ctx, args.Target); err != nil && !errors.Is(err, types.ErrNoSuchGroup) {
			return result, ErrRelationshipCommitted
		}
		delete(sys.iamGroupsMap, args.Target)
		sys.nativeIdentityEpoch++
		for user, membership := range sys.iamUserGroupMemberships {
			if membership.Contains(args.Target) {
				membership.Remove(args.Target)
				sys.iamUserGroupMemberships[user] = membership
			}
		}
		result.Group = RelationshipGroupInfo{Name: args.Target, Status: "deleted", Members: []string{}, Policies: []string{}}
	} else {
		members := set.CreateStringSet(group.Members...)
		switch args.Action {
		case "group.add-members":
			for _, member := range args.Members {
				members.Add(member)
			}
		case "group.remove-members":
			for _, member := range args.Members {
				members.Remove(member)
			}
		case "group.enable":
			group.Status = StatusEnabled
		case "group.disable":
			group.Status = StatusDisabled
		}
		group.Members = members.ToSlice()
		sort.Strings(group.Members)
		if err := sys.store.saveGroupInfo(ctx, args.Target, group); err != nil {
			return result, err
		}
		sys.iamGroupsMap[args.Target] = group
		for _, member := range args.Members {
			membership := sys.iamUserGroupMemberships[member]
			if membership == nil {
				membership = set.CreateStringSet()
			}
			if args.Action == "group.add-members" {
				membership.Add(args.Target)
			} else {
				membership.Remove(args.Target)
			}
			sys.iamUserGroupMemberships[member] = membership
		}
		result.Group = RelationshipGroupInfo{Name: args.Target, Status: group.Status, Members: append([]string{}, group.Members...), Policies: policies}
	}
	impact := before
	if args.Action != "group.delete" {
		after, err := sys.nativeRelationshipsLocked("group", args.Target, now)
		if err != nil {
			return result, ErrRelationshipCommitted
		}
		affected := set.CreateStringSet(before.AffectedAccessKeys...)
		for _, key := range after.AffectedAccessKeys {
			affected.Add(key)
		}
		impact.AffectedAccessKeys = affected.ToSlice()
		sort.Strings(impact.AffectedAccessKeys)
		if impact.AffectedAccessKeys == nil {
			impact.AffectedAccessKeys = []string{}
		}
	}
	impact.Revision, err = sys.nativeRelationshipTokenLocked("group", args.Target, impact.ExpiresAt)
	if err != nil {
		return result, ErrRelationshipCommitted
	}
	result.Impact = impact
	result.Outcome = "confirmed"
	return result, nil
}

type RelationshipUserRequest struct {
	Action string `json:"action"`
	Target string `json:"target"`
}

type RelationshipUserInfo struct {
	AccessKey string `json:"accessKey"`
	Status    string `json:"status"`
}

type RelationshipUserResult struct {
	Outcome string                `json:"outcome"`
	User    RelationshipUserInfo  `json:"user"`
	Impact  RelationshipsSnapshot `json:"impact"`
}

func RelationshipUserAction(action string) (iampolicy.AdminAction, bool) {
	switch action {
	case "user.enable":
		return iampolicy.EnableUserAdminAction, true
	case "user.disable":
		return iampolicy.DisableUserAdminAction, true
	case "user.delete":
		return iampolicy.DeleteUserAdminAction, true
	}
	return "", false
}

func DecodeRelationshipUserBody(data []byte) (RelationshipUserRequest, error) {
	var result RelationshipUserRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return result, types.ErrInvalidArgument
	}
	seen := map[string]bool{}
	for decoder.More() {
		key, err := decoder.Token()
		name, ok := key.(string)
		if err != nil || !ok || seen[name] {
			return result, types.ErrInvalidArgument
		}
		seen[name] = true
		switch name {
		case "action":
			err = decoder.Decode(&result.Action)
		case "target":
			err = decoder.Decode(&result.Target)
		default:
			return result, types.ErrInvalidArgument
		}
		if err != nil {
			return result, types.ErrInvalidArgument
		}
	}
	end, err := decoder.Token()
	_, valid := RelationshipUserAction(result.Action)
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF || !valid || !ValidBindingName(result.Target) || !seen["action"] || !seen["target"] {
		return result, types.ErrInvalidArgument
	}
	return result, nil
}

func (sys *Sys) MutateNativeRelationshipUser(ctx context.Context, args RelationshipUserRequest, revision string, expires time.Time, guard MutationGuard) (RelationshipUserResult, error) {
	var result RelationshipUserResult
	data, _ := json.Marshal(args)
	args, err := DecodeRelationshipUserBody(data)
	if err != nil {
		return result, err
	}
	if !sys.Initialized() {
		return result, types.ErrServerNotInitialized
	}
	err = sys.withParentLock(ctx, "iam:"+args.Target, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		if err := lockCtx.Err(); err != nil {
			return err
		}
		action, _ := RelationshipUserAction(args.Action)
		for _, permission := range []iampolicy.AdminAction{action, iampolicy.GetUserAdminAction, iampolicy.ListUsersAdminAction} {
			checked := guard
			checked.Args.Action = iampolicy.Action(permission)
			if err := sys.checkMutationGuardsLocked([]MutationGuard{checked}); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		if !expires.After(now) || expires.After(now.Add(30*time.Second)) {
			return ErrBindingConflict
		}
		token, err := sys.nativeRelationshipTokenLocked("user", args.Target, expires)
		if err != nil {
			return err
		}
		if token != revision {
			return ErrBindingConflict
		}
		before, err := sys.nativeRelationshipsLocked("user", args.Target, now)
		if err != nil {
			return err
		}
		credential := sys.iamUsersMap[args.Target]
		if credential.Credentials.ParentUser != "" {
			return types.ErrIAMActionNotAllowed
		}
		// Every action needs an authoritative child set, including status changes:
		// malformed linked regular credentials do not obey service/STS parent rules.
		children := []string{}
		for key, child := range sys.iamUsersMap {
			if child.Credentials.ParentUser == args.Target {
				if !child.IsTemp() && !child.IsServiceAccount() {
					return types.ErrIAMActionNotAllowed
				}
				children = append(children, key)
			}
		}
		sort.Strings(children)
		if args.Action == "user.delete" {
			// Preflight the full cascade before the first persistence call. Group detail
			// and effective membership index may diverge; remove both representations.
			groups := []string{}
			for name, group := range sys.iamGroupsMap {
				present := sys.iamUserGroupMemberships[args.Target].Contains(name)
				for _, member := range group.Members {
					present = present || member == args.Target
				}
				if present {
					groups = append(groups, name)
				}
			}
			sort.Strings(groups)
			for _, name := range groups {
				group := sys.iamGroupsMap[name]
				members := []string{}
				for _, member := range group.Members {
					if member != args.Target {
						members = append(members, member)
					}
				}
				group.Members = members
				if err := sys.store.saveGroupInfo(lockCtx, name, group); err != nil {
					return ErrRelationshipCommitted
				}
				sys.iamGroupsMap[name] = group
				sys.nativeIdentityEpoch++
				sys.iamUserGroupMemberships[args.Target].Remove(name)
			}
			for _, key := range children {
				kind := ServiceAccountUser
				if sys.iamUsersMap[key].IsTemp() {
					kind = STSUser
				}
				mappingKind := RegularUser
				if kind == STSUser {
					mappingKind = STSUser
				}
				if _, mapped := sys.iamUserPolicyMap[key]; mapped {
					if err := sys.store.deleteMappedPolicy(lockCtx, key, mappingKind, false); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
						return ErrRelationshipCommitted
					}
					delete(sys.iamUserPolicyMap, key)
					sys.nativeIdentityEpoch++
				}
				if err := sys.store.deleteUserIdentity(lockCtx, key, kind); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
					if kind == STSUser {
						// Prevent lazy reload from resurrecting a child whose durable
						// deletion failed, while retaining memory for partial reporting.
						sys.denyTempGenerationLocked(key, sys.iamUsersMap[key].SessionGeneration, sys.iamUsersMap[key].Credentials.Expiration)
					}
					return ErrRelationshipCommitted
				}
				delete(sys.iamUsersMap, key)
				sys.nativeIdentityEpoch++
				delete(sys.iamUserPolicyMap, key)
				delete(sys.iamUserGroupMemberships, key)
			}
			if err := sys.store.deleteMappedPolicy(lockCtx, args.Target, RegularUser, false); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
				return ErrRelationshipCommitted
			}
			delete(sys.iamUserPolicyMap, args.Target)
			sys.nativeIdentityEpoch++
			if err := sys.store.deleteUserIdentity(lockCtx, args.Target, RegularUser); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
				return ErrRelationshipCommitted
			}
			delete(sys.iamUsersMap, args.Target)
			sys.nativeIdentityEpoch++
			delete(sys.iamUserGroupMemberships, args.Target)
			result.User = RelationshipUserInfo{AccessKey: args.Target, Status: "deleted"}
		} else {
			credential.Credentials.Status = auth.AccountOn
			status := "enabled"
			if args.Action == "user.disable" {
				credential.Credentials.Status = auth.AccountOff
				status = "disabled"
			}
			// Rotate ParentEpoch on status transitions so sessions issued before the
			// transition can never revive on re-enable, without deleting child records
			// (their impact remains visible in AffectedAccessKeys).
			epoch, err := newParentEpoch()
			if err != nil {
				return err
			}
			credential.ParentEpoch = epoch
			if err := sys.store.saveUserIdentity(lockCtx, args.Target, RegularUser, credential); err != nil {
				return ErrRelationshipCommitted
			}
			sys.iamUsersMap[args.Target] = credential
			sys.bumpRevisionLocked()
			sys.nativeIdentityEpoch++
			result.User = RelationshipUserInfo{AccessKey: args.Target, Status: status}
			after, err := sys.nativeRelationshipsLocked("user", args.Target, now)
			if err != nil {
				return ErrRelationshipCommitted
			}
			seen := map[string]bool{}
			for _, key := range before.AffectedAccessKeys {
				seen[key] = true
			}
			for _, key := range after.AffectedAccessKeys {
				seen[key] = true
			}
			before.AffectedAccessKeys = []string{}
			for key := range seen {
				before.AffectedAccessKeys = append(before.AffectedAccessKeys, key)
			}
			sort.Strings(before.AffectedAccessKeys)
		}
		before.Revision, err = sys.nativeRelationshipTokenLocked("user", args.Target, before.ExpiresAt)
		if err != nil {
			return ErrRelationshipCommitted
		}
		result.Impact = before
		result.Outcome = "confirmed"
		return nil
	})
	return result, err
}

type RelationshipServiceRequest struct {
	Action       string `json:"action"`
	Target       string `json:"target"`
	NewSecretKey string `json:"newSecretKey,omitempty"`
	Policy       string `json:"policy,omitempty"`
}

type RelationshipServiceInfo struct {
	AccessKey     string `json:"accessKey"`
	ParentUser    string `json:"parentUser"`
	Status        string `json:"status"`
	ImpliedPolicy bool   `json:"impliedPolicy"`
	Policy        string `json:"policy"`
}

type RelationshipServiceResult struct {
	Outcome        string                  `json:"outcome"`
	ServiceAccount RelationshipServiceInfo `json:"serviceAccount"`
	Impact         RelationshipsSnapshot   `json:"impact"`
}

func RelationshipServiceAction(action string) (iampolicy.AdminAction, bool) {
	switch action {
	case "service-account.enable", "service-account.disable", "service-account.rotate", "service-account.policy":
		return iampolicy.UpdateServiceAccountAdminAction, true
	case "service-account.delete":
		return iampolicy.RemoveServiceAccountAdminAction, true
	default:
		return "", false
	}
}

func DecodeRelationshipServiceBody(data []byte) (RelationshipServiceRequest, error) {
	var result RelationshipServiceRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	seen := map[string]bool{}
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return result, types.ErrInvalidArgument
	}
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return result, types.ErrInvalidArgument
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return result, types.ErrInvalidArgument
		}
		seen[name] = true
		switch name {
		case "action":
			err = decoder.Decode(&result.Action)
		case "target":
			err = decoder.Decode(&result.Target)
		case "newSecretKey":
			err = decoder.Decode(&result.NewSecretKey)
		case "policy":
			err = decoder.Decode(&result.Policy)
		default:
			return result, types.ErrInvalidArgument
		}
		if err != nil {
			return result, types.ErrInvalidArgument
		}
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(any)) != io.EOF || !seen["action"] || !seen["target"] || !ValidBindingName(result.Target) {
		return result, types.ErrInvalidArgument
	}
	if _, ok := RelationshipServiceAction(result.Action); !ok {
		return result, types.ErrInvalidArgument
	}
	switch result.Action {
	case "service-account.rotate":
		if !ValidSelfSecret(result.NewSecretKey) || !seen["newSecretKey"] || seen["policy"] {
			return result, types.ErrInvalidArgument
		}
	case "service-account.policy":
		if result.Policy == "" || len(result.Policy) > 16*1024 || !seen["policy"] || seen["newSecretKey"] {
			return result, types.ErrInvalidArgument
		}
	default:
		if seen["newSecretKey"] || seen["policy"] {
			return result, types.ErrInvalidArgument
		}
	}
	return result, nil
}

func (sys *Sys) nativePolicyAllowsLocked(args authz.Args) bool {
	if args.AccountName == sys.rootCreds.AccessKey {
		return sys.rootCreds.IsValid()
	}
	credential, ok := sys.iamUsersMap[args.AccountName]
	if !ok || !credential.IsValid() || credential.IsTemp() || credential.IsServiceAccount() {
		return false
	}
	policies, err := sys.policyDBGet(args.AccountName, false)
	if err != nil {
		return false
	}
	combined := iampolicy.Policy{Version: iampolicy.DefaultVersion}
	for _, name := range policies {
		if policy, ok := sys.iamPolicyDocsMap[name]; ok {
			combined.Statements = append(combined.Statements, policy.Statements...)
		}
	}
	args.IsOwner = false
	args.DenyOnly = false
	return authz.IsAllowed(combined, args)
}

func (sys *Sys) serviceInfoFromCredential(credential auth.Credentials) (RelationshipServiceInfo, error) {
	result := RelationshipServiceInfo{AccessKey: credential.AccessKey, ParentUser: credential.ParentUser, Status: credential.Status, ImpliedPolicy: true, Policy: ""}
	// Existing inherited/embedded restriction must remain visible and unmodified
	// for status/secret changes; reject malformed tokens instead of implying full
	// inherited permissions. Neither token nor secret is returned.
	claims, err := serverauth.ExtractClaims(credential.SessionToken, sys.rootCreds.SecretKey)
	if err != nil {
		return result, types.ErrIAMActionNotAllowed
	}
	parent, ok := claims.Lookup(ParentClaim)
	if !ok || parent != credential.ParentUser {
		return result, types.ErrIAMActionNotAllowed
	}
	kind, ok := claims.Lookup(sys.claimNameSA())
	if !ok {
		return result, types.ErrIAMActionNotAllowed
	}
	if kind == "inherited-policy" {
		return result, nil
	}
	if kind != "embedded-policy" {
		return result, types.ErrIAMActionNotAllowed
	}
	encoded, ok := claims.Lookup(iampolicy.SessionPolicyName)
	if !ok {
		return result, types.ErrIAMActionNotAllowed
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(data) > 16*1024 {
		return result, types.ErrIAMActionNotAllowed
	}
	policy, err := iampolicy.ParseConfig(bytes.NewReader(data))
	if err != nil || policy.Version == "" {
		return result, types.ErrIAMActionNotAllowed
	}
	canonical, err := json.Marshal(policy)
	if err != nil {
		return result, types.ErrIAMActionNotAllowed
	}
	result.Policy = string(canonical)
	result.ImpliedPolicy = false
	return result, nil
}

func (sys *Sys) MutateNativeRelationshipServiceAccount(ctx context.Context, args RelationshipServiceRequest, revision string, expires time.Time, guard MutationGuard) (RelationshipServiceResult, error) {
	var result RelationshipServiceResult
	data, _ := json.Marshal(args)
	args, err := DecodeRelationshipServiceBody(data)
	if err != nil {
		return result, err
	}
	action, _ := RelationshipServiceAction(args.Action)
	if !sys.Initialized() {
		return result, types.ErrServerNotInitialized
	}
	sys.store.lock()
	defer sys.store.unlock()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	for _, permission := range []iampolicy.AdminAction{action, iampolicy.GetUserAdminAction, iampolicy.ListUsersAdminAction, iampolicy.ListServiceAccountsAdminAction} {
		checked := guard
		checked.Args.Action = iampolicy.Action(permission)
		if err := sys.checkMutationGuardsLocked([]MutationGuard{checked}); err != nil {
			return result, err
		}
	}
	now := time.Now().UTC()
	if !expires.After(now) || expires.After(now.Add(30*time.Second)) {
		return result, ErrBindingConflict
	}
	token, err := sys.nativeRelationshipTokenLocked("service-account", args.Target, expires)
	if err != nil {
		return result, err
	}
	if token != revision {
		return result, ErrBindingConflict
	}
	impact, err := sys.nativeRelationshipsLocked("service-account", args.Target, now)
	if err != nil {
		return result, err
	}
	credential := sys.iamUsersMap[args.Target]
	info, err := sys.serviceInfoFromCredential(credential.Credentials)
	if err != nil {
		return result, err
	}
	if args.Action == "service-account.policy" {
		// The legacy escalation helper probes literal action/resource examples;
		// it cannot prove subset containment for arbitrary wildcards/conditions.
		// Only root or the authoritative parent can change this restriction. Other
		// native administrators retain status/secret/delete capabilities, but cannot
		// delegate the parent's data authority through a child policy.
		if guard.Credential.AccessKey != sys.rootCreds.AccessKey && guard.Credential.AccessKey != credential.Credentials.ParentUser {
			return result, types.ErrIAMActionNotAllowed
		}
		policy, err := iampolicy.ParseConfig(strings.NewReader(args.Policy))
		if err != nil || policy.Version == "" || policy.Validate() != nil {
			return result, types.ErrInvalidArgument
		}
		callerArgs := guard.Args
		callerArgs.IsOwner = guard.Credential.AccessKey == sys.rootCreds.AccessKey
		if err := validateSubPolicyEscalationWith(callerArgs, policy, sys.nativePolicyAllowsLocked); err != nil {
			return result, types.ErrIAMActionNotAllowed
		}
		parentArgs := guard.Args
		parentArgs.AccountName = credential.Credentials.ParentUser
		parentArgs.IsOwner = false
		if err := validateSubPolicyEscalationWith(parentArgs, policy, sys.nativePolicyAllowsLocked); err != nil {
			return result, types.ErrIAMActionNotAllowed
		}
		policyBytes, err := json.Marshal(policy)
		if err != nil || len(policyBytes) > 16*1024 {
			return result, types.ErrInvalidArgument
		}
		metadata := map[string]interface{}{ParentClaim: credential.Credentials.ParentUser, sys.claimNameSA(): "embedded-policy", iampolicy.SessionPolicyName: base64.StdEncoding.EncodeToString(policyBytes)}
		credential.Credentials.SessionToken, err = serverauth.JWTSignWithAccessKey(args.Target, metadata, sys.rootCreds.SecretKey)
		if err != nil {
			return result, err
		}
	} else if args.Action == "service-account.rotate" {
		if args.NewSecretKey == credential.Credentials.SecretKey {
			return result, types.ErrInvalidArgument
		}
		credential.Credentials.SecretKey = args.NewSecretKey
	} else if args.Action == "service-account.enable" {
		credential.Credentials.Status = auth.AccountOn
	} else if args.Action == "service-account.disable" {
		credential.Credentials.Status = auth.AccountOff
	}
	if args.Action == "service-account.delete" {
		// Legacy PolicyDBSet persists direct service mappings in RegularUser.
		// Remove them before freeing the key for reuse by another identity.
		if err := sys.store.deleteMappedPolicy(ctx, args.Target, RegularUser, false); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
			return result, ErrRelationshipCommitted
		}
		delete(sys.iamUserPolicyMap, args.Target)
		sys.nativeIdentityEpoch++
		if err := sys.store.deleteUserIdentity(ctx, args.Target, ServiceAccountUser); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
			return result, ErrRelationshipCommitted
		}
		delete(sys.iamUsersMap, args.Target)
		sys.nativeIdentityEpoch++
		delete(sys.iamUserPolicyMap, args.Target)
		delete(sys.iamUserGroupMemberships, args.Target)
		info.Status = "deleted"
	} else {
		if err := sys.store.saveUserIdentity(ctx, args.Target, ServiceAccountUser, credential); err != nil {
			return result, err
		}
		sys.iamUsersMap[args.Target] = credential
		info, err = sys.serviceInfoFromCredential(credential.Credentials)
		if err != nil {
			return result, ErrRelationshipCommitted
		}
	}
	impact.Revision, err = sys.nativeRelationshipTokenLocked("service-account", args.Target, impact.ExpiresAt)
	if err != nil {
		return result, ErrRelationshipCommitted
	}
	result.ServiceAccount = info
	result.Impact = impact
	result.Outcome = "confirmed"
	return result, nil
}

// Replace only the authoritative current secret. The binding fingerprint also
// covers target secret/status and membership; graph condition covers children.
func (sys *Sys) RotateNativeRelationshipUserSecret(ctx context.Context, target, bindingRevision, impactRevision string, expires time.Time, secret string, guard MutationGuard) (RelationshipMutationResult, error) {
	var result RelationshipMutationResult
	if !sys.Initialized() {
		return result, types.ErrServerNotInitialized
	}
	if !ValidBindingName(target) || !ValidSelfSecret(secret) {
		return result, types.ErrInvalidArgument
	}
	err := sys.withParentLock(ctx, "iam:"+target, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		if err := lockCtx.Err(); err != nil {
			return err
		}
		for _, action := range []iampolicy.AdminAction{iampolicy.CreateUserAdminAction, iampolicy.ListUsersAdminAction, iampolicy.GetUserAdminAction} {
			checked := guard
			checked.Args.Action = iampolicy.Action(action)
			if err := sys.checkMutationGuardsLocked([]MutationGuard{checked}); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		if !expires.After(now) || expires.After(now.Add(30*time.Second)) {
			return ErrBindingConflict
		}
		token, err := sys.nativeRelationshipTokenLocked("user", target, expires)
		if err != nil {
			return err
		}
		if token != impactRevision {
			return ErrBindingConflict
		}
		binding, err := sys.nativeBindingsLocked("user", target)
		if err != nil {
			return err
		}
		if binding.Revision != bindingRevision {
			return ErrBindingConflict
		}
		impact, err := sys.nativeRelationshipsLocked("user", target, now)
		if err != nil {
			return err
		}
		credential := sys.iamUsersMap[target]
		if credential.Credentials.SecretKey == secret {
			return types.ErrInvalidArgument
		}
		credential.Credentials.SecretKey = secret
		// Rotate the parent epoch and purge temporary children so a rotated
		// secret revokes existing sessions instead of leaving them valid.
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		credential.ParentEpoch = epoch
		if err := sys.store.saveUserIdentity(lockCtx, target, RegularUser, credential); err != nil {
			return err
		}
		sys.iamUsersMap[target] = credential
		var children []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == target {
				children = append(children, k)
			}
		}
		for _, k := range children {
			if _, purgeErr := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); purgeErr != nil {
				sys.logger.LogIf(sys.ctx, purgeErr)
			}
		}
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		result.Bindings, err = sys.nativeBindingsLocked("user", target)
		if err != nil {
			return ErrRelationshipCommitted
		}
		impact.Revision, err = sys.nativeRelationshipTokenLocked("user", target, impact.ExpiresAt)
		if err != nil {
			return ErrRelationshipCommitted
		}
		result.Impact = impact
		result.Outcome = "confirmed"
		return nil
	})
	return result, err
}

// The epoch is process-local: in-flight requests cannot survive a restart.
// It prevents native delete/recreate ABA even when credentials are identical.
type ServiceCreationProof struct {
	epoch       uint64
	actor       auth.Credentials
	parent      string
	fingerprint string
	Revision    string
	Expires     time.Time
}

func (sys *Sys) CaptureNativeServiceCreation(actor auth.Credentials) (ServiceCreationProof, error) {
	sys.store.rlock()
	defer sys.store.runlock()
	proof := ServiceCreationProof{epoch: sys.nativeIdentityEpoch, actor: actor}
	// Authentication is fresh here; authorization is repeated after decoding.
	guard := MutationGuard{Credential: actor, Args: authz.Args{AccountName: actor.AccessKey, DenyOnly: true}}
	if err := sys.checkMutationGuardsLocked([]MutationGuard{guard}); err != nil {
		return proof, err
	}
	return proof, nil
}

func (sys *Sys) CaptureNativeServiceParent(proof ServiceCreationProof, parent string) (ServiceCreationProof, error) {
	sys.store.rlock()
	defer sys.store.runlock()
	credential, ok := sys.iamUsersMap[parent]
	if proof.epoch != sys.nativeIdentityEpoch || !ok || parent == sys.rootCreds.AccessKey || !credential.IsValid() || credential.Credentials.Status == auth.AccountOff || credential.IsTemp() || credential.IsServiceAccount() || credential.Credentials.ParentUser != "" {
		return proof, types.ErrIAMActionNotAllowed
	}
	proof.parent = parent
	proof.fingerprint = bindingsRevision("service-create-parent", parent, nil, credential)
	return proof, nil
}

// CreateNativeServiceAccount implements the exported API.
func (sys *Sys) CreateNativeServiceAccount(ctx context.Context, proof ServiceCreationProof, groups []string, opts NewServiceAccountOpts, guard MutationGuard, callerArgs authz.Args) (auth.Credentials, error) {
	var policyBuf []byte
	if opts.SessionPolicy != nil {
		if err := opts.SessionPolicy.Validate(); err != nil {
			return auth.Credentials{}, err
		}
		var err error
		policyBuf, err = json.Marshal(opts.SessionPolicy)
		if err != nil {
			return auth.Credentials{}, err
		}
		if len(policyBuf) > 16*humanize.KiByte {
			return auth.Credentials{}, types.ErrInvalidArgument
		}
	}
	sys.store.lock()
	defer sys.store.unlock()
	if err := ctx.Err(); err != nil {
		return auth.Credentials{}, err
	}
	if err := sys.checkMutationGuardsLocked([]MutationGuard{guard}); err != nil {
		return auth.Credentials{}, err
	}
	if proof.Revision != "" {
		now := time.Now().UTC()
		if !proof.Expires.After(now) || proof.Expires.After(now.Add(30*time.Second)) {
			return auth.Credentials{}, ErrBindingConflict
		}
		token, err := sys.nativeRelationshipTokenLocked("user", proof.parent, proof.Expires)
		if err != nil {
			return auth.Credentials{}, err
		}
		if token != proof.Revision {
			return auth.Credentials{}, ErrBindingConflict
		}
	}
	if proof.epoch != sys.nativeIdentityEpoch || guard.Credential.AccessKey != proof.actor.AccessKey || guard.Credential.SecretKey != proof.actor.SecretKey || proof.parent == "" || callerArgs.AccountName != proof.actor.AccessKey {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}
	parent, ok := sys.iamUsersMap[proof.parent]
	if !ok || proof.fingerprint != bindingsRevision("service-create-parent", proof.parent, nil, parent) {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}
	if err := validateSubPolicyEscalationWith(callerArgs, opts.SessionPolicy, sys.nativePolicyAllowsLocked); err != nil {
		return auth.Credentials{}, types.ErrIAMActionNotAllowed
	}
	return sys.newServiceAccountLocked(proof.parent, groups, opts, policyBuf)
}

var ErrSelfSecretConflict = errors.New("the signed credential has changed")

func ValidSelfSecret(secret string) bool {
	return len(secret) >= 8 && len(secret) <= 128 && utf8.ValidString(secret) && !strings.ContainsAny(secret, "\x00\r\n")
}

func DecodeSelfCredentialSecret(data []byte) (string, error) {
	if len(data) > 1024 || !types.ValidConfigurationJSONEncoding(data) {
		return "", types.ErrInvalidArgument
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') || !decoder.More() {
		return "", types.ErrInvalidArgument
	}
	key, err := decoder.Token()
	if err != nil || key != "newSecretKey" {
		return "", types.ErrInvalidArgument
	}
	var secret string
	if decoder.Decode(&secret) != nil || decoder.More() {
		return "", types.ErrInvalidArgument
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim('}') || decoder.Decode(new(interface{})) != io.EOF || !ValidSelfSecret(secret) {
		return "", types.ErrInvalidArgument
	}
	return secret, nil
}

// RotateSelfSecret compares the authenticated secret under the same lock that
// protects disable/delete and persistence. Only the secret field is replaced.
func (sys *Sys) RotateSelfSecret(ctx context.Context, accessKey, expected, secret string, args authz.Args) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if !sys.selfCredentialsRotationSupported() || accessKey == sys.rootCreds.AccessKey || !ValidSelfSecret(secret) {
		return types.ErrIAMActionNotAllowed
	}
	store, ok := sys.store.(*IAMObjectStore)
	if !ok {
		return types.ErrIAMActionNotAllowed
	}
	return sys.withParentLock(ctx, "iam:"+accessKey, func(lockCtx context.Context) error {
		// Acquire the parent (distributed) lock via withParentLock, then the local
		// store lock with a cancellable TryLock spin so a held store lock still
		// honors the caller's context deadline instead of deadlocking.
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for !store.TryLock() {
			select {
			case <-lockCtx.Done():
				return lockCtx.Err()
			case <-ticker.C:
			}
		}
		defer store.Unlock()
		if err := lockCtx.Err(); err != nil {
			return err
		}
		cred, ok := sys.iamUsersMap[accessKey]
		if !ok {
			return types.ErrNoSuchUser
		}
		if cred.IsTemp() || cred.IsServiceAccount() || cred.Credentials.Status == auth.AccountOff || !cred.IsValid() {
			return types.ErrIAMActionNotAllowed
		}
		if subtle.ConstantTimeCompare([]byte(cred.Credentials.SecretKey), []byte(expected)) != 1 {
			return ErrSelfSecretConflict
		}
		// Re-evaluate native IAM policy mappings under this same store lock so
		// revocation between HTTP authorization and persistence cannot be lost.
		args.AccountName, args.Groups = accessKey, cred.Credentials.Groups
		args.Action, args.IsOwner, args.DenyOnly = iampolicy.CreateUserAdminAction, false, true
		if !sys.selfSecretAllowedLocked(args) {
			return types.ErrIAMActionNotAllowed
		}
		if subtle.ConstantTimeCompare([]byte(secret), []byte(expected)) == 1 {
			return types.ErrInvalidArgument
		}
		cred.Credentials.SecretKey = secret
		// Rotate the parent epoch and purge temporary children so a self-service
		// password change revokes existing sessions instead of leaving them valid.
		epoch, err := newParentEpoch()
		if err != nil {
			return err
		}
		cred.ParentEpoch = epoch
		if err := sys.store.saveUserIdentity(lockCtx, accessKey, RegularUser, cred); err != nil {
			return err
		}
		sys.iamUsersMap[accessKey] = cred
		var children []string
		for k, id := range sys.iamUsersMap {
			if id.IsTemp() && id.ParentKind == ParentKindIAM && id.Credentials.ParentUser == accessKey {
				children = append(children, k)
			}
		}
		for _, k := range children {
			if _, purgeErr := sys.purgeTempExactLocked(lockCtx, k, sys.iamUsersMap[k].SessionGeneration); purgeErr != nil {
				sys.logger.LogIf(sys.ctx, purgeErr)
			}
		}
		sys.nativeIdentityEpoch++
		sys.bumpRevisionLocked()
		return nil
	})
}

// Caller holds sys.store's write lock. Calling IsAllowed here would recursively
// acquire that lock; use its regular-user native policy evaluation directly.
func (sys *Sys) selfSecretAllowedLocked(args authz.Args) bool {
	policies, err := sys.policyDBGet(args.AccountName, false)
	if err != nil {
		return false
	}
	for _, group := range args.Groups {
		groupPolicies, err := sys.policyDBGet(group, true)
		if err != nil {
			return false
		}
		policies = append(policies, groupPolicies...)
	}
	combined := iampolicy.Policy{Version: iampolicy.DefaultVersion}
	for _, name := range policies {
		if p, ok := sys.iamPolicyDocsMap[name]; ok {
			combined.Statements = append(combined.Statements, p.Statements...)
		}
	}
	return len(combined.Statements) != 0 && authz.IsAllowed(combined, args)
}

func (sys *Sys) selfCredentialsRotationSupported() bool {
	if sys == nil || sys.isDistErasure {
		return false
	}
	_, ok := sys.store.(*IAMObjectStore)
	return ok
}

// SelfCredentialsRotationSupported reports whether local IAM secret rotation is supported.
func (sys *Sys) SelfCredentialsRotationSupported() bool {
	return sys.selfCredentialsRotationSupported()
}

// NewMutationGuard builds an authorization recheck guard.
func NewMutationGuard(credential auth.Credentials, args authz.Args) MutationGuard {
	return MutationGuard{Credential: credential, Args: args}
}

// NativeRelationships returns the authoritative native IAM graph snapshot
// after rechecking the supplied guards under the store read lock.
func (sys *Sys) NativeRelationships(kind, target string, now time.Time, guards ...MutationGuard) (RelationshipsSnapshot, error) {
	var snapshot RelationshipsSnapshot
	if !sys.Initialized() {
		return snapshot, types.ErrServerNotInitialized
	}
	sys.store.rlock()
	defer sys.store.runlock()
	for _, guard := range guards {
		if err := sys.checkMutationGuardsLocked([]MutationGuard{guard}); err != nil {
			return snapshot, err
		}
	}
	return sys.nativeRelationshipsLocked(kind, target, now)
}

// NativeRelationshipsRevision returns the authoritative IAM graph fingerprint.
func (sys *Sys) NativeRelationshipsRevision() (string, error) {
	if !sys.Initialized() {
		return "", types.ErrServerNotInitialized
	}
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.nativeRelationshipsRevisionLocked()
}

// NativeRelationshipToken returns a graph token bound to identity and expiry.
func (sys *Sys) NativeRelationshipToken(kind, target string, expires time.Time) (string, error) {
	if !sys.Initialized() {
		return "", types.ErrServerNotInitialized
	}
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.nativeRelationshipTokenLocked(kind, target, expires)
}
