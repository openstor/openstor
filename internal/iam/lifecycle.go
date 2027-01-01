/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
)

const (
	iamRootEpochPath        = iamConfigPrefix + "/root/epoch.json"
	iamParentLockPathPrefix = iamConfigPrefix + "/locks/"
	iamRevokeTargetsPrefix  = iamConfigPrefix + "/revoke-targets/"
	parentLockTimeout       = 10 * time.Second

	revokeTargetsVersion   = 1
	revokeTargetsRetention = 24 * time.Hour
)

// PartialPurgeError indicates that parent generation rotation succeeded and was
// persisted, but one or more local temporary-credential purges failed. Callers
// must still propagate the new parent generation and revoke matching sessions on
// peers, and report partial status honestly.
type PartialPurgeError struct {
	Err error
}

func (e *PartialPurgeError) Error() string {
	if e == nil || e.Err == nil {
		return "partial purge failure"
	}
	return e.Err.Error()
}
func (e *PartialPurgeError) Unwrap() error { return e.Err }

var (
	// ErrSessionLimitExceeded indicates the parent active session cap was reached.
	ErrSessionLimitExceeded = errors.New("maximum active sessions per parent reached")
	// ErrInvalidTempCredential indicates invalid temporary credential parameters.
	ErrInvalidTempCredential = errors.New("invalid temporary credential")
	// ErrCredentialGenerationMismatch indicates a stale credential generation.
	ErrCredentialGenerationMismatch = errors.New("credential generation mismatch")
)

type rootEpochRecord struct {
	Version int    `json:"version"`
	Epoch   string `json:"epoch"`
}

func (sys *Sys) ensureRootEpochLocked(ctx context.Context) (string, error) {
	var rec rootEpochRecord
	err := sys.store.loadIAMConfig(ctx, &rec, iamRootEpochPath)
	if err == nil && rec.Epoch != "" {
		sys.rootEpoch = rec.Epoch
		return rec.Epoch, nil
	}
	if err != nil && !errors.Is(err, types.ErrConfigNotFound) {
		if sys.rootEpoch != "" {
			return sys.rootEpoch, nil
		}
		return "", err
	}
	if sys.rootEpoch != "" {
		return sys.rootEpoch, nil
	}
	epoch, genErr := newParentEpoch()
	if genErr != nil {
		return "", genErr
	}
	rec = rootEpochRecord{Version: 1, Epoch: epoch}
	if err := sys.store.saveIAMConfig(ctx, &rec, iamRootEpochPath); err != nil {
		return "", err
	}
	sys.rootEpoch = epoch
	return epoch, nil
}

func (sys *Sys) rotateRootEpochLocked(ctx context.Context) error {
	epoch, err := newParentEpoch()
	if err != nil {
		return err
	}
	rec := rootEpochRecord{Version: 1, Epoch: epoch}
	if err := sys.store.saveIAMConfig(ctx, &rec, iamRootEpochPath); err != nil {
		return err
	}
	sys.rootEpoch = epoch
	return nil
}

func (sys *Sys) lockObjectLayer() types.ObjectLayer {
	if sys.objectLayer != nil {
		return sys.objectLayer
	}
	if os, ok := sys.store.(*IAMObjectStore); ok {
		return os.objAPI
	}
	return nil
}

func parentLockName(scope string) string {
	sum := sha256.Sum256([]byte(scope))
	return iamParentLockPathPrefix + hex.EncodeToString(sum[:]) + ".lock"
}

// withParentLock serializes issuer-relevant parent mutations locally and across peers.
func (sys *Sys) withParentLock(ctx context.Context, scope string, fn func(context.Context) error) error {
	obj := sys.lockObjectLayer()
	if obj == nil {
		return fn(ctx)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	locker := obj.NewNSLock(types.OpenStorMetaBucket, parentLockName(scope))
	// Pass the caller's context directly to GetLock: both local and distributed
	// lock implementations enforce the acquisition timeout via timeout.Timeout()
	// internally, and return a lock-hold context derived from ctx. Passing a
	// WithTimeout child here would poison that lock-hold context (and dsync lock
	// refresh) after parentLockTimeout regardless of when the lock was acquired.
	newCtx, lockErr := locker.GetLock(ctx, lock.NewDynamicTimeout(parentLockTimeout, parentLockTimeout))
	if lockErr != nil {
		return lockErr
	}
	defer locker.Unlock()
	// execCtx honors the caller's context cancellation and lock loss (newCtx is
	// canceled by distributed lock managers if the lock is lost).
	execCtx, cancelExec := context.WithCancel(ctx)
	stopAfter := context.AfterFunc(newCtx, cancelExec)
	defer func() {
		stopAfter()
		cancelExec()
	}()
	return fn(execCtx)
}

func parentLockScopeForIdentity(id UserIdentity) string {
	switch id.ParentKind {
	case ParentKindRoot:
		return "root"
	case ParentKindOIDC:
		return "oidc:" + id.ProviderID + ":" + id.Credentials.ParentUser
	default:
		return "iam:" + id.Credentials.ParentUser
	}
}

func (sys *Sys) bumpRevisionLocked() uint64 {
	sys.revision++
	return sys.revision
}

// Revision returns the monotonic IAM mutation revision.
func (sys *Sys) Revision() uint64 {
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.revision
}

// purgeExpiredTempLocked removes expired temporary records from memory and,
// best effort, from the durable store. Caller holds the store write lock.
func (sys *Sys) purgeExpiredTempLocked(ctx context.Context, now time.Time) {
	for accessKey, id := range sys.iamUsersMap {
		if !id.IsTemp() {
			continue
		}
		if id.Credentials.Expiration.IsZero() || id.Credentials.Expiration.After(now) {
			continue
		}
		delete(sys.iamUsersMap, accessKey)
		delete(sys.iamUserPolicyMap, accessKey)
		if err := sys.store.deleteUserIdentity(ctx, accessKey, STSUser); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
			sys.logger.LogIf(sys.ctx, fmt.Errorf("iam cleanup identity %s: %w", accessKey, err))
		}
		if err := sys.store.deleteMappedPolicy(ctx, accessKey, STSUser, false); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
			sys.logger.LogIf(sys.ctx, fmt.Errorf("iam cleanup policy %s: %w", accessKey, err))
		}
	}
}

// denyTempGenerationLocked records a denied-generation tombstone so a failed
// durable delete cannot be resurrected by a later lazy reload. Caller holds
// the store write lock.
func (sys *Sys) denyTempGenerationLocked(accessKey, generation string, exp time.Time) {
	if sys.deniedTemp == nil {
		sys.deniedTemp = make(map[string]time.Time)
	}
	// Prune expired tombstones here (store write lock held), never in read-lock paths.
	now := types.UTCNow()
	for k, until := range sys.deniedTemp {
		if !until.After(now) {
			delete(sys.deniedTemp, k)
		}
	}
	if exp.IsZero() {
		exp = types.UTCNow().Add(time.Hour)
	}
	sys.deniedTemp[accessKey+"\x00"+generation] = exp
}

// isDeniedTempLocked reports whether a temporary generation is tombstoned.
// Expired tombstones are dropped lazily. Caller holds the store lock.
func (sys *Sys) isDeniedTempLocked(accessKey, generation string) bool {
	if len(sys.deniedTemp) == 0 {
		return false
	}
	key := accessKey + "\x00" + generation
	until, ok := sys.deniedTemp[key]
	if !ok {
		return false
	}
	return until.After(types.UTCNow())
}

// deleteMappedPolicyGenerationLocked deletes a temporary STS mapped policy only
// when its stored SessionGeneration (in cache or durable store) matches
// generation (or is empty for a record without generation metadata). Caller
// holds the store write lock.
func (sys *Sys) deleteMappedPolicyGenerationLocked(ctx context.Context, accessKey, generation string) error {
	if mp, ok := sys.iamUserPolicyMap[accessKey]; ok && mp.SessionGeneration != "" && mp.SessionGeneration != generation {
		return nil
	}
	durable := make(map[string]MappedPolicy)
	if err := sys.store.loadMappedPolicy(ctx, accessKey, STSUser, false, durable); err != nil {
		if errors.Is(err, types.ErrNoSuchPolicy) {
			delete(sys.iamUserPolicyMap, accessKey)
			return nil
		}
		return err
	}
	if mp, ok := durable[accessKey]; ok && mp.SessionGeneration != "" && mp.SessionGeneration != generation {
		return nil
	}
	if err := sys.store.deleteMappedPolicy(ctx, accessKey, STSUser, false); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
		return err
	}
	delete(sys.iamUserPolicyMap, accessKey)
	return nil
}

// purgeTempExactLocked deletes one temporary generation. It never touches
// non-temporary records and matches access key plus SessionGeneration.
func (sys *Sys) purgeTempExactLocked(ctx context.Context, accessKey, generation string) (bool, error) {
	if accessKey == "" || generation == "" {
		return false, ErrCredentialGenerationMismatch
	}
	id, ok := sys.iamUsersMap[accessKey]
	if ok && (!id.IsTemp() || id.SessionGeneration != generation) {
		// A successor generation (or a non-temporary record) is never removed by
		// a delayed invalidation for an older generation.
		return false, nil
	}
	if !ok {
		// Attempt authoritative load only for STS records; if absent, no-op. A
		// genuine read failure is returned (fail closed), not treated as absent.
		var loaded = make(map[string]UserIdentity)
		if err := sys.store.loadUser(ctx, accessKey, STSUser, loaded); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
			return false, err
		}
		if candidate, exists := loaded[accessKey]; exists {
			if !candidate.IsTemp() || candidate.SessionGeneration != generation {
				return false, nil
			}
			id = candidate
			sys.iamUsersMap[accessKey] = candidate
			ok = true
		}
	}
	if !ok {
		return false, nil
	}
	// Remove local authorization immediately (fail closed) before disk cleanup.
	delete(sys.iamUsersMap, accessKey)
	sys.bumpRevisionLocked()
	var errs []error
	if err := sys.deleteMappedPolicyGenerationLocked(ctx, accessKey, generation); err != nil && !errors.Is(err, types.ErrNoSuchPolicy) {
		errs = append(errs, err)
	}
	if err := sys.store.deleteUserIdentity(ctx, accessKey, STSUser); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		// A failed durable delete must not resurrect the revoked credential on a
		// later lazy reload; record a denied-generation tombstone and surface the
		// error so the caller can report a partial revocation and retry cleanup.
		sys.denyTempGenerationLocked(accessKey, generation, id.Credentials.Expiration)
	}
	return true, errors.Join(errs...)
}

// parentLockScopeForAccessKey resolves the parent lock scope for a temporary
// access key from local cache or durable STS records so cache misses on peers
// still serialize with the actual parent's lock instead of a shared dummy scope.
func (sys *Sys) parentLockScopeForAccessKey(ctx context.Context, accessKey string) string {
	sys.store.rlock()
	if id, ok := sys.iamUsersMap[accessKey]; ok && id.IsTemp() {
		scope := parentLockScopeForIdentity(id)
		sys.store.runlock()
		return scope
	}
	sys.store.runlock()
	if accessKey != "" && sys.store != nil {
		loaded := make(map[string]UserIdentity)
		if err := sys.store.loadUser(ctx, accessKey, STSUser, loaded); err == nil {
			if id, ok := loaded[accessKey]; ok && id.IsTemp() {
				return parentLockScopeForIdentity(id)
			}
		}
	}
	return "iam:missing:" + accessKey
}

// PurgeExact revokes one exact temporary credential generation locally.
func (sys *Sys) PurgeExact(ctx context.Context, accessKey, generation string) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := sys.parentLockScopeForAccessKey(ctx, accessKey)
	return sys.withParentLock(ctx, scope, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		_, err := sys.purgeTempExactLocked(lockCtx, accessKey, generation)
		return err
	})
}

// InvalidateTemp applies a peer invalidation generation-checked message.
func (sys *Sys) InvalidateTemp(ctx context.Context, accessKey, generation string, revision uint64) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Serialize with issuance and parent mutations on the same parent lock.
	scope := sys.parentLockScopeForAccessKey(ctx, accessKey)
	return sys.withParentLock(ctx, scope, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		return sys.invalidateTempLocked(lockCtx, accessKey, generation, revision)
	})
}

// invalidateTempLocked is the store-locked core of InvalidateTemp.
func (sys *Sys) invalidateTempLocked(ctx context.Context, accessKey, generation string, revision uint64) error {
	if revision > sys.revision {
		sys.revision = revision
	}
	if accessKey == "" || generation == "" {
		return nil
	}
	id, ok := sys.iamUsersMap[accessKey]
	if !ok || !id.IsTemp() || id.SessionGeneration != generation {
		if ok {
			return nil
		}
		// Missing in-memory record: inspect durable STS record and purge only a
		// matching generation from any cached maps. A genuine read failure is
		// returned, not acknowledged as a successful revocation.
		var loaded = make(map[string]UserIdentity)
		if err := sys.store.loadUser(ctx, accessKey, STSUser, loaded); err != nil && !errors.Is(err, types.ErrNoSuchUser) {
			return err
		}
		if candidate, exists := loaded[accessKey]; exists && candidate.SessionGeneration == generation {
			sys.iamUsersMap[accessKey] = candidate
		} else {
			return nil
		}
	}
	// Never overwrite sys.rootEpoch from a per-session message: parent epochs are
	// advanced only by RevokeParent (local) and InvalidateParent (explicit new
	// generation), preventing a delayed message from restoring a stale epoch.
	_, err := sys.purgeTempExactLocked(ctx, accessKey, generation)
	return err
}

// InvalidateParent applies a parent/root/provider generation mutation from a
// peer. It advances the parent/provider generation and purges every matching
// cached generation independently of any individual session message, so healthy
// peers stop accepting root/OIDC/IAM sessions even when the initiating node had
// no matching cached session to revoke.
func (sys *Sys) InvalidateParent(ctx context.Context, parentKind, parentUser, providerID, parentEpoch string, revision uint64) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if ctx == nil {
		ctx = context.Background()
	}
	kind := ParentKind(parentKind)
	if kind == ParentKindIAM && parentUser == "" {
		return ErrInvalidIdentity
	}
	scope := "iam:" + parentUser
	switch kind {
	case ParentKindRoot:
		scope = "root"
	case ParentKindOIDC:
		if parentUser == "" {
			scope = "oidc:provider-state"
		} else {
			scope = "oidc:" + providerID + ":" + parentUser
		}
	}
	return sys.withParentLock(ctx, scope, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		return sys.invalidateParentLocked(lockCtx, kind, parentUser, providerID, parentEpoch, revision)
	})
}

// invalidateParentLocked is the store-locked core of InvalidateParent. It
// converges parent/provider generation from the authoritative shared durable
// store rather than blindly writing message parameters back into shared state,
// so out-of-order or stale messages can never roll back a newer epoch/revision.
// On rotating scopes it purges only stale-generation children, so a delayed or
// duplicate notification never wipes fresh logins already on the new generation.
func (sys *Sys) invalidateParentLocked(ctx context.Context, kind ParentKind, parentUser, providerID, parentEpoch string, revision uint64) error {
	if revision > sys.revision {
		sys.revision = revision
	}
	currentRootEpoch := ""
	currentIAMEpoch := ""
	iampParentFound := false
	parentExists := true
	currentProviderRevision := ""
	switch kind {
	case ParentKindRoot:
		var rec rootEpochRecord
		err := sys.store.loadIAMConfig(ctx, &rec, iamRootEpochPath)
		if err == nil && rec.Epoch != "" {
			sys.rootEpoch = rec.Epoch
		} else if err != nil && !errors.Is(err, types.ErrConfigNotFound) {
			return err
		} else if err != nil && errors.Is(err, types.ErrConfigNotFound) && parentEpoch != "" {
			sys.rootEpoch = parentEpoch
		}
		currentRootEpoch = sys.rootEpoch
	case ParentKindIAM:
		loaded := make(map[string]UserIdentity)
		err := sys.store.loadUser(ctx, parentUser, RegularUser, loaded)
		if err != nil && !errors.Is(err, types.ErrNoSuchUser) {
			return err
		}
		if parent, ok := loaded[parentUser]; ok {
			sys.iamUsersMap[parentUser] = parent
			currentIAMEpoch = parent.ParentEpoch
			iampParentFound = true
			parentExists = true
		} else if parentUser != "" {
			parentExists = false
			if cached, ok := sys.iamUsersMap[parentUser]; ok && !cached.IsTemp() {
				delete(sys.iamUsersMap, parentUser)
			}
		}
	case ParentKindOIDC:
		// Only provider-wide revocations rotate provider revision; an OIDC
		// virtual-parent self revocation (parentUser != "") never rotates or
		// overwrites provider revisions.
		if parentUser == "" && sys.providers != nil {
			if err := sys.providers.syncFromStore(ctx); err != nil {
				return err
			}
			currentProviderRevision = sys.providers.currentRevision(providerID)
		}
	default:
		return ErrInvalidIdentity
	}
	var purgeErrs []error
	for accessKey, id := range sys.iamUsersMap {
		if !scopeMatchesParent(id, kind, parentUser, providerID) {
			continue
		}
		switch kind {
		case ParentKindRoot:
			// Skip fresh children already minted under the converged root epoch.
			if currentRootEpoch != "" && id.ParentEpoch == currentRootEpoch {
				continue
			}
		case ParentKindIAM:
			// Parent deleted: all children of that parent are invalid. Otherwise
			// only purge children of older epochs; fresh new-epoch logins survive.
			if parentExists && iampParentFound && currentIAMEpoch != "" && id.ParentEpoch == currentIAMEpoch {
				continue
			}
		case ParentKindOIDC:
			// Virtual-parent self revoke (parentUser != "") does not rotate a
			// generation, so it purges matching virtual-parent sessions.
			// Provider-wide revoke purges only children not on current revision.
			if parentUser == "" && currentProviderRevision != "" && id.ProviderRevision == currentProviderRevision {
				continue
			}
		}
		if _, err := sys.purgeTempExactLocked(ctx, accessKey, id.SessionGeneration); err != nil {
			purgeErrs = append(purgeErrs, err)
		}
	}
	// Always bump local mutation revision so a concurrent Load cannot merge a
	// stale snapshot taken before this generation update.
	sys.bumpRevisionLocked()
	return errors.Join(purgeErrs...)
}

// RevokedSession describes one exact temporary credential generation.
type RevokedSession struct {
	AccessKey         string
	SessionGeneration string
	ParentKind        ParentKind
	ParentEpoch       string
	ProviderID        string
	ProviderRevision  string
}

func scopeMatchesParent(id UserIdentity, parentKind ParentKind, parentUser, providerID string) bool {
	if !id.IsTemp() || id.ParentKind != parentKind {
		return false
	}
	switch parentKind {
	case ParentKindRoot:
		return true
	case ParentKindIAM:
		return id.Credentials.ParentUser == parentUser
	case ParentKindOIDC:
		if providerID != "" && id.ProviderID != providerID {
			return false
		}
		return parentUser == "" || id.Credentials.ParentUser == parentUser
	}
	return false
}

type revokeTargetsRecord struct {
	Version   int              `json:"version"`
	Scope     string           `json:"scope"`
	Sessions  []RevokedSession `json:"sessions"`
	ExpiresAt time.Time        `json:"expiresAt"`
}

func revokeTargetsConfigPath(scope string) string {
	sum := sha256.Sum256([]byte(scope))
	return iamRevokeTargetsPrefix + hex.EncodeToString(sum[:]) + ".json"
}

func mergeRevokedSessions(live, retained []RevokedSession) []RevokedSession {
	seen := make(map[string]RevokedSession, len(live)+len(retained))
	for _, row := range append(append([]RevokedSession(nil), live...), retained...) {
		if row.AccessKey == "" || row.SessionGeneration == "" {
			continue
		}
		// Prefer live metadata when the same generation appears in both.
		key := row.AccessKey + "\x00" + row.SessionGeneration
		if _, exists := seen[key]; !exists {
			seen[key] = row
		}
	}
	out := make([]RevokedSession, 0, len(seen))
	for _, row := range seen {
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AccessKey != out[j].AccessKey {
			return out[i].AccessKey < out[j].AccessKey
		}
		return out[i].SessionGeneration < out[j].SessionGeneration
	})
	return out
}

// loadRetainedRevokeTargetsLocked reads retained exact revocation targets for a
// non-rotating OIDC virtual-parent scope from the shared durable store. Caller
// holds sys.store.lock(). Transient read failures fail closed.
func (sys *Sys) loadRetainedRevokeTargetsLocked(ctx context.Context, scope string, now time.Time) ([]RevokedSession, error) {
	var rec revokeTargetsRecord
	err := sys.store.loadIAMConfig(ctx, &rec, revokeTargetsConfigPath(scope))
	if errors.Is(err, types.ErrConfigNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if rec.Version != revokeTargetsVersion || rec.Scope != scope || !rec.ExpiresAt.After(now) {
		if delErr := sys.store.deleteIAMConfig(ctx, revokeTargetsConfigPath(scope)); delErr != nil && !errors.Is(delErr, types.ErrConfigNotFound) {
			return nil, delErr
		}
		return nil, nil
	}
	return mergeRevokedSessions(nil, rec.Sessions), nil
}

// ClearRevokeTargets subtracts the delivered exact target generations from the
// retained set for a non-rotating OIDC virtual-parent scope. Set subtraction
// (never blind delete) prevents an older overlapping revocation from erasing a
// newer concurrent revocation's unacknowledged targets. Serialized with
// RevokeParent on the same parent lock.
func (sys *Sys) ClearRevokeTargets(ctx context.Context, parentKind ParentKind, parentUser, providerID string, delivered []RevokedSession) error {
	if parentKind != ParentKindOIDC || parentUser == "" {
		return nil
	}
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := "oidc:" + providerID + ":" + parentUser
	return sys.withParentLock(ctx, scope, func(lockCtx context.Context) error {
		sys.store.lock()
		defer sys.store.unlock()
		var rec revokeTargetsRecord
		err := sys.store.loadIAMConfig(lockCtx, &rec, revokeTargetsConfigPath(scope))
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(delivered) == 0 {
			return nil
		}
		ack := make(map[string]struct{}, len(delivered))
		for _, d := range delivered {
			ack[d.AccessKey+"\x00"+d.SessionGeneration] = struct{}{}
		}
		remaining := make([]RevokedSession, 0, len(rec.Sessions))
		for _, row := range rec.Sessions {
			if _, ok := ack[row.AccessKey+"\x00"+row.SessionGeneration]; !ok {
				remaining = append(remaining, row)
			}
		}
		path := revokeTargetsConfigPath(scope)
		if len(remaining) == 0 {
			if delErr := sys.store.deleteIAMConfig(lockCtx, path); delErr != nil && !errors.Is(delErr, types.ErrConfigNotFound) {
				return delErr
			}
			return nil
		}
		rec.Sessions = remaining
		return sys.store.saveIAMConfig(lockCtx, &rec, path)
	})
}

// RevokeParent rotates the parent/provider generation (for rotating scopes) and
// returns and purges the cluster-wide set of matching temporary sessions.
// For non-rotating OIDC virtual-parent scopes, callers invalidate peers via exact
// generation-matched messages rather than a broad non-generational fan-out.
func (sys *Sys) RevokeParent(ctx context.Context, parentKind ParentKind, parentUser, providerID string) ([]RevokedSession, error) {
	if !sys.Initialized() {
		return nil, types.ErrServerNotInitialized
	}
	if ctx == nil {
		ctx = context.Background()
	}
	scope := "iam:" + parentUser
	switch parentKind {
	case ParentKindRoot:
		scope = "root"
	case ParentKindOIDC:
		if parentUser == "" {
			// Provider-wide OIDC shares the exact provider-state lock with setConfig
			// and rotateRevision so providers.json cannot be lost-updated.
			scope = "oidc:provider-state"
		} else {
			scope = "oidc:" + providerID + ":" + parentUser
		}
	}
	var revoked []RevokedSession
	err := sys.withParentLock(ctx, scope, func(lockCtx context.Context) error {
		rotatedProviderRev := ""
		if parentKind == ParentKindOIDC && parentUser == "" {
			if sys.providers == nil {
				return ErrInvalidIdentity
			}
			// Rotate BEFORE acquiring sys.store.lock() so lock order stays
			// NSL(provider-state) -> store.rlock/persist -> store.lock (never store.lock -> NSL).
			if err := sys.providers.rotateRevisionUnderStateLock(lockCtx, providerID); err != nil {
				return err
			}
			rotatedProviderRev = sys.providers.currentRevision(providerID)
		}
		sys.store.lock()
		defer sys.store.unlock()
		retainTargets := parentKind == ParentKindOIDC && parentUser != ""
		retainedScope := "oidc:" + providerID + ":" + parentUser
		var retainedTargets []RevokedSession
		if retainTargets {
			// Load retained exact targets before purging so a failed read aborts
			// without losing prior unacknowledged revocation targets.
			var loadErr error
			retainedTargets, loadErr = sys.loadRetainedRevokeTargetsLocked(lockCtx, retainedScope, types.UTCNow())
			if loadErr != nil {
				return loadErr
			}
		}
		switch parentKind {
		case ParentKindRoot:
			if _, err := sys.ensureRootEpochLocked(lockCtx); err != nil {
				return err
			}
			if err := sys.rotateRootEpochLocked(lockCtx); err != nil {
				return err
			}
		case ParentKindIAM:
			parent, err := sys.loadDurableRegularUserLocked(lockCtx, parentUser)
			if err != nil {
				return err
			}
			if parent.IsTemp() || parent.IsServiceAccount() {
				return types.ErrIAMActionNotAllowed
			}
			epoch, err := newParentEpoch()
			if err != nil {
				return err
			}
			parent.ParentEpoch = epoch
			if err := sys.store.saveUserIdentity(lockCtx, parentUser, RegularUser, parent); err != nil {
				return err
			}
			sys.iamUsersMap[parentUser] = parent
		case ParentKindOIDC:
			if parentUser == "" {
				break
			}
		default:
			return ErrInvalidIdentity
		}

		now := types.UTCNow()
		// Collect matching sessions from BOTH local cache and shared durable STS
		// store so revoked covers peer-minted sessions for exact peer invalidation.
		candidates := make(map[string]UserIdentity)
		for accessKey, id := range sys.iamUsersMap {
			if scopeMatchesParent(id, parentKind, parentUser, providerID) {
				candidates[accessKey] = id
			}
		}
		durableSTS := make(map[string]UserIdentity)
		if err := sys.store.loadUsers(lockCtx, STSUser, durableSTS); err != nil {
			return err
		}
		for accessKey, id := range durableSTS {
			if scopeMatchesParent(id, parentKind, parentUser, providerID) {
				if _, exists := candidates[accessKey]; !exists {
					candidates[accessKey] = id
				}
			}
		}

		// Evaluate expiry once per candidate so write-ahead retention and purge
		// share the exact same expiry decision even at wall-clock boundaries.
		expiredByAK := make(map[string]bool, len(candidates))
		for accessKey, id := range candidates {
			expiredByAK[accessKey] = id.Credentials.IsExpired() || now.After(id.Credentials.Expiration)
		}

		if retainTargets {
			// Write-ahead persistence: durably record the complete target union BEFORE
			// any destructive purge. If retention cannot be persisted we abort before
			// deleting any session, so retry targets can never be lost to a config
			// write failure. Never truncate undelivered generations.
			plannedActive := make([]RevokedSession, 0, len(candidates))
			for accessKey, id := range candidates {
				if expiredByAK[accessKey] {
					continue
				}
				plannedActive = append(plannedActive, RevokedSession{
					AccessKey: accessKey, SessionGeneration: id.SessionGeneration,
					ParentKind: id.ParentKind, ParentEpoch: id.ParentEpoch,
					ProviderID: id.ProviderID, ProviderRevision: id.ProviderRevision,
				})
			}
			union := mergeRevokedSessions(plannedActive, retainedTargets)
			path := revokeTargetsConfigPath(retainedScope)
			if len(union) > 0 {
				rec := revokeTargetsRecord{
					Version: revokeTargetsVersion, Scope: retainedScope, Sessions: union,
					ExpiresAt: now.Add(revokeTargetsRetention),
				}
				if saveErr := sys.store.saveIAMConfig(lockCtx, &rec, path); saveErr != nil {
					return saveErr
				}
			} else if delErr := sys.store.deleteIAMConfig(lockCtx, path); delErr != nil && !errors.Is(delErr, types.ErrConfigNotFound) {
				return delErr
			}
		}

		var purgeErrs []error
		for accessKey, id := range candidates {
			// Skip fresh children already issued under the just-rotated provider revision.
			if parentKind == ParentKindOIDC && parentUser == "" && rotatedProviderRev != "" && id.ProviderRevision == rotatedProviderRev {
				continue
			}
			// Ensure purgeTempExactLocked sees the exact candidate generation in map.
			sys.iamUsersMap[accessKey] = id
			if expiredByAK[accessKey] {
				if _, err := sys.purgeTempExactLocked(lockCtx, accessKey, id.SessionGeneration); err != nil {
					purgeErrs = append(purgeErrs, err)
				}
				continue
			}
			revoked = append(revoked, RevokedSession{
				AccessKey: accessKey, SessionGeneration: id.SessionGeneration,
				ParentKind: id.ParentKind, ParentEpoch: id.ParentEpoch,
				ProviderID: id.ProviderID, ProviderRevision: id.ProviderRevision,
			})
			if _, err := sys.purgeTempExactLocked(lockCtx, accessKey, id.SessionGeneration); err != nil {
				purgeErrs = append(purgeErrs, err)
			}
		}
		if retainTargets {
			revoked = mergeRevokedSessions(revoked, retainedTargets)
		}
		sys.bumpRevisionLocked()
		if len(purgeErrs) > 0 {
			return &PartialPurgeError{Err: errors.Join(purgeErrs...)}
		}
		return nil
	})
	if err != nil {
		var partial *PartialPurgeError
		if errors.As(err, &partial) {
			return revoked, partial
		}
		return nil, err
	}
	return revoked, nil
}

// TempIdentity returns the stored temporary identity for an access key.
func (sys *Sys) TempIdentity(accessKey string) (UserIdentity, bool) {
	sys.store.rlock()
	defer sys.store.runlock()
	id, ok := sys.iamUsersMap[accessKey]
	if !ok || !id.IsTemp() || id.Credentials.IsExpired() {
		return UserIdentity{}, false
	}
	if sys.isDeniedTempLocked(accessKey, id.SessionGeneration) {
		return UserIdentity{}, false
	}
	return id, true
}

// ListTempIdentities returns a snapshot of matching temporary identities for
// selective revocation (for example OIDC back-channel logout).
func (sys *Sys) ListTempIdentities(match func(UserIdentity) bool) []UserIdentity {
	sys.store.rlock()
	defer sys.store.runlock()
	now := types.UTCNow()
	var out []UserIdentity
	for _, id := range sys.iamUsersMap {
		if !id.IsTemp() || now.After(id.Credentials.Expiration) {
			continue
		}
		if match == nil || match(id) {
			out = append(out, id)
		}
	}
	return out
}

// TempChildren returns exact generations under one parent for peer notification.
func (sys *Sys) TempChildren(parentKind ParentKind, parentUser, providerID string) []RevokedSession {
	sys.store.rlock()
	defer sys.store.runlock()
	var out []RevokedSession
	for accessKey, id := range sys.iamUsersMap {
		if scopeMatchesParent(id, parentKind, parentUser, providerID) {
			out = append(out, RevokedSession{
				AccessKey: accessKey, SessionGeneration: id.SessionGeneration,
				ParentKind: id.ParentKind, ParentEpoch: id.ParentEpoch,
				ProviderID: id.ProviderID, ProviderRevision: id.ProviderRevision,
			})
		}
	}
	return out
}

// SetMaxSessionsPerParent overrides the active-session cap for tests.
func (sys *Sys) SetMaxSessionsPerParent(limit int) {
	sys.store.lock()
	sys.maxSessionsPerParent = limit
	sys.store.unlock()
}

// MaxSessionsFromEnv reads OPENSTOR_IAM_MAX_SESSIONS_PER_PARENT. An empty value
// selects the default (64); an invalid or out-of-range value fails closed.
func MaxSessionsFromEnv() (int, error) {
	raw := strings.TrimSpace(os.Getenv(config.EnvIAMMaxSessionsPerParent))
	if raw == "" {
		return config.DefaultIAMMaxSessionsPerParent, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < config.MinIAMMaxSessionsPerParent || n > config.MaxIAMMaxSessionsPerParent {
		return 0, fmt.Errorf("%s must be an integer between %d and %d", config.EnvIAMMaxSessionsPerParent, config.MinIAMMaxSessionsPerParent, config.MaxIAMMaxSessionsPerParent)
	}
	return n, nil
}

// countActiveChildrenAuthoritativeLocked counts unexpired matching temporary
// generations. In single-node mode the local store lock + cache is authoritative;
// in distributed mode it also merges durable STS records under the distributed
// parent lock so cross-peer issuances are counted before notifications arrive.
// A durable read error in distributed mode fails closed. Caller holds the store
// write lock.
func (sys *Sys) countActiveChildrenAuthoritativeLocked(ctx context.Context, parentUser string, parentKind ParentKind, durable map[string]UserIdentity) (int, error) {
	merged := make(map[string]UserIdentity)
	for k, id := range sys.iamUsersMap {
		if id.IsTemp() {
			merged[k] = id
		}
	}
	// Under the parent lock the durable read is authoritative for keys present in
	// both caches; local-only entries are also included conservatively.
	for k, id := range durable {
		if id.IsTemp() {
			merged[k] = id
		}
	}
	count := 0
	var expiredCleanup []string
	for k, id := range merged {
		if !id.IsTemp() {
			continue
		}
		// Filter by parent scope FIRST so we never purge unrelated parents' records
		// while holding the global store lock.
		if parentKind == ParentKindOIDC {
			if id.ParentKind != ParentKindOIDC || id.Credentials.ParentUser != parentUser {
				continue
			}
		} else if !scopeMatchesParent(id, parentKind, parentUser, "") {
			continue
		}
		if sys.isDeniedTempLocked(k, id.SessionGeneration) {
			continue
		}
		if id.Credentials.Expiration.IsZero() || id.Credentials.Expiration.Equal(time.Unix(0, 0).UTC()) || !id.Credentials.Expiration.After(types.UTCNow()) {
			expiredCleanup = append(expiredCleanup, k+":"+id.SessionGeneration)
			continue
		}
		// Only generations matching the current parent epoch/revision are active.
		switch parentKind {
		case ParentKindRoot:
			if sys.rootEpoch == "" || id.ParentEpoch != sys.rootEpoch {
				continue
			}
		case ParentKindIAM:
			parent, ok := sys.iamUsersMap[parentUser]
			if !ok || parent.ParentEpoch != id.ParentEpoch {
				continue
			}
		case ParentKindOIDC:
			if sys.providers != nil && sys.providers.currentRevision(id.ProviderID) != id.ProviderRevision {
				continue
			}
		}
		count++
	}
	for _, entry := range expiredCleanup {
		idx := strings.LastIndex(entry, ":")
		if idx > 0 {
			if _, err := sys.purgeTempExactLocked(ctx, entry[:idx], entry[idx+1:]); err != nil {
				sys.logger.LogIf(sys.ctx, err)
			}
		}
	}
	return count, nil
}

// PurgeExpiredTemp deletes expired temporary credentials and their mapped
// policies from memory and durable storage. It runs periodically and logs
// failures so the next tick retries them.
func (sys *Sys) PurgeExpiredTemp(ctx context.Context) error {
	if !sys.Initialized() {
		return types.ErrServerNotInitialized
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var errs []error
	// Collect expired keys from durable storage as well as local cache.
	durable := make(map[string]UserIdentity)
	if err := sys.store.loadUsers(ctx, STSUser, durable); err != nil {
		errs = append(errs, err)
	}
	now := types.UTCNow()
	isExpired := func(id UserIdentity) bool {
		return id.IsTemp() && (id.Credentials.Expiration.IsZero() || !id.Credentials.Expiration.After(now))
	}
	candidates := make(map[string]string)
	sys.store.rlock()
	for k, id := range sys.iamUsersMap {
		if isExpired(id) {
			candidates[k] = id.SessionGeneration
		}
	}
	sys.store.runlock()
	for k, id := range durable {
		if isExpired(id) {
			if _, seen := candidates[k]; !seen {
				candidates[k] = id.SessionGeneration
			}
		}
	}
	for accessKey, gen := range candidates {
		if gen == "" {
			continue
		}
		if err := sys.PurgeExact(ctx, accessKey, gen); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// MaxSessionsPerParent returns the configured active-session cap.
func (sys *Sys) MaxSessionsPerParent() int {
	sys.store.rlock()
	defer sys.store.runlock()
	if sys.maxSessionsPerParent <= 0 {
		return 64
	}
	return sys.maxSessionsPerParent
}

func isRootParent(parentUser string, rootAccessKey string) bool {
	return parentUser != "" && rootAccessKey != "" && parentUser == rootAccessKey
}

// ClaimsMetadataForIdentity builds the signed session-token metadata map for a
// temporary identity.
func ClaimsMetadataForIdentity(id UserIdentity) map[string]interface{} {
	m := map[string]interface{}{
		ClaimSessionGeneration: id.SessionGeneration,
		ClaimParentKind:        string(id.ParentKind),
		ClaimIssuedAt:          id.IssuedAt.UTC().Format(time.RFC3339),
	}
	if id.ParentEpoch != "" {
		m[ClaimParentEpoch] = id.ParentEpoch
	}
	if id.ProviderID != "" {
		m[ClaimProviderID] = id.ProviderID
	}
	if id.ProviderRevision != "" {
		m[ClaimProviderRevision] = id.ProviderRevision
	}
	if id.SID != "" {
		m[ClaimSID] = id.SID
	}
	return m
}

func stringClaim(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// RootEpoch returns the current root parent epoch.
func (sys *Sys) RootEpoch() string {
	sys.store.rlock()
	defer sys.store.runlock()
	return sys.rootEpoch
}

// ParentEpochFor returns the current epoch for a native parent user.
func (sys *Sys) ParentEpochFor(parent string) string {
	sys.store.rlock()
	defer sys.store.runlock()
	id, ok := sys.iamUsersMap[parent]
	if !ok {
		return ""
	}
	return id.ParentEpoch
}
