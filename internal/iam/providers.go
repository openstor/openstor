/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/storage/types"
)

const (
	defaultOIDCProviderID = "default"
	oidcProviderStorePath = iamConfigPrefix + "/oidc/providers.json"
	// A provider profile must outlive the longest temporary credential
	// (43200s) plus the accepted logout-token expiry/skew window.
	providerHistoryRetention = 43200*time.Second + 15*time.Minute + time.Minute
)

// oidcProviderProfile is the current issuance/validation profile for one OIDC
// provider revision.
type oidcProviderProfile struct {
	ID       string
	Revision string
	Profile  openid.ProviderProfile
	Config   openid.Config
}

type oidcProviderRecord struct {
	ID          string                 `json:"id"`
	Revision    string                 `json:"revision"`
	Enabled     bool                   `json:"enabled"`
	Profile     openid.ProviderProfile `json:"profile"`
	UpdatedAt   time.Time              `json:"updatedAt"`
	RetainUntil time.Time              `json:"retainUntil,omitempty"`
}

type oidcProviderState struct {
	Version int                           `json:"version"`
	Current *oidcProviderRecord           `json:"current,omitempty"`
	History map[string]oidcProviderRecord `json:"history,omitempty"`
}

type oidcProviderRegistry struct {
	mu                  sync.RWMutex
	sys                 *Sys
	loaded              bool
	current             *oidcProviderRecord
	transport           *http.Transport
	persistedReconciled bool
	history             map[string]oidcProviderRecord
	validatorMu         sync.Mutex
	validatorCache      map[string]*openid.JWT
}

func newOIDCProviderRegistry(sys *Sys) *oidcProviderRegistry {
	var transport *http.Transport
	if sys != nil {
		transport = sys.oidcTransport
	}
	return &oidcProviderRegistry{sys: sys, transport: transport, history: make(map[string]oidcProviderRecord)}
}

// syncFromStore replaces in-memory provider state with the authoritative durable
// providers.json record (read-only with respect to the store). Used by peers on
// InvalidateParent so they converge to shared durable state and can never roll
// back a newer generation with a stale message.
func (r *oidcProviderRegistry) syncFromStore(ctx context.Context) error {
	if r.sys == nil || r.sys.store == nil {
		return nil
	}
	var state oidcProviderState
	if err := r.sys.store.loadIAMConfig(ctx, &state, oidcProviderStorePath); err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			return nil
		}
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if state.Current != nil {
		cp := *state.Current
		r.current = &cp
	} else {
		r.current = nil
	}
	nextHistory := make(map[string]oidcProviderRecord, len(state.History))
	for k, v := range state.History {
		nextHistory[k] = v
	}
	r.history = nextHistory
	r.loaded = true
	r.persistedReconciled = true
	return nil
}

// ensureLoadedLocked loads persisted provider history when not yet loaded. It
// never assigns r.current directly: runtime configuration reconciled by setConfig
// decides issuance, so persisted state never re-enables a disabled runtime
// provider. A read failure is returned so provider operations fail closed.
func (r *oidcProviderRegistry) ensureLoadedLocked(ctx context.Context) error {
	if r.loaded || r.sys == nil || r.sys.store == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var state oidcProviderState
	err := r.sys.store.loadIAMConfig(ctx, &state, oidcProviderStorePath)
	if err != nil {
		if errors.Is(err, types.ErrConfigNotFound) {
			r.loaded = true
			return nil
		}
		return err
	}
	nextHistory := make(map[string]oidcProviderRecord, len(state.History)+len(r.history))
	for k, v := range r.history {
		nextHistory[k] = v
	}
	for k, v := range state.History {
		nextHistory[k] = v
	}
	r.history = nextHistory
	r.loaded = true
	return nil
}

func (r *oidcProviderRegistry) persistLocked(ctx context.Context) error {
	return r.persistStateLocked(ctx, oidcProviderState{Version: 1, Current: r.current, History: r.history})
}

func (r *oidcProviderRegistry) persistStateLocked(ctx context.Context, state oidcProviderState) error {
	if r.sys == nil || r.sys.store == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return r.sys.store.saveIAMConfig(ctx, &state, oidcProviderStorePath)
}

func profileRevision(profile openid.ProviderProfile) string {
	profile.Revision = ""
	data, _ := json.Marshal(profile)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func providerEnabled(cfg openid.Config) bool {
	profile := cfg.ProviderProfile(defaultOIDCProviderID)
	return cfg.JWKS.URL != nil && profile.Issuer != "" && profile.ClientID != ""
}

// setConfig updates the current provider profile, assigning a fresh random
// ProviderRevision on every new activation (disable -> re-enable never revives
// pre-disable tokens) and preserving an active profile's Revision across same-
// config reloads/restarts. Store-backed updates serialize under a cross-node
// parent lock with fresh durable reads and persist BEFORE mutating memory.
func (r *oidcProviderRegistry) setConfig(ctx context.Context, cfg openid.Config, now time.Time) error {
	if ctx == nil {
		ctx = context.Background()
	}
	live := r.liveOIDCRevisions(now)
	hasStore := r.sys != nil && r.sys.store != nil

	buildState := func(durable oidcProviderState, durableReadOK bool) (map[string]oidcProviderRecord, *oidcProviderRecord, error) {
		// Merge known in-memory history with durable history so profiles are never
		// dropped when a store round-trip misses, while newer durable records win.
		nextHistory := make(map[string]oidcProviderRecord, len(r.history)+len(durable.History)+2)
		for k, v := range r.history {
			nextHistory[k] = v
		}
		for k, v := range durable.History {
			nextHistory[k] = v
		}
		archive := func(rec oidcProviderRecord) {
			if rec.Revision == "" {
				return
			}
			rec.Enabled = false
			rec.UpdatedAt = now
			rec.Profile.Revision = rec.Revision
			retainUntil := now.Add(providerHistoryRetention)
			if rec.RetainUntil.After(retainUntil) {
				retainUntil = rec.RetainUntil
			}
			rec.RetainUntil = retainUntil
			nextHistory[rec.Revision] = rec
		}

		var base *oidcProviderRecord
		if hasStore {
			// Under the cross-node provider-state lock a successful durable read is
			// authoritative. When the store has no providers.json record yet
			// (ErrConfigNotFound) but this registry already reconciled once, keep
			// r.current so same-config reloads do not re-mint or drop its history;
			// only an initial pre-store unreconciled provisional profile is ignored.
			if durableReadOK {
				base = durable.Current
			} else if r.persistedReconciled {
				base = r.current
			}
		} else {
			base = r.current
		}
		active := providerEnabled(cfg)
		var nextCurrent *oidcProviderRecord
		if active {
			profile := cfg.ProviderProfile(defaultOIDCProviderID)
			keepExisting := base != nil && base.Enabled && profileRevision(base.Profile) == profileRevision(profile)
			if keepExisting {
				cp := *base
				cp.Profile = profile
				cp.Revision = base.Revision
				cp.Profile.Revision = base.Revision
				nextCurrent = &cp
			} else {
				rev, err := newParentEpoch()
				if err != nil {
					return nil, nil, err
				}
				profile.Revision = rev
				nextCurrent = &oidcProviderRecord{ID: defaultOIDCProviderID, Revision: rev, Enabled: true, Profile: profile, UpdatedAt: now}
			}
			if base != nil && base.Revision != "" && base.Revision != nextCurrent.Revision {
				archive(*base)
			}
		} else {
			if base != nil && base.Revision != "" {
				archive(*base)
			}
			if !hasStore && r.current != nil && (base == nil || r.current.Revision != base.Revision) {
				archive(*r.current)
			}
		}
		if nextCurrent != nil {
			nextCurrent.Profile.Revision = nextCurrent.Revision
			delete(nextHistory, nextCurrent.Revision)
		}

		prunedHistory := make(map[string]oidcProviderRecord, len(nextHistory))
		for rev, rec := range nextHistory {
			if rec.RetainUntil.IsZero() || now.Before(rec.RetainUntil) || live[rec.ID][rev] {
				prunedHistory[rev] = rec
			}
		}
		return prunedHistory, nextCurrent, nil
	}

	applyAndPersist := func(ctx context.Context, durable oidcProviderState, durableReadOK bool, persist bool) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		prunedHistory, nextCurrent, err := buildState(durable, durableReadOK)
		if err != nil {
			return err
		}
		if persist {
			// Persist BEFORE swapping in-memory state so a persistence failure
			// leaves memory and durable state consistent and unreconciled.
			if err := r.persistStateLocked(ctx, oidcProviderState{Version: 1, Current: nextCurrent, History: prunedHistory}); err != nil {
				return err
			}
			r.persistedReconciled = true
		}
		r.current = nextCurrent
		r.history = prunedHistory
		r.loaded = true
		return nil
	}

	if hasStore {
		// Serialize durable read-merge-write across nodes so concurrent first
		// activations cannot mint divergent random ProviderRevisions. Must run
		// outside sys.store locks and r.mu (parent lock -> store -> r.mu order).
		return r.sys.withParentLock(ctx, "oidc:provider-state", func(lockCtx context.Context) error {
			var durable oidcProviderState
			err := r.sys.store.loadIAMConfig(lockCtx, &durable, oidcProviderStorePath)
			if err != nil && !errors.Is(err, types.ErrConfigNotFound) {
				return err
			}
			return applyAndPersist(lockCtx, durable, err == nil, true)
		})
	}
	return applyAndPersist(ctx, oidcProviderState{}, false, false)
}

// liveOIDCRevisions snapshots unexpired OIDC provider revisions referenced by
// the identity map under the store lock. Callers must NOT hold r.mu, preserving
// the store -> provider lock order and avoiding a lock-order inversion.
func (r *oidcProviderRegistry) liveOIDCRevisions(now time.Time) map[string]map[string]bool {
	out := make(map[string]map[string]bool)
	if r.sys == nil || r.sys.store == nil {
		return out
	}
	r.sys.store.rlock()
	defer r.sys.store.runlock()
	for _, id := range r.sys.iamUsersMap {
		if !id.IsTemp() || !id.Credentials.Expiration.After(now) {
			continue
		}
		if out[id.ProviderID] == nil {
			out[id.ProviderID] = make(map[string]bool)
		}
		out[id.ProviderID][id.ProviderRevision] = true
	}
	return out
}

func (r *oidcProviderRegistry) issuanceProfile(providerID string) (oidcProviderProfile, error) {
	// Never reconcile here: callers invoke this while holding sys.store locks,
	// and reconciliation acquires store.rlock() and cross-node parent locks.
	// Reconciliation runs only in InitStore / Init (outside store locks).
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sys != nil && r.sys.store != nil && !r.persistedReconciled {
		return oidcProviderProfile{}, errors.New("OIDC provider state is not yet reconciled with storage")
	}
	if err := r.ensureLoadedLocked(context.Background()); err != nil {
		return oidcProviderProfile{}, err
	}
	if providerID == "" {
		providerID = defaultOIDCProviderID
	}
	if r.current == nil || !r.current.Enabled || r.current.ID != providerID {
		return oidcProviderProfile{}, types.ErrNoSuchUser
	}
	return oidcProviderProfile{
		ID:       r.current.ID,
		Revision: r.current.Revision,
		Profile:  r.current.Profile,
		Config:   r.current.Profile.ConfigWithTransport(r.transport),
	}, nil
}

func (r *oidcProviderRegistry) currentRevision(providerID string) string {
	// Fail closed immediately when unreconciled; never take store locks here
	// because callers may already hold store.rlock() or store.lock().
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sys != nil && r.sys.store != nil && !r.persistedReconciled {
		return ""
	}
	if err := r.ensureLoadedLocked(context.Background()); err != nil {
		return ""
	}
	if providerID == "" {
		providerID = defaultOIDCProviderID
	}
	if r.current == nil || !r.current.Enabled || r.current.ID != providerID {
		return ""
	}
	return r.current.Revision
}

func (r *oidcProviderRegistry) revocationAndIssuanceAllowed(providerID, revision string) bool {
	return revision != "" && r.currentRevision(providerID) == revision
}

// rotateRevision rotates a provider revision under the shared provider-state
// cross-node lock, converging from a fresh durable read before persisting.
// Callers must NOT hold sys.store locks when invoking it.
func (r *oidcProviderRegistry) rotateRevision(ctx context.Context, providerID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if r.sys != nil && r.sys.store != nil {
		return r.sys.withParentLock(ctx, "oidc:provider-state", func(lockCtx context.Context) error {
			return r.rotateRevisionUnderStateLock(lockCtx, providerID)
		})
	}
	return r.rotateRevisionUnderProviderLockNoStore(ctx, providerID)
}

// rotateRevisionUnderProviderLockNoStore is for stores absent (store-less unit setups).
func (r *oidcProviderRegistry) rotateRevisionUnderProviderLockNoStore(ctx context.Context, providerID string) error {
	live := r.liveOIDCRevisions(time.Now().UTC())
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotateRevisionLockedInner(ctx, providerID, live, false, false, oidcProviderState{})
}

// rotateRevisionUnderStateLock rotates provider revision while caller holds the
// cross-node "oidc:provider-state" lock and does NOT hold sys.store locks.
func (r *oidcProviderRegistry) rotateRevisionUnderStateLock(ctx context.Context, providerID string) error {
	now := time.Now().UTC()
	live := r.liveOIDCRevisions(now)
	var durable oidcProviderState
	durableReadOK := false
	if r.sys != nil && r.sys.store != nil {
		err := r.sys.store.loadIAMConfig(ctx, &durable, oidcProviderStorePath)
		if err != nil {
			if !errors.Is(err, types.ErrConfigNotFound) {
				return err
			}
		} else {
			durableReadOK = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rotateRevisionLockedInner(ctx, providerID, live, true, durableReadOK, durable)
}

func (r *oidcProviderRegistry) rotateRevisionLockedInner(ctx context.Context, providerID string, live map[string]map[string]bool, hasStore, durableReadOK bool, durable oidcProviderState) error {
	if providerID == "" {
		providerID = defaultOIDCProviderID
	}
	now := time.Now().UTC()
	nextHistory := make(map[string]oidcProviderRecord, len(r.history)+len(durable.History)+1)
	for k, v := range r.history {
		nextHistory[k] = v
	}
	for k, v := range durable.History {
		nextHistory[k] = v
	}
	var baseCurrent *oidcProviderRecord
	if hasStore && durableReadOK {
		baseCurrent = durable.Current
	} else if hasStore {
		// Durable record absent; use current only if already reconciled in memory.
		if r.persistedReconciled {
			baseCurrent = r.current
		}
	} else {
		baseCurrent = r.current
	}

	if baseCurrent == nil || baseCurrent.ID != providerID {
		keys := make([]string, 0, len(nextHistory))
		for k := range nextHistory {
			keys = append(keys, k)
		}
		matched := 0
		for _, oldRev := range keys {
			rec := nextHistory[oldRev]
			if rec.ID != providerID {
				continue
			}
			newRev, err := newParentEpoch()
			if err != nil {
				return err
			}
			rec.Revision = newRev
			rec.Profile.Revision = newRev
			rec.Enabled = false
			retainUntil := now.Add(providerHistoryRetention)
			if rec.RetainUntil.After(retainUntil) {
				retainUntil = rec.RetainUntil
			}
			rec.RetainUntil = retainUntil
			delete(nextHistory, oldRev)
			nextHistory[newRev] = rec
			matched++
		}
		if matched == 0 {
			return fmt.Errorf("OIDC provider %q: %w", providerID, types.ErrNoSuchUser)
		}
		var nextCurrent *oidcProviderRecord
		if baseCurrent != nil {
			cp := *baseCurrent
			nextCurrent = &cp
		}
		prunedHistory := pruneOIDCHistory(nextHistory, now, live)
		if hasStore {
			if err := r.persistStateLocked(ctx, oidcProviderState{Version: 1, Current: nextCurrent, History: prunedHistory}); err != nil {
				return err
			}
		}
		r.current = nextCurrent
		r.history = prunedHistory
		r.loaded = true
		if hasStore {
			r.persistedReconciled = true
		}
		return nil
	}

	newRev, err := newParentEpoch()
	if err != nil {
		return err
	}
	archived := *baseCurrent
	archived.Enabled = false
	archived.UpdatedAt = now
	archived.Profile.Revision = archived.Revision
	archived.RetainUntil = now.Add(providerHistoryRetention)
	if baseCurrent.RetainUntil.After(archived.RetainUntil) {
		archived.RetainUntil = baseCurrent.RetainUntil
	}
	nextHistory[archived.Revision] = archived
	cp := *baseCurrent
	cp.Revision = newRev
	cp.Profile.Revision = newRev
	cp.Enabled = true
	cp.UpdatedAt = now
	nextCurrent := &cp
	delete(nextHistory, newRev)
	prunedHistory := pruneOIDCHistory(nextHistory, now, live)
	if hasStore {
		if err := r.persistStateLocked(ctx, oidcProviderState{Version: 1, Current: nextCurrent, History: prunedHistory}); err != nil {
			return err
		}
	}
	r.current = nextCurrent
	r.history = prunedHistory
	r.loaded = true
	if hasStore {
		r.persistedReconciled = true
	}
	return nil
}

func pruneOIDCHistory(nextHistory map[string]oidcProviderRecord, now time.Time, live map[string]map[string]bool) map[string]oidcProviderRecord {
	prunedHistory := make(map[string]oidcProviderRecord, len(nextHistory))
	for rev, rec := range nextHistory {
		if rec.RetainUntil.IsZero() || now.Before(rec.RetainUntil) || live[rec.ID][rev] {
			prunedHistory[rev] = rec
		}
	}
	return prunedHistory
}

func (r *oidcProviderRegistry) providerProfileForValidation(providerID string) ([]oidcProviderRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ensureLoadedLocked(context.Background()); err != nil {
		return nil, err
	}
	if providerID == "" {
		providerID = defaultOIDCProviderID
	}
	var records []oidcProviderRecord
	if r.current != nil && r.current.ID == providerID {
		records = append(records, *r.current)
	}
	for _, rec := range r.history {
		if rec.ID == providerID {
			records = append(records, rec)
		}
	}
	if len(records) == 0 {
		return nil, types.ErrNoSuchUser
	}
	sort.Slice(records, func(i, j int) bool { return records[i].UpdatedAt.After(records[j].UpdatedAt) })
	return records, nil
}

// validateLogoutToken tries the current and retained historical profiles for
// providerID. Historical profiles authorize revocation only.
func (r *oidcProviderRegistry) validateLogoutToken(providerID, token string, now time.Time) (oidcProviderRecord, map[string]interface{}, error) {
	records, err := r.providerProfileForValidation(providerID)
	if err != nil {
		return oidcProviderRecord{}, nil, err
	}
	var lastErr error = types.ErrAuthentication
	for _, rec := range records {
		validator := r.validatorForRecord(rec)
		claims, err := validator.ValidateLogoutToken(token, now)
		if err == nil {
			return rec, claims, nil
		}
		lastErr = err
	}
	return oidcProviderRecord{}, nil, lastErr
}

// validatorForRecord returns a shared openid.JWT per provider profile snapshot
// so JWKS keys, cooldown and single-flight refresh are reused across requests
// instead of forcing a JWKS fetch on every Back-Channel Logout request.
func (r *oidcProviderRegistry) validatorForRecord(rec oidcProviderRecord) *openid.JWT {
	raw, _ := json.Marshal(rec.Profile)
	sum := sha256.Sum256(raw)
	key := hex.EncodeToString(sum[:]) + fmt.Sprintf("\x00%p", r.transport)
	r.validatorMu.Lock()
	defer r.validatorMu.Unlock()
	if r.validatorCache != nil {
		if v, ok := r.validatorCache[key]; ok {
			return v
		}
	}
	cfg := rec.Profile.ConfigWithTransport(r.transport)
	cfg.ClientID = rec.Profile.ClientID
	cfg.DiscoveryDoc.Issuer = rec.Profile.Issuer
	v := openid.NewJWT(cfg)
	if r.validatorCache == nil || len(r.validatorCache) >= 64 {
		r.validatorCache = make(map[string]*openid.JWT, 64)
	}
	r.validatorCache[key] = v
	return v
}

// CurrentOIDCProviderRevision returns the active provider revision for STS
// issuance.
func (sys *Sys) CurrentOIDCProviderRevision() string {
	if sys == nil || sys.providers == nil {
		return ""
	}
	return sys.providers.currentRevision(defaultOIDCProviderID)
}

// OIDCVirtualParent derives the collision-resistant virtual parent namespace
// from validated issuer, client ID and subject. Raw subject strings never
// become parent identifiers.
func OIDCVirtualParent(issuer, clientID, subject string) string {
	h := sha256.New()
	for _, part := range []string{issuer, clientID, subject} {
		h.Write([]byte{byte(len(part) >> 24), byte(len(part) >> 16), byte(len(part) >> 8), byte(len(part))})
		h.Write([]byte(part))
	}
	return "oidc:" + hex.EncodeToString(h.Sum(nil))
}

// OIDCProviderProfile returns the active provider validation profile.
func (sys *Sys) OIDCProviderProfile(providerID string) (openid.ProviderProfile, string, error) {
	if sys == nil || sys.providers == nil {
		return openid.ProviderProfile{}, "", types.ErrServerNotInitialized
	}
	profile, err := sys.providers.issuanceProfile(providerID)
	if err != nil {
		return openid.ProviderProfile{}, "", err
	}
	return profile.Profile, profile.Revision, nil
}

// ActiveOIDCProviders lists active provider IDs for runtime bootstrap data.
func (sys *Sys) ActiveOIDCProviders() []string {
	if sys == nil || sys.providers == nil {
		return nil
	}
	var out []string
	if sys.providers.currentRevision(defaultOIDCProviderID) != "" {
		out = append(out, defaultOIDCProviderID)
	}
	return out
}

// ValidateOIDCLogoutToken validates a back-channel logout token against the
// current or retained historical provider validation profiles.
func (sys *Sys) ValidateOIDCLogoutToken(providerID, token string, now time.Time) (openid.ProviderProfile, string, map[string]interface{}, error) {
	if sys == nil || sys.providers == nil {
		return openid.ProviderProfile{}, "", nil, types.ErrServerNotInitialized
	}
	rec, claims, err := sys.providers.validateLogoutToken(providerID, token, now)
	if err != nil {
		return openid.ProviderProfile{}, "", nil, err
	}
	return rec.Profile, rec.Revision, claims, nil
}

// OIDCBackchannelLogout selects matching temporary credentials by validated
// provider/sub/sid and issuance time, purges each exact generation, and records
// the jti replay marker without rotating parent epochs or provider revisions.
var ErrLogoutInProgress = errors.New("back-channel logout for this jti is already in progress")

func (sys *Sys) purgeRevokedSessionsExact(ctx context.Context, sessions []RevokedSession) error {
	var errs []error
	for _, session := range sessions {
		if err := sys.PurgeExact(ctx, session.AccessKey, session.SessionGeneration); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (sys *Sys) OIDCBackchannelLogout(ctx context.Context, providerID, token string, now time.Time) ([]RevokedSession, bool, string, time.Time, error) {
	profile, _, claims, err := sys.ValidateOIDCLogoutToken(providerID, token, now)
	if err != nil {
		return nil, false, "", time.Time{}, err
	}
	jti, _ := claims["jti"].(string)
	replayKey := providerID + "\x00" + jti
	exp := now.Add(15 * time.Minute)
	if raw, ok := claims["exp"]; ok {
		if expUnix, err := auth.ExpToInt64(raw); err == nil {
			candidate := time.Unix(expUnix, 0).UTC()
			if candidate.After(now) {
				exp = candidate
			}
		}
	}

	trimLogoutTargets := func() {
		// Caller holds logoutMu. Drop expired entries; if still at cap evict oldest.
		for key, set := range sys.logoutTargets {
			if !set.expiresAt.After(now) {
				delete(sys.logoutTargets, key)
			}
		}
		for len(sys.logoutTargets) >= 4096 {
			var oldestKey string
			var oldest time.Time
			for key, set := range sys.logoutTargets {
				if oldestKey == "" || set.expiresAt.Before(oldest) {
					oldestKey, oldest = key, set.expiresAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(sys.logoutTargets, oldestKey)
		}
	}

	sys.logoutMu.Lock()
	for key, until := range sys.logoutReplay {
		if !until.After(now) {
			delete(sys.logoutReplay, key)
		}
	}
	for key, set := range sys.logoutTargets {
		if !set.expiresAt.After(now) {
			delete(sys.logoutTargets, key)
		}
	}
	if _, seen := sys.logoutReplay[replayKey]; seen {
		sys.logoutMu.Unlock()
		return nil, true, "", time.Time{}, nil
	}
	if _, pending := sys.logoutPending[replayKey]; pending {
		// Identical logout is still executing: do not claim 200 success.
		sys.logoutMu.Unlock()
		return nil, false, "", time.Time{}, ErrLogoutInProgress
	}
	if sys.logoutPending == nil {
		sys.logoutPending = make(map[string]struct{})
	}
	if retained, ok := sys.logoutTargets[replayKey]; ok {
		// Retry of a partial failure: re-purge all retained targets locally so a
		// session left unpurged by an earlier local failure is still cleaned before
		// peers are notified and the replay marker is committed.
		sessions := append([]RevokedSession(nil), retained.sessions...)
		retained.expiresAt = exp
		sys.logoutTargets[replayKey] = retained
		sys.logoutPending[replayKey] = struct{}{}
		sys.logoutMu.Unlock()

		keepReservation := false
		defer func() {
			if !keepReservation {
				sys.ReleaseOIDCLogoutReplay(replayKey)
			}
		}()

		if purgeErr := sys.purgeRevokedSessionsExact(ctx, sessions); purgeErr != nil {
			return sessions, false, replayKey, exp, &PartialPurgeError{Err: purgeErr}
		}
		keepReservation = true
		return sessions, false, replayKey, exp, nil
	}
	trimLogoutTargets()
	sys.logoutPending[replayKey] = struct{}{}
	sys.logoutMu.Unlock()

	keepReservation := false
	defer func() {
		if !keepReservation {
			sys.ReleaseOIDCLogoutReplay(replayKey)
		}
	}()

	iss, _ := claims["iss"].(string)
	sub, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	var issuedBefore time.Time
	if raw, ok := claims["iat"]; ok {
		if iat, err := auth.ExpToInt64(raw); err == nil {
			issuedBefore = time.Unix(iat, 0).UTC()
		}
	}
	virtualParent := ""
	if sub != "" {
		virtualParent = OIDCVirtualParent(iss, profile.ClientID, sub)
	}

	// Gather candidates from local cache and, in distributed mode, durable STS
	// records so sessions minted on another node that are not yet cached locally
	// are still selected and propagated to peers for invalidation.
	candidates := make(map[string]UserIdentity)
	for _, id := range sys.ListTempIdentities(nil) {
		candidates[id.Credentials.AccessKey] = id
	}
	if sys.isDistErasure {
		durable := make(map[string]UserIdentity)
		if err := sys.store.loadUsers(ctx, STSUser, durable); err != nil {
			return nil, false, replayKey, exp, &PartialPurgeError{Err: err}
		}
		for accessKey, id := range durable {
			if !id.IsTemp() || id.Credentials.IsExpired() {
				continue
			}
			if local, exists := candidates[accessKey]; exists && local.SessionGeneration == id.SessionGeneration {
				continue
			}
			candidates[accessKey] = id
		}
	}

	var revoked []RevokedSession
	for _, id := range candidates {
		if id.ParentKind != ParentKindOIDC || id.ProviderID != providerID || id.SessionGeneration == "" {
			continue
		}
		if sub != "" && id.Credentials.ParentUser != virtualParent {
			continue
		}
		if sid != "" && id.SID != sid {
			continue
		}
		// iat has second granularity: sessions issued in a later second than iat
		// are newer logins and must survive a delayed logout.
		if !issuedBefore.IsZero() && id.IssuedAt.UTC().Truncate(time.Second).After(issuedBefore) {
			continue
		}
		revoked = append(revoked, RevokedSession{
			AccessKey: id.Credentials.AccessKey, SessionGeneration: id.SessionGeneration,
			ParentKind: id.ParentKind, ParentEpoch: id.ParentEpoch,
			ProviderID: id.ProviderID, ProviderRevision: id.ProviderRevision,
		})
	}

	sys.logoutMu.Lock()
	if sys.logoutTargets == nil {
		sys.logoutTargets = make(map[string]logoutTargetSet)
	}
	trimLogoutTargets()
	sys.logoutTargets[replayKey] = logoutTargetSet{sessions: revoked, expiresAt: exp}
	sys.logoutMu.Unlock()

	// Purge every matched session locally (do not stop on the first error). On
	// any error or panic the deferred guard releases the reservation while
	// retaining targets for idempotent retries.
	if purgeErr := sys.purgeRevokedSessionsExact(ctx, revoked); purgeErr != nil {
		return revoked, false, replayKey, exp, &PartialPurgeError{Err: purgeErr}
	}
	keepReservation = true
	return revoked, false, replayKey, exp, nil
}

// ReleaseOIDCLogoutReplay drops an in-progress back-channel reservation so the
// logout can be retried after a failure. The retained target set is kept until
// CommitOIDCLogoutReplay or expiry so peer retries still target failed sessions.
func (sys *Sys) ReleaseOIDCLogoutReplay(replayKey string) {
	sys.logoutMu.Lock()
	defer sys.logoutMu.Unlock()
	delete(sys.logoutPending, replayKey)
}

// CommitOIDCLogoutReplay records the jti replay marker only after the peer
// invalidation succeeded, converting the in-progress reservation into a
// completed replay record.
func (sys *Sys) CommitOIDCLogoutReplay(replayKey string, now, exp time.Time) {
	sys.logoutMu.Lock()
	defer sys.logoutMu.Unlock()
	delete(sys.logoutPending, replayKey)
	delete(sys.logoutTargets, replayKey)
	if sys.logoutReplay == nil {
		sys.logoutReplay = make(map[string]time.Time)
	}
	for key, until := range sys.logoutReplay {
		if !until.After(now) {
			delete(sys.logoutReplay, key)
		}
	}
	if len(sys.logoutReplay) >= 4096 {
		var oldestKey string
		var oldest time.Time
		for key, until := range sys.logoutReplay {
			if oldestKey == "" || until.Before(oldest) {
				oldestKey, oldest = key, until
			}
		}
		if oldestKey != "" {
			delete(sys.logoutReplay, oldestKey)
		}
	}
	sys.logoutReplay[replayKey] = exp
}
