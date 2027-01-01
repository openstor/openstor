/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/iam"
	authz "github.com/openstor/openstor/internal/iamauthz"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
)

type revokePeerError struct {
	Host string `json:"host"`
	Err  string `json:"error"`
}

type revokeTokensResponse struct {
	Revoked      bool              `json:"revoked"`
	Partial      bool              `json:"partial"`
	AccessKey    string            `json:"accessKey,omitempty"`
	ParentKind   string            `json:"parentKind,omitempty"`
	Parent       string            `json:"parent,omitempty"`
	ProviderID   string            `json:"providerId,omitempty"`
	RevokedCount int               `json:"revokedCount"`
	PeerErrors   []revokePeerError `json:"peerErrors,omitempty"`
	Error        string            `json:"error,omitempty"`
}

func (a *Handler) writeRevokeJSON(w http.ResponseWriter, status int, resp revokeTokensResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func (a *Handler) currentTempIdentity(cred auth.Credentials, claims map[string]interface{}) (iam.UserIdentity, bool) {
	if !cred.IsTemp() {
		return iam.UserIdentity{}, false
	}
	id, ok := a.proto.IAM.TempIdentity(cred.AccessKey)
	if !ok || id.SessionGeneration == "" {
		return iam.UserIdentity{}, false
	}
	if claims != nil {
		if gen, _ := claims[iam.ClaimSessionGeneration].(string); gen != "" && gen != id.SessionGeneration {
			return iam.UserIdentity{}, false
		}
		if kind, _ := claims[iam.ClaimParentKind].(string); kind != "" && kind != string(id.ParentKind) {
			return iam.UserIdentity{}, false
		}
	}
	return id, true
}

func (a *Handler) notifyPeerInvalidation(ctx context.Context, revoked []iam.RevokedSession, revision uint64) []revokePeerError {
	if len(revoked) == 0 || a.Peer == nil {
		return nil
	}
	const maxConcurrentSessionFanout = 16
	sem := make(chan struct{}, maxConcurrentSessionFanout)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var peerErrs []revokePeerError
	for _, session := range revoked {
		wg.Add(1)
		go func(session iam.RevokedSession) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				mu.Lock()
				peerErrs = append(peerErrs, revokePeerError{Host: "context", Err: ctx.Err().Error()})
				mu.Unlock()
				return
			}
			// Per-session bounded budget so one slow peer or many sessions never
			// starve later invalidations inside a single shared 15s timer.
			peerCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			for _, nerr := range a.Peer.InvalidateTempWithContext(peerCtx, session.AccessKey, session.SessionGeneration, revision) {
				if nerr.Err != nil {
					mu.Lock()
					peerErrs = append(peerErrs, revokePeerError{Host: nerr.Host.String(), Err: nerr.Err.Error()})
					mu.Unlock()
				}
			}
		}(session)
	}
	wg.Wait()
	return peerErrs
}

// RevokeTokensSelf revokes only the authenticated temporary credential.
func (a *Handler) RevokeTokensSelf(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(a.proto.Context, 30*time.Second)
	defer cancel()
	cred, claims, _, code := a.proto.ValidateAdminSignature(ctx, r, "")
	if code != s3api.ErrNone {
		a.writeRevokeJSON(w, http.StatusForbidden, revokeTokensResponse{Error: a.proto.APIErrorFor(code).Description})
		return
	}
	id, ok := a.currentTempIdentity(cred, claims)
	if !ok {
		a.writeRevokeJSON(w, http.StatusForbidden, revokeTokensResponse{Error: "only a valid temporary credential may revoke itself"})
		return
	}
	purgeErr := a.proto.IAM.PurgeExact(ctx, id.Credentials.AccessKey, id.SessionGeneration)
	revoked := []iam.RevokedSession{{
		AccessKey:         id.Credentials.AccessKey,
		SessionGeneration: id.SessionGeneration,
		ParentKind:        id.ParentKind,
		ParentEpoch:       id.ParentEpoch,
		ProviderID:        id.ProviderID,
		ProviderRevision:  id.ProviderRevision,
	}}
	// Always notify peers of the exact generation, even when local durable purge
	// failed (local tombstone already blocks local resurrection): leaving peers
	// serving a revoked session is worse. Report partial status honestly.
	peerErrs := a.notifyPeerInvalidation(ctx, revoked, a.proto.IAM.Revision())
	resp := revokeTokensResponse{Revoked: purgeErr == nil, AccessKey: id.Credentials.AccessKey, ParentKind: string(id.ParentKind), RevokedCount: len(revoked), PeerErrors: peerErrs}
	if purgeErr != nil {
		resp.Partial = true
		resp.Error = purgeErr.Error()
		a.writeRevokeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	if len(peerErrs) > 0 {
		resp.Partial = true
		a.writeRevokeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	a.writeRevokeJSON(w, http.StatusOK, resp)
}

func (a *Handler) resolveRevokeScope(r *http.Request, cred auth.Credentials, claims map[string]interface{}, owner bool) (iam.ParentKind, string, string, bool, bool) {
	providerPath := a.proto.URLVar(r, "provider")
	id, identOK := a.currentTempIdentity(cred, claims)
	switch providerPath {
	case "root":
		return iam.ParentKindRoot, a.proto.ActiveCred.AccessKey, "", true, false
	case "iam":
		parent := r.URL.Query().Get("parent")
		if parent == "" && identOK && id.ParentKind == iam.ParentKindIAM {
			parent = id.Credentials.ParentUser
		}
		self := identOK && id.ParentKind == iam.ParentKindIAM && parent != "" && id.Credentials.ParentUser == parent
		// A long-term native IAM user may also target its own parent scope (still
		// subject to the authorization evaluation in RevokeTokensProvider).
		if !cred.IsTemp() && !cred.IsServiceAccount() && parent != "" && cred.AccessKey == parent {
			self = true
		}
		return iam.ParentKindIAM, parent, "", false, self
	case "oidc":
		providerID := r.URL.Query().Get("providerId")
		if providerID == "" {
			providerID = "default"
		}
		parent := r.URL.Query().Get("parent")
		// Self scope is an exact virtual-parent match only. A provider-wide
		// revocation (empty parent) always requires admin authorization; an OIDC
		// credential must never be able to revoke other subjects or the provider.
		self := identOK && id.ParentKind == iam.ParentKindOIDC && id.ProviderID == providerID &&
			parent != "" && id.Credentials.ParentUser == parent
		return iam.ParentKindOIDC, parent, providerID, false, self
	default:
		if _, err := a.proto.IAM.GetUserInfo(providerPath); err == nil {
			self := (identOK && id.ParentKind == iam.ParentKindIAM && id.Credentials.ParentUser == providerPath) ||
				(!cred.IsTemp() && !cred.IsServiceAccount() && cred.AccessKey == providerPath)
			return iam.ParentKindIAM, providerPath, "", false, self
		}
		parent := r.URL.Query().Get("parent")
		self := identOK && id.ParentKind == iam.ParentKindOIDC && id.ProviderID == providerPath &&
			parent != "" && id.Credentials.ParentUser == parent
		return iam.ParentKindOIDC, parent, providerPath, false, self
	}
}

// RevokeTokensProvider performs an explicitly authorized parent/provider-wide
// revocation that rotates the parent/provider generation and purges matching
// temporary credentials.
func (a *Handler) RevokeTokensProvider(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(a.proto.Context, 30*time.Second)
	defer cancel()
	cred, claims, owner, code := a.proto.ValidateAdminSignature(ctx, r, "")
	if code != s3api.ErrNone {
		a.writeRevokeJSON(w, http.StatusForbidden, revokeTokensResponse{Error: a.proto.APIErrorFor(code).Description})
		return
	}
	kind, parent, providerID, _, selfScope := a.resolveRevokeScope(r, cred, claims, owner)
	if kind == iam.ParentKindIAM && parent == "" {
		a.writeRevokeJSON(w, http.StatusBadRequest, revokeTokensResponse{Error: "iam parent scope requires a parent"})
		return
	}
	if !selfScope {
		allowed := a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.DeleteUserAdminAction,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			Claims:          claims,
		})
		if !allowed {
			a.writeRevokeJSON(w, http.StatusForbidden, revokeTokensResponse{Error: "parent/provider-wide revocation requires admin authorization"})
			return
		}
	} else if cred.IsTemp() {
		// Own-scope revocation of a parent revokes sibling sessions too, so a
		// temporary credential's inline session policy must permit it (evaluated
		// positively inside evaluateSessionPolicy). Exact per-session logout
		// remains available through /revoke-tokens/self regardless.
		allowed := a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.DeleteUserAdminAction,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         false,
			Claims:          claims,
			DenyOnly:        true,
		})
		if !allowed {
			a.writeRevokeJSON(w, http.StatusForbidden, revokeTokensResponse{Error: "session policy does not allow parent-wide self revocation"})
			return
		}
	}
	revoked, err := a.proto.IAM.RevokeParent(ctx, kind, parent, providerID)
	var partialPurge *iam.PartialPurgeError
	isPartialPurge := errors.As(err, &partialPurge)
	if err != nil && !isPartialPurge {
		status := http.StatusInternalServerError
		if errors.Is(err, types.ErrNoSuchUser) || errors.Is(err, types.ErrIAMActionNotAllowed) || errors.Is(err, iam.ErrInvalidIdentity) {
			status = http.StatusBadRequest
		}
		a.writeRevokeJSON(w, status, revokeTokensResponse{Error: err.Error()})
		return
	}
	// Attach the rotated generation to peer invalidation messages.
	var parentEpoch string
	switch kind {
	case iam.ParentKindRoot:
		parentEpoch = a.proto.IAM.RootEpoch()
	case iam.ParentKindIAM:
		parentEpoch = a.proto.IAM.ParentEpochFor(parent)
	}
	peerErrs := a.notifyPeerInvalidation(ctx, revoked, a.proto.IAM.Revision())
	// Propagate rotating parent/root/provider generations explicitly (and without
	// redundant LoadUser fan-out: InvalidateParent reloads the durable parent on
	// peers). Non-rotating OIDC virtual-parent revocation intentionally omits a
	// broad InvalidateParent: exact generation-checked InvalidateTemp messages for
	// the durable+local complete target set above never kill fresh logins.
	rotating := !(kind == iam.ParentKindOIDC && parent != "")
	if rotating && a.Peer != nil {
		for _, nerr := range a.Peer.InvalidateParentWithContext(ctx, string(kind), parent, providerID, parentEpoch, a.proto.IAM.Revision()) {
			if nerr.Err != nil {
				peerErrs = append(peerErrs, revokePeerError{Host: nerr.Host.String(), Err: nerr.Err.Error()})
			}
		}
	} else if !isPartialPurge && len(peerErrs) == 0 {
		// Only clear durable retained exact targets after every peer acknowledged
		// their generation-checked InvalidateTemp messages. Retained targets are
		// re-sent on any subsequent retry hitting any cluster node until cleared.
		if clearErr := a.proto.IAM.ClearRevokeTargets(ctx, kind, parent, providerID, revoked); clearErr != nil {
			peerErrs = append(peerErrs, revokePeerError{Host: "retained-revoke-targets", Err: clearErr.Error()})
		}
	}
	resp := revokeTokensResponse{
		Revoked: !isPartialPurge, ParentKind: string(kind), Parent: parent, ProviderID: providerID,
		RevokedCount: len(revoked), PeerErrors: peerErrs,
	}
	if isPartialPurge {
		resp.Partial = true
		resp.Error = partialPurge.Error()
		a.writeRevokeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	if len(peerErrs) > 0 {
		resp.Partial = true
		a.writeRevokeJSON(w, http.StatusServiceUnavailable, resp)
		return
	}
	a.writeRevokeJSON(w, http.StatusOK, resp)
}
