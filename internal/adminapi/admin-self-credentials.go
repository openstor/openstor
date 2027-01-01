// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	authz "github.com/openstor/openstor/internal/iamauthz"
	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/storage/types"
)

const selfCredentialsHeader = "X-OpenStor-Self-Credentials"

type selfCredentialsInfo struct {
	Kind            string `json:"kind"`
	Status          string `json:"status"`
	CanRotateSecret bool   `json:"canRotateSecret"`
}

func (a *Handler) selfCredentialsKind(cred auth.Credentials, owner bool) string {
	switch {
	case owner:
		return "root"
	case cred.IsServiceAccount():
		return "service"
	case cred.IsTemp():
		if id, ok := a.proto.IAM.TempIdentity(cred.AccessKey); ok {
			switch id.ParentKind {
			case iam.ParentKindRoot:
				return "root"
			case iam.ParentKindOIDC:
				return "oidc"
			case iam.ParentKindIAM:
				// Native IAM temporary credentials are persisted in sessionStorage.
				return "iam"
			}
		}
		// Fail closed: unclassified temporary credentials must not become
		// recoverable sessionStorage sessions.
		return "root"
	default:
		return "iam"
	}
}

func (a *Handler) selfSecretArgs(r *http.Request, cred auth.Credentials, claims map[string]interface{}) authz.Args {
	return authz.Args{
		AccountName: cred.AccessKey, Groups: cred.Groups, Action: iampolicy.CreateUserAdminAction,
		ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims), Claims: claims, DenyOnly: true,
	}
}

// IAM's in-memory lock cannot serialize another node's cache or an external
// authorization service. Rotation remains disabled in those deployments.
func (a *Handler) selfCredentialsRotationSupported() bool {
	return a.proto.IAM != nil && a.proto.IAM.SelfCredentialsRotationSupported()
}

// SelfCredentials exposes only identity class and an advisory rotation hint.
// PUT performs the authorization again; this response grants no capabilities.
func (a *Handler) SelfCredentials(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SelfCredentials")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	if a.proto.NewObjectLayerFn() == nil || a.Peer == nil || !a.proto.IAM.Initialized() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}
	cred, claims, owner, code := a.proto.ValidateAdminSignature(ctx, r, "")
	if code != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(code), r.URL)
		return
	}
	w.Header().Set(selfCredentialsHeader, "v1")
	kind := a.selfCredentialsKind(cred, owner)
	status := "enabled"
	if cred.Status == auth.AccountOff {
		status = "disabled"
	}
	args := a.selfSecretArgs(r, cred, claims)
	allowed := kind == "iam" && !cred.IsTemp() && !cred.IsServiceAccount() && status == "enabled" && a.selfCredentialsRotationSupported() && a.proto.IAM.IsAllowed(args)
	if r.Method == http.MethodGet {
		data, _ := json.Marshal(selfCredentialsInfo{Kind: kind, Status: status, CanRotateSecret: allowed})
		a.proto.WriteSuccessResponseJSON(w, data)
		return
	}
	if r.Method != http.MethodPut || !allowed {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}
	if len(r.URL.RawQuery) != 0 || r.ContentLength <= 0 || r.ContentLength > 4096 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	shaValues := r.Header.Values("X-Amz-Content-Sha256")
	if len(shaValues) != 1 || len(shaValues[0]) != 64 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrContentSHA256Mismatch), r.URL)
		return
	}
	if _, err := hex.DecodeString(shaValues[0]); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrContentSHA256Mismatch), r.URL)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Consume the hash reader through EOF before decryption. Limiting it to
	// ContentLength can manufacture EOF without checking the underlying digest.
	encrypted, err := a.proto.ReadConfigurationBody(ctx, r, 4096)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}
	if int64(len(encrypted)) != r.ContentLength {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	// The body is encrypted with the currently signed secret, just like other
	// admin credential mutations. Never include decrypt/decode details in logs.
	data, err := admin.DecryptData(cred.SecretKey, bytes.NewReader(encrypted))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}
	secret, err := iam.DecodeSelfCredentialSecret(data)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	if err = a.proto.IAM.RotateSelfSecret(ctx, cred.AccessKey, cred.SecretKey, secret, args); err != nil {
		if errors.Is(err, iam.ErrSelfSecretConflict) {
			a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "CredentialConflict", Description: "The credential changed before this request completed.", HTTPStatusCode: http.StatusConflict}, r.URL)
		} else if errors.Is(err, types.ErrInvalidArgument) {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		} else if errors.Is(err, types.ErrIAMActionNotAllowed) {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		} else {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		}
		return
	}
	// Persistence has committed. Propagate both user reload and parent epoch
	// invalidation (so peer caches drop sessions minted under the old secret).
	// A peer failure is an uncertain global outcome, not a silent success.
	if err := a.notifyIAMParentGenerationChanged(ctx, cred.AccessKey); err != nil {
		a.proto.Logger.LogIf(ctx, err)
		a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "CredentialPropagationIncomplete", Description: "The credential was saved, but a peer reload could not be confirmed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
	a.proto.WriteSuccessNoContent(w)
}
