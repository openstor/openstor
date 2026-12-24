// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
	"github.com/openstor/openstor/pkg/madmin"
)

const selfCredentialsHeader = "X-OpenStor-Self-Credentials"

type selfCredentialsInfo struct {
	Kind            string `json:"kind"`
	Status          string `json:"status"`
	CanRotateSecret bool   `json:"canRotateSecret"`
}

func selfCredentialsKind(cred auth.Credentials, owner bool) string {
	switch {
	case owner:
		return "root"
	case cred.IsServiceAccount():
		return "service"
	case cred.IsTemp():
		return "sts"
	default:
		return "iam"
	}
}

func selfSecretArgs(r *http.Request, cred auth.Credentials, claims map[string]interface{}) iampolicy.Args {
	return iampolicy.Args{
		AccountName: cred.AccessKey, Groups: cred.Groups, Action: iampolicy.CreateUserAdminAction,
		ConditionValues: getConditionValues(r, "", cred.AccessKey, claims), Claims: claims, DenyOnly: true,
	}
}

// IAM's in-memory lock cannot serialize another node's cache or an external
// authorization service. Rotation remains disabled in those deployments.
func selfCredentialsRotationSupported() bool {
	return serverState.iam != nil && serverState.iam.SelfCredentialsRotationSupported()
}

// SelfCredentials exposes only identity class and an advisory rotation hint.
// PUT performs the authorization again; this response grants no capabilities.
func (a adminAPIHandlers) SelfCredentials(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "SelfCredentials")
	defer globalLogger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	if newObjectLayerFn() == nil || globalNotificationSys == nil || !serverState.iam.Initialized() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	cred, claims, owner, code := validateAdminSignature(ctx, r, "")
	if code != ErrNone {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(code), r.URL)
		return
	}
	w.Header().Set(selfCredentialsHeader, "v1")
	kind := selfCredentialsKind(cred, owner)
	status := "enabled"
	if cred.Status == auth.AccountOff {
		status = "disabled"
	}
	args := selfSecretArgs(r, cred, claims)
	allowed := kind == "iam" && status == "enabled" && selfCredentialsRotationSupported() && serverState.iam.IsAllowed(args)
	if r.Method == http.MethodGet {
		data, _ := json.Marshal(selfCredentialsInfo{Kind: kind, Status: status, CanRotateSecret: allowed})
		writeSuccessResponseJSON(w, data)
		return
	}
	if r.Method != http.MethodPut || !allowed {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}
	if len(r.URL.RawQuery) != 0 || r.ContentLength <= 0 || r.ContentLength > 4096 {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	shaValues := r.Header.Values("X-Amz-Content-Sha256")
	if len(shaValues) != 1 || len(shaValues[0]) != 64 {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrContentSHA256Mismatch), r.URL)
		return
	}
	if _, err := hex.DecodeString(shaValues[0]); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrContentSHA256Mismatch), r.URL)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	// Consume the hash reader through EOF before decryption. Limiting it to
	// ContentLength can manufacture EOF without checking the underlying digest.
	encrypted, err := readConfigurationBody(ctx, r, 4096)
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if int64(len(encrypted)) != r.ContentLength {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	// The body is encrypted with the currently signed secret, just like other
	// admin credential mutations. Never include decrypt/decode details in logs.
	data, err := madmin.DecryptData(cred.SecretKey, bytes.NewReader(encrypted))
	if err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminConfigBadJSON), r.URL)
		return
	}
	secret, err := iam.DecodeSelfCredentialSecret(data)
	if err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	if err = serverState.iam.RotateSelfSecret(ctx, cred.AccessKey, cred.SecretKey, secret, args); err != nil {
		if errors.Is(err, iam.ErrSelfSecretConflict) {
			writeErrorResponseJSON(ctx, w, APIError{Code: "CredentialConflict", Description: "The credential changed before this request completed.", HTTPStatusCode: http.StatusConflict}, r.URL)
		} else if errors.Is(err, types.ErrInvalidArgument) {
			writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
		} else if errors.Is(err, types.ErrIAMActionNotAllowed) {
			writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		} else {
			writeErrorResponseJSON(ctx, w, toAdminAPIErr(ctx, err), r.URL)
		}
		return
	}
	// Persistence has committed. A peer reload failure is an uncertain global
	// outcome, rather than an invitation to retry with the old secret.
	for _, peer := range globalNotificationSys.LoadUserWithContext(ctx, cred.AccessKey, false) {
		if peer.Err != nil {
			writeErrorResponseJSON(ctx, w, APIError{Code: "CredentialPropagationIncomplete", Description: "The credential was saved, but a peer reload could not be confirmed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
			return
		}
	}
	writeSuccessNoContent(w)
}
