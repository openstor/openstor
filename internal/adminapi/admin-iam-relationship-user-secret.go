// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
)

func (a *Handler) IAMRelationshipUserSecret(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMRelationshipUserSecret")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	target := query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || query.Get("kind") != "user" || len(query["target"]) != 1 || !iam.ValidBindingName(target) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	objectAPI, credential := a.validateAdminUsersReq(ctx, w, r, iampolicy.CreateUserAdminAction)
	if objectAPI == nil {
		return
	}
	if !a.iamBindingSupported() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	bindingRevision, impactRevision, expires, err := a.signedRelationshipCondition(r)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	if r.ContentLength <= 0 || r.ContentLength > 4096 {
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
	encrypted, err := a.proto.ReadConfigurationBody(ctx, r, 4096)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}
	if int64(len(encrypted)) != r.ContentLength {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	body, err := admin.DecryptData(credential.SecretKey, bytes.NewReader(encrypted))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}
	secret, err := iam.DecodeSelfCredentialSecret(body)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	select {
	case iamRelationshipSlots <- struct{}{}:
		defer func() { <-iamRelationshipSlots }()
	default:
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrSlowDown), r.URL)
		return
	}
	result, err := a.proto.IAM.RotateNativeRelationshipUserSecret(ctx, target, bindingRevision, impactRevision, expires, secret, a.newIAMMutationGuard(r, credential, iampolicy.CreateUserAdminAction))
	if errors.Is(err, iam.ErrBindingConflict) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrPreconditionFailed), r.URL)
		return
	}
	if errors.Is(err, iam.ErrRelationshipCommitted) {
		// Partial cascade may have committed: converge peers with current generation.
		_ = a.notifyIAMParentGenerationChanged(ctx, target)
		a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "IAMPropagationIncomplete", Description: "The mutation committed but its acknowledgement could not be completed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	_ = a.notifyIAMParentGenerationChanged(ctx, target)
	w.Header().Set(iamRelationshipsCapability, "v1")
	w.Header().Set(iamRelationshipsRevision, result.Impact.Revision)
	w.Header().Set(iamBindingCapability, "v1")
	w.Header().Set(iamBindingRevision, result.Bindings.Revision)
	data, _ := json.Marshal(result)
	a.proto.WriteSuccessResponseJSON(w, data)
}
