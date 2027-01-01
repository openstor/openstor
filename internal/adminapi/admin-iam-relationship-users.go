// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor/internal/iam"
)

func (a *Handler) IAMRelationshipUsers(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMRelationshipUsers")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	target := query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || query.Get("kind") != "user" || len(query["target"]) != 1 || !iam.ValidBindingName(target) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	if a.proto.NewObjectLayerFn() == nil || a.Peer == nil || a.proto.IAM == nil || !a.proto.IAM.Initialized() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}
	credential, _, _, code := a.proto.ValidateAdminSignature(ctx, r, "")
	if code != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(code), r.URL)
		return
	}
	if !a.iamBindingSupported() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	revision, expires, err := a.signedGroupRelationshipCondition(r)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	sha := r.Header.Values("X-Amz-Content-Sha256")
	if r.ContentLength <= 0 || r.ContentLength > 4096 || len(sha) != 1 || len(sha[0]) != 64 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	if _, err := hex.DecodeString(sha[0]); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrContentSHA256Mismatch), r.URL)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, err := a.proto.ReadConfigurationBody(ctx, r, 4096)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}
	if int64(len(data)) != r.ContentLength {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	args, err := iam.DecodeRelationshipUserBody(data)
	if err != nil || args.Target != target {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	select {
	case iamRelationshipSlots <- struct{}{}:
		defer func() { <-iamRelationshipSlots }()
	default:
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrSlowDown), r.URL)
		return
	}
	action, _ := iam.RelationshipUserAction(args.Action)
	result, err := a.proto.IAM.MutateNativeRelationshipUser(ctx, args, revision, expires, a.newIAMMutationGuard(r, credential, action))
	if errors.Is(err, iam.ErrBindingConflict) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrPreconditionFailed), r.URL)
		return
	}
	if errors.Is(err, iam.ErrRelationshipCommitted) {
		// Partial mutation may have committed: converge peers with current generation.
		_ = a.notifyIAMParentGenerationChanged(ctx, args.Target)
		a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "IAMPropagationIncomplete", Description: "The mutation may have committed but its acknowledgement could not be completed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	_ = a.notifyIAMParentGenerationChanged(ctx, args.Target)
	w.Header().Set(iamRelationshipsCapability, "v1")
	w.Header().Set(iamRelationshipsRevision, result.Impact.Revision)
	data, _ = json.Marshal(result)
	a.proto.WriteSuccessResponseJSON(w, data)
}
