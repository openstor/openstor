// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/storage/types"
)

func signedGroupRelationshipCondition(r *http.Request) (string, time.Time, error) {
	values := r.Header.Values(iamImpactCondition)
	expiry := r.Header.Values(iamImpactExpires)
	_, signed, ok := strings.Cut(r.Header.Get("Authorization"), "SignedHeaders=")
	signed, _, _ = strings.Cut(signed, ",")
	if !ok || len(values) != 1 || len(values[0]) != 64 || len(expiry) != 1 {
		return "", time.Time{}, types.ErrInvalidArgument
	}
	for _, name := range []string{iamImpactCondition, iamImpactExpires} {
		if !strings.Contains(";"+signed+";", ";"+strings.ToLower(name)+";") {
			return "", time.Time{}, types.ErrInvalidArgument
		}
	}
	if _, err := hex.DecodeString(values[0]); err != nil {
		return "", time.Time{}, types.ErrInvalidArgument
	}
	expires, err := time.Parse(time.RFC3339Nano, expiry[0])
	if err != nil {
		return "", time.Time{}, types.ErrInvalidArgument
	}
	return values[0], expires, nil
}

func (a adminAPIHandlers) IAMRelationshipGroups(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "IAMRelationshipGroups")
	defer globalLogger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	target := query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || query.Get("kind") != "group" || len(query["target"]) != 1 || !iam.ValidBindingName(target) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	if newObjectLayerFn() == nil || globalNotificationSys == nil || serverState.iam == nil || !serverState.iam.Initialized() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	credential, _, _, code := validateAdminSignature(ctx, r, "")
	if code != ErrNone {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(code), r.URL)
		return
	}
	if !iamBindingSupported() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	revision, expires, err := signedGroupRelationshipCondition(r)
	if err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	sha := r.Header.Values("X-Amz-Content-Sha256")
	if r.ContentLength <= 0 || r.ContentLength > 32*1024 || len(sha) != 1 || len(sha[0]) != 64 {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	if _, err := hex.DecodeString(sha[0]); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrContentSHA256Mismatch), r.URL)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	body, err := readConfigurationBody(ctx, r, 32*1024)
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAPIError(ctx, err), r.URL)
		return
	}
	if int64(len(body)) != r.ContentLength {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	args, err := iam.DecodeRelationshipGroupBody(body)
	if err != nil || args.Target != target {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	select {
	case iamRelationshipSlots <- struct{}{}:
		defer func() { <-iamRelationshipSlots }()
	default:
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrSlowDown), r.URL)
		return
	}
	action, _ := iam.RelationshipGroupAction(args.Action)
	result, err := serverState.iam.MutateNativeRelationshipGroup(ctx, args, revision, expires, newIAMMutationGuard(r, credential, action))
	if errors.Is(err, iam.ErrBindingConflict) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrPreconditionFailed), r.URL)
		return
	}
	if errors.Is(err, iam.ErrRelationshipCommitted) {
		writeErrorResponseJSON(ctx, w, APIError{Code: "IAMPropagationIncomplete", Description: "The mutation may have committed but its acknowledgement could not be completed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set(iamRelationshipsCapability, "v1")
	w.Header().Set(iamRelationshipsRevision, result.Impact.Revision)
	data, _ := json.Marshal(result)
	writeSuccessResponseJSON(w, data)
}
