// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/s3api"

	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/storage/types"
)

const iamImpactCondition = "X-OpenStor-IAM-Impact-If-Match"

const iamImpactExpires = "X-OpenStor-IAM-Impact-Expires"

func (a *Handler) signedRelationshipCondition(r *http.Request) (string, string, time.Time, error) {
	var expires time.Time
	_, signed, ok := strings.Cut(r.Header.Get("Authorization"), "SignedHeaders=")
	signed, _, _ = strings.Cut(signed, ",")
	values := []string{}
	for _, name := range []string{iamBindingCondition, iamImpactCondition, iamImpactExpires} {
		header := r.Header.Values(name)
		if !ok || len(header) != 1 || !strings.Contains(";"+signed+";", ";"+strings.ToLower(name)+";") {
			return "", "", expires, types.ErrInvalidArgument
		}
		values = append(values, header[0])
	}
	if len(values[0]) != 64 || len(values[1]) != 64 {
		return "", "", expires, types.ErrInvalidArgument
	}
	expires, err := time.Parse(time.RFC3339Nano, values[2])
	if err != nil {
		return "", "", expires, types.ErrInvalidArgument
	}
	return values[0], values[1], expires, nil
}

func (a *Handler) IAMRelationshipBindings(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMRelationshipBindings")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || !iam.ValidBindingName(target) || (kind != "user" && kind != "group") {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	objectAPI, credential := a.validateAdminUsersReq(ctx, w, r, iampolicy.AttachPolicyAdminAction)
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
	var body struct {
		Policies []string `json:"policies"`
	}
	sha := r.Header.Values("X-Amz-Content-Sha256")
	if r.ContentLength <= 0 || r.ContentLength > 32*1024 || len(sha) != 1 || len(sha[0]) != 64 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	if _, err := hex.DecodeString(sha[0]); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrContentSHA256Mismatch), r.URL)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	data, err := a.proto.ReadConfigurationBody(ctx, r, 32*1024)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}
	if int64(len(data)) != r.ContentLength {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body.Policies == nil {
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
	result, err := a.proto.IAM.ReplaceNativeRelationshipBindings(kind, target, bindingRevision, impactRevision, expires, body.Policies, a.newIAMMutationGuard(r, credential, iampolicy.AttachPolicyAdminAction))
	if errors.Is(err, iam.ErrRelationshipCommitted) {
		a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "IAMPropagationIncomplete", Description: "The mutation committed but its acknowledgement could not be completed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
	if errors.Is(err, iam.ErrBindingConflict) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrPreconditionFailed), r.URL)
		return
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set(iamRelationshipsCapability, "v1")
	w.Header().Set(iamRelationshipsRevision, result.Impact.Revision)
	w.Header().Set(iamBindingCapability, "v1")
	w.Header().Set(iamBindingRevision, result.Bindings.Revision)
	data, _ = json.Marshal(result)
	a.proto.WriteSuccessResponseJSON(w, data)
}
