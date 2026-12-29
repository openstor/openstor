// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/openstor/openstor/internal/s3api"

	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
)

const iamRelationshipsCapability = "X-OpenStor-IAM-Relationships"

const iamRelationshipsRevision = "X-OpenStor-IAM-Impact-Revision"

// Bound parallel graph serialization even for clients with list permissions.
var iamRelationshipSlots = make(chan struct{}, 4)

func (a *Handler) IAMRelationships(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMRelationships")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || !iam.ValidBindingName(target) || (kind != "user" && kind != "group" && kind != "service-account") {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	action := iampolicy.AdminAction(iampolicy.GetUserAdminAction)
	if kind == "group" {
		action = iampolicy.GetGroupAdminAction
	} else if kind == "service-account" {
		action = iampolicy.ListServiceAccountsAdminAction
	}
	// Relations expose child keys; require list authorization in addition to
	// target detail authorization, rather than silently elevating a detail reader.
	objectAPI, credential := a.validateAdminUsersReq(ctx, w, r, action)
	if objectAPI == nil {
		return
	}
	if !a.iamBindingSupported() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	select {
	case iamRelationshipSlots <- struct{}{}:
		defer func() { <-iamRelationshipSlots }()
	default:
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrSlowDown), r.URL)
		return
	}
	guards := []iam.MutationGuard{
		a.newIAMMutationGuard(r, credential, action),
		a.newIAMMutationGuard(r, credential, iampolicy.ListUsersAdminAction),
	}
	snapshot, err := a.proto.IAM.NativeRelationships(kind, target, time.Now().UTC(), guards...)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set(iamRelationshipsCapability, "v1")
	w.Header().Set(iamRelationshipsRevision, snapshot.Revision)
	data, _ := json.Marshal(snapshot)
	a.proto.WriteSuccessResponseJSON(w, data)
}
