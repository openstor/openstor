// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"

	"github.com/openstor/openstor/internal/iam"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

const iamRelationshipsCapability = "X-OpenStor-IAM-Relationships"

const iamRelationshipsRevision = "X-OpenStor-IAM-Impact-Revision"

// Bound parallel graph serialization even for clients with list permissions.
var iamRelationshipSlots = make(chan struct{}, 4)

func (a adminAPIHandlers) IAMRelationships(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "IAMRelationships")
	defer globalLogger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || !iam.ValidBindingName(target) || (kind != "user" && kind != "group" && kind != "service-account") {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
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
	objectAPI, credential := validateAdminUsersReq(ctx, w, r, action)
	if objectAPI == nil {
		return
	}
	if !iamBindingSupported() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	select {
	case iamRelationshipSlots <- struct{}{}:
		defer func() { <-iamRelationshipSlots }()
	default:
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrSlowDown), r.URL)
		return
	}
	guards := []iam.MutationGuard{
		newIAMMutationGuard(r, credential, action),
		newIAMMutationGuard(r, credential, iampolicy.ListUsersAdminAction),
	}
	snapshot, err := serverState.iam.NativeRelationships(kind, target, time.Now().UTC(), guards...)
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set(iamRelationshipsCapability, "v1")
	w.Header().Set(iamRelationshipsRevision, snapshot.Revision)
	data, _ := json.Marshal(snapshot)
	writeSuccessResponseJSON(w, data)
}
