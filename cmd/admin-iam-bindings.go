// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/pkg/auth"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
	"github.com/openstor/openstor/pkg/madmin"
)

const iamBindingCapability = "X-OpenStor-IAM-Bindings"

const iamBindingCondition = "X-OpenStor-IAM-If-Match"

const iamBindingRevision = "X-OpenStor-IAM-Revision"

// This protocol deliberately covers one native IAM writer. Process-local IAM
// locks cannot implement a distributed compare-and-swap against asynchronous
// peers or shared external storage.
func iamBindingSupported() bool {
	return iam.SupportedFor(serverState.iam, globalIsDistErasure, false)
}

// IAMPolicyBindings returns or atomically replaces direct named bindings. It
// never expands inherited group policies or accepts service/temporary targets.
func (a adminAPIHandlers) IAMPolicyBindings(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "IAMPolicyBindings")
	defer globalLogger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || (kind != "user" && kind != "group") || !iam.ValidBindingName(target) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	action := iampolicy.AdminAction(iampolicy.GetUserAdminAction)
	if kind == "group" {
		action = iampolicy.GetGroupAdminAction
	}
	if r.Method == http.MethodPut {
		action = iampolicy.AttachPolicyAdminAction
	}
	objectAPI, credential := validateAdminUsersReq(ctx, w, r, action)
	if objectAPI == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !iamBindingSupported() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	var snapshot iam.BindingSnapshot
	if err := serverState.iam.ValidateMutationGuard(newIAMMutationGuard(r, credential, action)); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}
	if r.Method == http.MethodGet {
		snapshot, err = serverState.iam.NativeBindings(kind, target)
	} else if r.Method == http.MethodPut {
		// Require one exact revision and ensure it participates in the SigV4
		// signature; an unsigned proxy header cannot authorize replacement.
		revisions := r.Header.Values(iamBindingCondition)
		auth := r.Header.Get("Authorization")
		_, signed, ok := strings.Cut(auth, "SignedHeaders=")
		signed, _, _ = strings.Cut(signed, ",")
		if !ok || len(revisions) != 1 || len(revisions[0]) != 64 || !strings.Contains(";"+signed+";", ";"+strings.ToLower(iamBindingCondition)+";") {
			writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
			return
		}
		var body struct {
			Policies []string `json:"policies"`
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 32*1024+1))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body.Policies == nil {
			writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
			return
		}
		snapshot, err = serverState.iam.ReplaceNativeBindings(kind, target, revisions[0], body.Policies, newIAMMutationGuard(r, credential, action))
	} else {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if errors.Is(err, iam.ErrBindingConflict) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrPreconditionFailed), r.URL)
		return
	}
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set(iamBindingCapability, "v1")
	w.Header().Set(iamBindingRevision, snapshot.Revision)
	writeSuccessResponseJSON(w, encodeResponseJSON(snapshot))
}

// IAMCreate advertises and executes create-only user/group operations. Both
// routes require the same administrative permission. Request credentials and
// secrets remain encrypted; no secret is returned by the server.
func (a adminAPIHandlers) IAMCreate(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "IAMCreate")
	defer globalLogger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || (kind != "user" && kind != "group") || !iam.ValidBindingName(target) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	action := iampolicy.AdminAction(iampolicy.CreateUserAdminAction)
	if kind == "group" {
		action = iampolicy.AddUserToGroupAdminAction
	}
	objectAPI, credential := validateAdminUsersReq(ctx, w, r, action)
	if objectAPI == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !iamBindingSupported() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	if err := serverState.iam.ValidateMutationGuard(newIAMMutationGuard(r, credential, action)); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("X-OpenStor-IAM-Create", "v1")
		writeSuccessResponseJSON(w, encodeResponseJSON(struct {
			Kind       string `json:"kind"`
			Target     string `json:"target"`
			CreateOnly bool   `json:"createOnly"`
		}{kind, target, true}))
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	data, err := madmin.DecryptData(credential.SecretKey, io.LimitReader(r.Body, 32*1024+1))
	if err != nil || len(data) > 20*1024 {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	var args iam.CreateRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&args) != nil || decoder.Decode(new(any)) != io.EOF {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	err = serverState.iam.CreateNativeIAM(kind, target, args, newIAMMutationGuard(r, credential, action))
	if errors.Is(err, iam.ErrCreateExists) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrPreconditionFailed), r.URL)
		return
	}
	if err != nil {
		writeErrorResponseJSON(ctx, w, toAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set("X-OpenStor-IAM-Create", "v1")
	writeSuccessNoContent(w)
}

func (a adminAPIHandlers) IAMUserSecret(w http.ResponseWriter, r *http.Request) {
	ctx := newContext(r, w, "IAMUserSecret")
	defer globalLogger.AuditLog(ctx, w, r, mustGetClaimsFromToken(r))
	query, err := url.ParseQuery(r.URL.RawQuery)
	target := query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || query.Get("kind") != "user" || len(query["target"]) != 1 || !iam.ValidBindingName(target) {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	objectAPI, credential := validateAdminUsersReq(ctx, w, r, iampolicy.CreateUserAdminAction)
	if objectAPI == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !iamBindingSupported() {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	if err := serverState.iam.ValidateMutationGuard(newIAMMutationGuard(r, credential, iampolicy.CreateUserAdminAction)); err != nil {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAccessDenied), r.URL)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("X-OpenStor-IAM-User-Secret", "v1")
		writeSuccessResponseJSON(w, encodeResponseJSON(struct {
			Kind       string `json:"kind"`
			Target     string `json:"target"`
			SecretOnly bool   `json:"secretOnly"`
		}{"user", target, true}))
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	data, err := madmin.DecryptData(credential.SecretKey, io.LimitReader(r.Body, 2048))
	if err != nil || len(data) > 1024 {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	var args struct {
		NewSecretKey string `json:"newSecretKey"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&args) != nil || decoder.Decode(new(any)) != io.EOF {
		writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrAdminInvalidArgument), r.URL)
		return
	}
	if err := serverState.iam.RotateNativeIAMSecret(target, args.NewSecretKey, newIAMMutationGuard(r, credential, iampolicy.CreateUserAdminAction)); err != nil {
		writeErrorResponseJSON(ctx, w, toAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set("X-OpenStor-IAM-User-Secret", "v1")
	writeSuccessNoContent(w)
}

func newIAMMutationGuard(r *http.Request, credential auth.Credentials, action iampolicy.AdminAction) iam.MutationGuard {
	return iam.NewMutationGuard(credential, iampolicy.Args{AccountName: credential.AccessKey, Action: iampolicy.Action(action), ConditionValues: getConditionValues(r, "", credential.AccessKey, nil)})
}
