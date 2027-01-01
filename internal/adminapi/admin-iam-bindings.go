// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	authz "github.com/openstor/openstor/internal/iamauthz"
	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
)

const iamBindingCapability = "X-OpenStor-IAM-Bindings"

const iamBindingCondition = "X-OpenStor-IAM-If-Match"

const iamBindingRevision = "X-OpenStor-IAM-Revision"

// This protocol deliberately covers one native IAM writer. Process-local IAM
// locks cannot implement a distributed compare-and-swap against asynchronous
// peers or shared external storage.
func (a *Handler) iamBindingSupported() bool {
	return iam.SupportedFor(a.proto.IAM, a.proto.Capabilities.IsDistErasure, false)
}

// IAMPolicyBindings returns or atomically replaces direct named bindings. It
// never expands inherited group policies or accepts service/temporary targets.
func (a *Handler) IAMPolicyBindings(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMPolicyBindings")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || (kind != "user" && kind != "group") || !iam.ValidBindingName(target) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	action := iampolicy.AdminAction(iampolicy.GetUserAdminAction)
	if kind == "group" {
		action = iampolicy.GetGroupAdminAction
	}
	if r.Method == http.MethodPut {
		action = iampolicy.AttachPolicyAdminAction
	}
	objectAPI, credential := a.validateAdminUsersReq(ctx, w, r, action)
	if objectAPI == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !a.iamBindingSupported() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	var snapshot iam.BindingSnapshot
	if err := a.proto.IAM.ValidateMutationGuard(a.newIAMMutationGuard(r, credential, action)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}
	if r.Method == http.MethodGet {
		snapshot, err = a.proto.IAM.NativeBindings(kind, target)
	} else if r.Method == http.MethodPut {
		// Require one exact revision and ensure it participates in the SigV4
		// signature; an unsigned proxy header cannot authorize replacement.
		revisions := r.Header.Values(iamBindingCondition)
		auth := r.Header.Get("Authorization")
		_, signed, ok := strings.Cut(auth, "SignedHeaders=")
		signed, _, _ = strings.Cut(signed, ",")
		if !ok || len(revisions) != 1 || len(revisions[0]) != 64 || !strings.Contains(";"+signed+";", ";"+strings.ToLower(iamBindingCondition)+";") {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
			return
		}
		var body struct {
			Policies []string `json:"policies"`
		}
		decoder := json.NewDecoder(io.LimitReader(r.Body, 32*1024+1))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF || body.Policies == nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
			return
		}
		snapshot, err = a.proto.IAM.ReplaceNativeBindings(kind, target, revisions[0], body.Policies, a.newIAMMutationGuard(r, credential, action))
	} else {
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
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
	w.Header().Set(iamBindingCapability, "v1")
	w.Header().Set(iamBindingRevision, snapshot.Revision)
	a.proto.WriteSuccessResponseJSON(w, a.proto.EncodeResponseJSON(snapshot))
}

// IAMCreate advertises and executes create-only user/group operations. Both
// routes require the same administrative permission. Request credentials and
// secrets remain encrypted; no secret is returned by the server.
func (a *Handler) IAMCreate(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMCreate")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	query, err := url.ParseQuery(r.URL.RawQuery)
	kind, target := query.Get("kind"), query.Get("target")
	if err != nil || len(query) != 2 || len(query["kind"]) != 1 || len(query["target"]) != 1 || (kind != "user" && kind != "group") || !iam.ValidBindingName(target) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	action := iampolicy.AdminAction(iampolicy.CreateUserAdminAction)
	if kind == "group" {
		action = iampolicy.AddUserToGroupAdminAction
	}
	objectAPI, credential := a.validateAdminUsersReq(ctx, w, r, action)
	if objectAPI == nil {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !a.iamBindingSupported() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	if err := a.proto.IAM.ValidateMutationGuard(a.newIAMMutationGuard(r, credential, action)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("X-OpenStor-IAM-Create", "v1")
		a.proto.WriteSuccessResponseJSON(w, a.proto.EncodeResponseJSON(struct {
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
	data, err := admin.DecryptData(credential.SecretKey, io.LimitReader(r.Body, 32*1024+1))
	if err != nil || len(data) > 20*1024 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	var args iam.CreateRequest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&args) != nil || decoder.Decode(new(any)) != io.EOF {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	err = a.proto.IAM.CreateNativeIAM(kind, target, args, a.newIAMMutationGuard(r, credential, action))
	if errors.Is(err, iam.ErrCreateExists) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrPreconditionFailed), r.URL)
		return
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.Header().Set("X-OpenStor-IAM-Create", "v1")
	a.proto.WriteSuccessNoContent(w)
}

func (a *Handler) IAMUserSecret(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "IAMUserSecret")
	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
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
	w.Header().Set("Cache-Control", "no-store")
	if !a.iamBindingSupported() {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	if err := a.proto.IAM.ValidateMutationGuard(a.newIAMMutationGuard(r, credential, iampolicy.CreateUserAdminAction)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("X-OpenStor-IAM-User-Secret", "v1")
		a.proto.WriteSuccessResponseJSON(w, a.proto.EncodeResponseJSON(struct {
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
	data, err := admin.DecryptData(credential.SecretKey, io.LimitReader(r.Body, 2048))
	if err != nil || len(data) > 1024 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	var args struct {
		NewSecretKey string `json:"newSecretKey"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&args) != nil || decoder.Decode(new(any)) != io.EOF {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}
	if err := a.proto.IAM.RotateNativeIAMSecret(target, args.NewSecretKey, a.newIAMMutationGuard(r, credential, iampolicy.CreateUserAdminAction)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	_ = a.notifyIAMParentGenerationChanged(ctx, target)
	w.Header().Set("X-OpenStor-IAM-User-Secret", "v1")
	a.proto.WriteSuccessNoContent(w)
}

func (a *Handler) newIAMMutationGuard(r *http.Request, credential auth.Credentials, action iampolicy.AdminAction) iam.MutationGuard {
	return iam.NewMutationGuard(credential, authz.Args{AccountName: credential.AccessKey, Action: iampolicy.Action(action), ConditionValues: a.proto.GetConditionValues(r, "", credential.AccessKey, nil)})
}

// notifyIAMParentGenerationChanged propagates an updated parent secret/epoch to
// peer caches and purges peer-cached temporary sessions from older epochs so a
// rotated secret or status change takes effect cluster-wide without waiting for
// the periodic IAM refresh.
func (a *Handler) notifyIAMParentGenerationChanged(ctx context.Context, target string) error {
	if a.Peer == nil || target == "" {
		return nil
	}
	var errs []error
	// InvalidateParent reloads the authoritative parent record (including new
	// users) and purges stale-epoch children on each peer; a separate LoadUser
	// fan-out is redundant and would cause false 503s when only it fails.
	for _, perr := range a.Peer.InvalidateParentWithContext(ctx, string(iam.ParentKindIAM), target, "", "", a.proto.IAM.Revision()) {
		if perr.Err != nil {
			errs = append(errs, perr.Err)
		}
	}
	return errors.Join(errs...)
}
