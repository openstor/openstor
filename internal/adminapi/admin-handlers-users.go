/*
 * MinIO Cloud Storage, (C) 2019-2020 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	authz "github.com/openstor/openstor/internal/iamauthz"
	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
)

func (a *Handler) validateAdminUsersReq(ctx context.Context, w http.ResponseWriter, r *http.Request, action iampolicy.AdminAction) (types.ObjectLayer, auth.Credentials) {
	var cred auth.Credentials
	var adminAPIErr s3api.APIErrorCode

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return nil, cred
	}

	// Validate request signature.
	cred, adminAPIErr = a.proto.CheckAdminRequestAuth(ctx, r, action, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return nil, cred
	}

	return objectAPI, cred
}

// RemoveUser - DELETE /openstor/admin/v3/remove-user?accessKey=<access_key>
func (a *Handler) RemoveUser(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "RemoveUser")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.DeleteUserAdminAction)
	if objectAPI == nil {
		return
	}

	accessKey := a.proto.URLVar(r, "accessKey")

	ok, _, err := a.proto.IAM.IsTempUser(accessKey)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	if ok {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, types.ErrIAMActionNotAllowed), r.URL)
		return
	}

	if err := a.proto.IAM.DeleteUser(accessKey); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to delete user.
	for _, nerr := range a.Peer.DeleteUser(accessKey) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}
}

// ListUsers - GET /openstor/admin/v3/list-users
func (a *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ListUsers")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, cred := a.validateAdminUsersReq(ctx, w, r, iampolicy.ListUsersAdminAction)
	if objectAPI == nil {
		return
	}

	password := cred.SecretKey

	allCredentials, err := a.proto.IAM.ListUsers()
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	data, err := json.Marshal(allCredentials)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	econfigData, err := admin.EncryptData(password, data)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, econfigData)
}

// GetUserInfo - GET /openstor/admin/v3/user-info
func (a *Handler) GetUserInfo(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "GetUserInfo")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	name := a.proto.URLVar(r, "accessKey")

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	// Only a long-term user may read its own info implicitly. Temporary and
	// service-account credentials (including root/IAM/OIDC children) must be
	// authorized through the typed branch using the authenticated child access
	// key, never by borrowing the parent identity.
	implicitPerm := !cred.IsTemp() && !cred.IsServiceAccount() && name == cred.AccessKey
	if !implicitPerm {
		if !a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.GetUserAdminAction,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			Claims:          claims,
		}) {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
			return
		}
	}

	userInfo, err := a.proto.IAM.GetUserInfo(name)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	data, err := json.Marshal(userInfo)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, data)
}

// UpdateGroupMembers - PUT /openstor/admin/v3/update-group-members
func (a *Handler) UpdateGroupMembers(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "UpdateGroupMembers")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.AddUserToGroupAdminAction)
	if objectAPI == nil {
		return
	}

	defer r.Body.Close()
	data, err := io.ReadAll(r.Body)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	var updReq admin.GroupAddRemove
	err = json.Unmarshal(data, &updReq)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	if updReq.IsRemove {
		err = a.proto.IAM.RemoveUsersFromGroup(updReq.Group, updReq.Members)
	} else {
		err = a.proto.IAM.AddUsersToGroup(updReq.Group, updReq.Members)
	}

	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to load group.
	for _, nerr := range a.Peer.LoadGroup(updReq.Group) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}
}

// GetGroup - /openstor/admin/v3/group?group=mygroup1
func (a *Handler) GetGroup(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "GetGroup")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.GetGroupAdminAction)
	if objectAPI == nil {
		return
	}

	group := a.proto.URLVar(r, "group")

	gdesc, err := a.proto.IAM.GetGroupDescription(group)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	body, err := json.Marshal(gdesc)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, body)
}

// ListGroups - GET /openstor/admin/v3/groups
func (a *Handler) ListGroups(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ListGroups")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.ListGroupsAdminAction)
	if objectAPI == nil {
		return
	}

	groups, err := a.proto.IAM.ListGroups()
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	body, err := json.Marshal(groups)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, body)
}

// SetGroupStatus - PUT /openstor/admin/v3/set-group-status?group=mygroup1&status=enabled
func (a *Handler) SetGroupStatus(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SetGroupStatus")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.EnableGroupAdminAction)
	if objectAPI == nil {
		return
	}

	group := a.proto.URLVar(r, "group")
	status := a.proto.URLVar(r, "status")

	var err error
	if status == iam.StatusEnabled {
		err = a.proto.IAM.SetGroupStatus(group, true)
	} else if status == iam.StatusDisabled {
		err = a.proto.IAM.SetGroupStatus(group, false)
	} else {
		err = types.ErrInvalidArgument
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to reload user.
	for _, nerr := range a.Peer.LoadGroup(group) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}
}

// SetUserStatus - PUT /openstor/admin/v3/set-user-status?accessKey=<access_key>&status=[enabled|disabled]
func (a *Handler) SetUserStatus(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SetUserStatus")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.EnableUserAdminAction)
	if objectAPI == nil {
		return
	}

	accessKey := a.proto.URLVar(r, "accessKey")
	status := a.proto.URLVar(r, "status")

	// This API is not allowed to lookup accessKey user status
	if accessKey == a.proto.ActiveCred.AccessKey {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	if err := a.proto.IAM.SetUserStatus(accessKey, admin.AccountStatus(status)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Propagate updated parent status and epoch to all peers and purge stale children.
	// Local persistence already committed; if peers cannot confirm propagation,
	// report honest 503 propagation-incomplete rather than false cluster success.
	if perr := a.notifyIAMParentGenerationChanged(ctx, accessKey); perr != nil {
		a.proto.Logger.LogIf(ctx, perr)
		a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "CredentialPropagationIncomplete", Description: "The user change was saved, but a peer propagation could not be confirmed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
}

// AddUser - PUT /openstor/admin/v3/add-user?accessKey=<access_key>
func (a *Handler) AddUser(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "AddUser")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	accessKey := a.proto.URLVar(r, "accessKey")

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	// Not allowed to add a user with same access key as root credential
	if owner && accessKey == cred.AccessKey {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAddUserInvalidArgument), r.URL)
		return
	}

	if (cred.IsTemp() || cred.IsServiceAccount()) && cred.ParentUser == accessKey {
		// Incoming access key matches parent user then we should
		// reject password change requests.
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAddUserInvalidArgument), r.URL)
		return
	}

	implicitPerm := !cred.IsTemp() && !cred.IsServiceAccount() && accessKey == cred.AccessKey
	if !implicitPerm {
		// Authorize the authenticated child credential (typed root/IAM/OIDC
		// temporary branch) rather than borrowing the parent identity.
		if !a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.CreateUserAdminAction,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			Claims:          claims,
		}) {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
			return
		}
	}

	if implicitPerm && !a.proto.IAM.IsAllowed(authz.Args{
		AccountName:     accessKey,
		Groups:          cred.Groups,
		Action:          iampolicy.CreateUserAdminAction,
		ConditionValues: a.proto.GetConditionValues(r, "", accessKey, claims),
		IsOwner:         owner,
		Claims:          claims,
		DenyOnly:        true, // check if changing password is explicitly denied.
	}) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}

	if r.ContentLength > s3api.MaxEConfigJSONSize || r.ContentLength == -1 {
		// More than maxConfigSize bytes were available
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigTooLarge), r.URL)
		return
	}

	password := cred.SecretKey
	configBytes, err := admin.DecryptData(password, io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.Logger.LogIf(ctx, err)
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}

	var uinfo admin.UserInfo
	if err = json.Unmarshal(configBytes, &uinfo); err != nil {
		a.proto.Logger.LogIf(ctx, err)
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}

	// SECURITY (CVE-2021-43858 / GHSA-j6jc-jqqc-p6cx): the AddUser admin API
	// must not be a backdoor for attaching policies. Upstream MinIO PR #13976
	// closed this by ignoring admin.UserInfo.PolicyName silently inside
	// IAMSys.CreateUser (see cmd/iam.go: the "PolicyName field is
	// intentionally ignored here" guard around the create-user path). We add
	// the second layer of defense here at the handler boundary: any caller
	// that ships PolicyName on the wire is rejected with HTTP 400 and pointed
	// at SetPolicyForUserOrGroup, which performs its own AttachPolicy
	// authorisation check. This way a future regression that removes the
	// silent-strip in IAMSys.CreateUser still cannot turn AddUser into a
	// privilege-escalation primitive.
	if uinfo.PolicyName != "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminUserInfoPolicyNameNotAllowed), r.URL)
		return
	}

	createOnly := r.URL.Query().Get("createOnly") == "true"
	if createOnly {
		err = a.proto.IAM.CreateUserIfAbsent(accessKey, uinfo)
	} else {
		err = a.proto.IAM.CreateUser(accessKey, uinfo)
	}
	if err != nil {
		if errors.Is(err, iam.ErrUserAlreadyExists) {
			a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "UserAlreadyExists", Description: "The specified user already exists.", HTTPStatusCode: http.StatusConflict}, r.URL)
			return
		}
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Propagate new/updated parent secret/epoch to all peers and purge stale children.
	if perr := a.notifyIAMParentGenerationChanged(ctx, accessKey); perr != nil {
		a.proto.Logger.LogIf(ctx, perr)
		a.proto.WriteErrorResponseJSON(ctx, w, s3api.APIError{Code: "CredentialPropagationIncomplete", Description: "The user was saved, but a peer propagation could not be confirmed.", HTTPStatusCode: http.StatusServiceUnavailable}, r.URL)
		return
	}
}

// AddServiceAccount - PUT /openstor/admin/v3/add-service-account
func (a *Handler) AddServiceAccount(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "AddServiceAccount")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	lockedNative := !cred.IsTemp() && !cred.IsServiceAccount()
	protectedCreation := len(r.Header.Values(iamServiceCreationCapability)) != 0
	if protectedCreation {
		if err := a.signedNativeServiceCreation(r); err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
		if !lockedNative || !a.iamBindingSupported() {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
			return
		}
	}
	var proof iam.ServiceCreationProof
	if lockedNative {
		var captureErr error
		proof, captureErr = a.proto.IAM.CaptureNativeServiceCreation(cred)
		if captureErr != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, captureErr), r.URL)
			return
		}
	}
	var reqBytes []byte
	var err error
	if protectedCreation {
		proof.Revision, proof.Expires, err = a.signedGroupRelationshipCondition(r)
		if err == nil {
			reqBytes, err = a.readProtectedServiceCreation(ctx, r, cred.SecretKey)
		}
	} else {
		reqBytes, err = admin.DecryptData(cred.SecretKey, io.LimitReader(r.Body, r.ContentLength))
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}

	var createReq admin.AddServiceAccountReq
	if err = json.Unmarshal(reqBytes, &createReq); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}

	if protectedCreation {
		if !iam.ValidBindingName(createReq.TargetUser) {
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
	}

	// Disallow creating service accounts by root user.
	if createReq.TargetUser == a.proto.ActiveCred.AccessKey {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminAccountNotEligible), r.URL)
		return
	}

	rootChild := false
	if cred.IsTemp() {
		if id, ok := a.proto.IAM.TempIdentity(cred.AccessKey); ok && id.ParentKind == iam.ParentKindRoot {
			rootChild = true
		}
	}

	var (
		targetUser   string
		targetGroups []string
	)

	targetUser = createReq.TargetUser

	// SECURITY (privilege escalation, GHSA-jjjj-jwhf-8rgr): every service
	// account creation must be authorized.
	//   - Creating for ANOTHER user requires the CreateServiceAccount admin
	//     action (a positive allow).
	//   - Creating for SELF is an "own account" operation: allowed by default
	//     unless explicitly denied (DenyOnly), so a regular user can still mint
	//     their own access keys without holding admin:CreateServiceAccount.
	// Crucially, when the requesting credential is itself restricted by an
	// inline session policy (a service account or STS credential), that session
	// policy must positively grant the action - this is enforced in
	// IsAllowedServiceAccount/IsAllowedSTS by evaluating the sub policy with
	// DenyOnly=false. Without this check the self-creation path performed no
	// authorization at all, letting a credential narrowly scoped by a session
	// policy mint a brand new, less-restricted service account for its parent
	// user and thereby escalate to the parent's full privileges.
	ownAccountOp := targetUser == "" || targetUser == cred.AccessKey
	if !a.proto.IAM.IsAllowed(authz.Args{
		AccountName:     cred.AccessKey,
		Action:          iampolicy.CreateServiceAccountAdminAction,
		ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
		IsOwner:         owner,
		Claims:          claims,
		DenyOnly:        ownAccountOp,
	}) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}

	// SECURITY (privilege escalation, MinIO RELEASE.2025-10-15): a sub-policy
	// supplied at service-account creation must not grant any (action,
	// resource) tuple the caller is not itself allowed to perform. Without
	// this check a credential narrowed by a session policy could mint a new
	// service account whose embedded policy elevates back to the parent's
	// full privileges.
	if createReq.Policy != nil {
		callerArgs := authz.Args{
			AccountName:     cred.AccessKey,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			Claims:          claims,
		}
		if err := a.proto.IAM.ValidateSubPolicyEscalation(callerArgs, createReq.Policy); err != nil {
			a.proto.Logger.LogIf(ctx, err)
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
			return
		}
	}

	if targetUser == "" {
		// Default self target: native IAM temporary credentials mint service
		// accounts under their parent user; root children under self access key.
		if cred.ParentUser != "" && !rootChild {
			targetUser = cred.ParentUser
		} else {
			targetUser = cred.AccessKey
		}
	}
	// An explicit targetUser (e.g., an IAM admin creating a key for another user)
	// is preserved after the positive authorization check above; it must never
	// be silently rewritten to the caller's parent.
	targetGroups = cred.Groups

	opts := iam.NewServiceAccountOpts{SessionPolicy: createReq.Policy, AccessKey: createReq.AccessKey, SecretKey: createReq.SecretKey, AllowExternalParent: cred.IsTemp() && cred.ParentUser == "" && targetUser == cred.AccessKey}
	var newCred auth.Credentials
	if lockedNative {
		proof, err = a.proto.IAM.CaptureNativeServiceParent(proof, targetUser)
		if err == nil {
			args := authz.Args{AccountName: cred.AccessKey, Action: iampolicy.CreateServiceAccountAdminAction, ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims), IsOwner: owner, Claims: claims, DenyOnly: ownAccountOp}
			newCred, err = a.proto.IAM.CreateNativeServiceAccount(ctx, proof, targetGroups, opts, iam.NewMutationGuard(cred, args), args)
		}
	} else {
		newCred, err = a.proto.IAM.NewServiceAccount(ctx, targetUser, targetGroups, opts)
	}
	if errors.Is(err, iam.ErrBindingConflict) || (protectedCreation && errors.Is(err, iam.ErrCreateExists)) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrPreconditionFailed), r.URL)
		return
	}
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if protectedCreation {
		w.Header().Set(iamServiceCreationCapability, "v1")
	}

	// Notify all other OpenStor peers to reload user the service account
	for _, nerr := range a.Peer.LoadServiceAccount(newCred.AccessKey) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}

	var createResp = admin.AddServiceAccountResp{
		Credentials: auth.Credentials{
			AccessKey: newCred.AccessKey,
			SecretKey: newCred.SecretKey,
		},
	}

	if protectedCreation {
		createResp.Credentials.ParentUser = newCred.ParentUser
	}

	data, err := json.Marshal(createResp)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	encryptedData, err := admin.EncryptData(cred.SecretKey, data)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, encryptedData)
}

// UpdateServiceAccount - POST /openstor/admin/v3/update-service-account
func (a *Handler) UpdateServiceAccount(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "UpdateServiceAccount")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	accessKey := a.proto.URLVar(r, "accessKey")
	if accessKey == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	// Disallow editing service accounts by root user.
	if owner {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminAccountNotEligible), r.URL)
		return
	}

	// Existence check: GetServiceAccount returns an error (mapped to a 404) when
	// the target access key does not exist.
	if _, _, err := a.proto.IAM.GetServiceAccount(ctx, accessKey); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// SECURITY (GHSA-xx8w-mq23-29g4): only an account that explicitly holds the
	// UpdateServiceAccountAdminAction permission may edit a service account /
	// access key. The previous fallback also allowed an account to edit any
	// service account sharing its parent user (i.e. edit "its own" keys), which
	// is a privilege-escalation vector: a service account created with a
	// restricted session policy could rewrite that policy back to its parent's
	// full permissions and thereby escalate. Self-editing was removed upstream
	// pending a redesign; users can still delete and re-create their keys.
	// Matches upstream fix minio/minio#18928.
	if !a.proto.IAM.IsAllowed(authz.Args{
		AccountName:     cred.AccessKey,
		Action:          iampolicy.UpdateServiceAccountAdminAction,
		ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
		IsOwner:         owner,
		Claims:          claims,
	}) {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
		return
	}

	password := cred.SecretKey
	reqBytes, err := admin.DecryptData(password, io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}

	var updateReq admin.UpdateServiceAccountReq
	if err = json.Unmarshal(reqBytes, &updateReq); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}

	// SECURITY (privilege escalation, MinIO RELEASE.2025-10-15): mirror the
	// AddServiceAccount check - a sub-policy update must not raise the
	// resulting credential above the caller's own effective permissions.
	if updateReq.NewPolicy != nil {
		callerArgs := authz.Args{
			AccountName:     cred.AccessKey,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			Claims:          claims,
		}
		if err := a.proto.IAM.ValidateSubPolicyEscalation(callerArgs, updateReq.NewPolicy); err != nil {
			a.proto.Logger.LogIf(ctx, err)
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
			return
		}
	}

	opts := iam.UpdateServiceAccountOpts{SessionPolicy: updateReq.NewPolicy, SecretKey: updateReq.NewSecretKey, Status: updateReq.NewStatus}
	err = a.proto.IAM.UpdateServiceAccount(ctx, accessKey, opts)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to reload user the service account
	for _, nerr := range a.Peer.LoadServiceAccount(accessKey) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}

	a.proto.WriteSuccessNoContent(w)
}

// InfoServiceAccount - GET /openstor/admin/v3/info-service-account
func (a *Handler) InfoServiceAccount(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "InfoServiceAccount")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	// Disallow creating service accounts by root user.
	if owner {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminAccountNotEligible), r.URL)
		return
	}

	accessKey := a.proto.URLVar(r, "accessKey")
	if accessKey == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	svcAccount, policy, err := a.proto.IAM.GetServiceAccount(ctx, accessKey)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if !a.proto.IAM.IsAllowed(authz.Args{
		AccountName:     cred.AccessKey,
		Action:          iampolicy.ListServiceAccountsAdminAction,
		ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
		IsOwner:         owner,
		Claims:          claims,
	}) {
		requestUser := cred.AccessKey
		if cred.ParentUser != "" {
			requestUser = cred.ParentUser
		}

		if requestUser != svcAccount.ParentUser {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
			return
		}
	}

	var svcAccountPolicy iampolicy.Policy

	impliedPolicy := policy == nil

	// If policy is empty, check for policy of the parent user
	if !impliedPolicy {
		svcAccountPolicy = svcAccountPolicy.Merge(*policy)
	} else {
		policiesNames, err := a.proto.IAM.PolicyDBGet(svcAccount.ParentUser, false)
		if err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
		svcAccountPolicy = svcAccountPolicy.Merge(a.proto.IAM.GetCombinedPolicy(policiesNames...))
	}

	policyJSON, err := json.Marshal(svcAccountPolicy)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	var infoResp = admin.InfoServiceAccountResp{
		ParentUser:    svcAccount.ParentUser,
		AccountStatus: svcAccount.Status,
		ImpliedPolicy: impliedPolicy,
		Policy:        string(policyJSON),
	}

	data, err := json.Marshal(infoResp)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	encryptedData, err := admin.EncryptData(cred.SecretKey, data)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, encryptedData)
}

// ListServiceAccounts - GET /openstor/admin/v3/list-service-accounts
func (a *Handler) ListServiceAccounts(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ListServiceAccounts")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	// Disallow creating service accounts by root user.
	if owner {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminAccountNotEligible), r.URL)
		return
	}

	var targetAccount string

	user := r.URL.Query().Get("user")
	if user != "" {
		if !a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Action:          iampolicy.ListServiceAccountsAdminAction,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			Claims:          claims,
		}) {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAccessDenied), r.URL)
			return
		}
		targetAccount = user
	} else {
		targetAccount = cred.AccessKey
		if cred.ParentUser != "" {
			targetAccount = cred.ParentUser
		}
	}

	serviceAccounts, err := a.proto.IAM.ListServiceAccounts(ctx, targetAccount)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	var serviceAccountsNames []string

	for _, svc := range serviceAccounts {
		serviceAccountsNames = append(serviceAccountsNames, svc.AccessKey)
	}

	var listResp = admin.ListServiceAccountsResp{
		Accounts: serviceAccountsNames,
	}

	data, err := json.Marshal(listResp)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	encryptedData, err := admin.EncryptData(cred.SecretKey, data)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, encryptedData)
}

// DeleteServiceAccount - DELETE /openstor/admin/v3/delete-service-account
func (a *Handler) DeleteServiceAccount(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "DeleteServiceAccount")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	// Disallow creating service accounts by root user.
	if owner {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminAccountNotEligible), r.URL)
		return
	}

	serviceAccount := a.proto.URLVar(r, "accessKey")
	if serviceAccount == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminInvalidArgument), r.URL)
		return
	}

	svcAccount, _, err := a.proto.IAM.GetServiceAccount(ctx, serviceAccount)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	adminPrivilege := a.proto.IAM.IsAllowed(authz.Args{
		AccountName:     cred.AccessKey,
		Action:          iampolicy.RemoveServiceAccountAdminAction,
		ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
		IsOwner:         owner,
		Claims:          claims,
	})

	if !adminPrivilege {
		parentUser := cred.AccessKey
		if cred.ParentUser != "" {
			parentUser = cred.ParentUser
		}
		if parentUser != svcAccount.ParentUser {
			// The service account belongs to another user but return not
			// found error to mitigate brute force attacks. or the
			// serviceAccount doesn't exist.
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminServiceAccountNotFound), r.URL)
			return
		}
	}

	err = a.proto.IAM.DeleteServiceAccount(ctx, serviceAccount)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessNoContent(w)
}

// AccountInfoHandler returns usage
func (a *Handler) AccountInfoHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "AccountInfo")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil || a.Peer == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	cred, claims, owner, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}

	// Set prefix value for "s3:prefix" policy conditionals.
	r.Header.Set("prefix", "")

	// Set delimiter value for "s3:delimiter" policy conditionals.
	r.Header.Set("delimiter", types.SlashSeparator)

	isAllowedAccess := func(bucketName string) (rd, wr bool) {
		// Use the following trick to filter in place
		// https://github.com/golang/go/wiki/SliceTricks#filter-in-place
		if a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.ListBucketAction,
			BucketName:      bucketName,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			ObjectName:      "",
			Claims:          claims,
		}) {
			rd = true
		}

		if a.proto.IAM.IsAllowed(authz.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.PutObjectAction,
			BucketName:      bucketName,
			ConditionValues: a.proto.GetConditionValues(r, "", cred.AccessKey, claims),
			IsOwner:         owner,
			ObjectName:      "",
			Claims:          claims,
		}) {
			wr = true
		}

		return rd, wr
	}

	// Load the latest calculated data usage
	dataUsageInfo, err := a.XLBridge.LoadDataUsage(ctx, objectAPI)
	if err != nil {
		// log the error, continue with the accounting response
		a.proto.Logger.LogIf(ctx, err)
	}

	// List all buckets from the local object layer.
	buckets, err := objectAPI.ListBuckets(ctx)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	accountName := cred.AccessKey
	var accountPolicy iampolicy.Policy
	if owner {
		// Root credentials are deliberately not stored in IAM. Use the built-in
		// owner policy instead of looking up an IAM user.
		accountPolicy = iampolicy.Admin
	} else {
		var policies []string
		policies, err = a.proto.IAM.PolicyDBGet(accountName, false)
		if err != nil {
			a.proto.Logger.LogIf(ctx, err)
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
		accountPolicy = a.proto.IAM.GetCombinedPolicy(policies...)
	}

	// Omit "size" when usage measurement is unavailable so Console renders an
	// unknown state instead of a fabricated 0 bytes; preserve real measured 0.
	type bucketAccessInfoJSON struct {
		Name    string              `json:"name"`
		Size    *uint64             `json:"size,omitempty"`
		Created time.Time           `json:"created"`
		Access  admin.AccountAccess `json:"access"`
	}
	type accountInfoJSON struct {
		AccountName string
		Policy      iampolicy.Policy
		Buckets     []bucketAccessInfoJSON
	}
	acctInfo := accountInfoJSON{
		AccountName: accountName,
		Policy:      accountPolicy,
	}

	for _, bucket := range buckets {
		rd, wr := isAllowedAccess(bucket.Name)
		if rd || wr {
			var sizePtr *uint64
			if err == nil && !dataUsageInfo.LastUpdate.IsZero() {
				if bu, ok := dataUsageInfo.BucketsUsage[bucket.Name]; ok {
					sz := bu.Size
					sizePtr = &sz
				}
			}
			acctInfo.Buckets = append(acctInfo.Buckets, bucketAccessInfoJSON{
				Name:    bucket.Name,
				Created: bucket.Created,
				Size:    sizePtr,
				Access: admin.AccountAccess{
					Read:  rd,
					Write: wr,
				},
			})
		}
	}

	usageInfoJSON, err := json.Marshal(acctInfo)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, usageInfoJSON)
}

// InfoCannedPolicy - GET /openstor/admin/v3/info-canned-policy?name={policyName}
func (a *Handler) InfoCannedPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "InfoCannedPolicy")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.GetPolicyAdminAction)
	if objectAPI == nil {
		return
	}

	policy, err := a.proto.IAM.InfoPolicy(a.proto.URLVar(r, "name"))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err = json.NewEncoder(w).Encode(policy); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	w.(http.Flusher).Flush()
}

// ListCannedPolicies - GET /openstor/admin/v3/list-canned-policies
func (a *Handler) ListCannedPolicies(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ListCannedPolicies")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.ListUserPoliciesAdminAction)
	if objectAPI == nil {
		return
	}

	policies, err := a.proto.IAM.ListPolicies()
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	var newPolicies = make(map[string]iampolicy.Policy)
	for name, p := range policies {
		_, err = json.Marshal(p)
		if err != nil {
			a.proto.Logger.LogIf(ctx, err)
			continue
		}
		newPolicies[name] = p
	}
	if err = json.NewEncoder(w).Encode(newPolicies); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	w.(http.Flusher).Flush()
}

// RemoveCannedPolicy - DELETE /openstor/admin/v3/remove-canned-policy?name=<policy_name>
func (a *Handler) RemoveCannedPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "RemoveCannedPolicy")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.DeletePolicyAdminAction)
	if objectAPI == nil {
		return
	}

	policyName := a.proto.URLVar(r, "name")

	if err := a.proto.IAM.DeletePolicy(policyName); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to delete policy
	for _, nerr := range a.Peer.DeletePolicy(policyName) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}
}

// AddCannedPolicy - PUT /openstor/admin/v3/add-canned-policy?name=<policy_name>
func (a *Handler) AddCannedPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "AddCannedPolicy")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.CreatePolicyAdminAction)
	if objectAPI == nil {
		return
	}

	policyName := a.proto.URLVar(r, "name")

	// Error out if Content-Length is missing.
	if r.ContentLength <= 0 {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrMissingContentLength), r.URL)
		return
	}

	// Error out if Content-Length is beyond allowed size.
	if r.ContentLength > s3api.MaxBucketPolicySize {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrEntityTooLarge), r.URL)
		return
	}

	iamPolicy, err := iampolicy.ParseConfig(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Version in policy must not be empty
	if iamPolicy.Version == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrMalformedPolicy), r.URL)
		return
	}

	if err = a.proto.IAM.SetPolicy(policyName, *iamPolicy); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to reload policy
	for _, nerr := range a.Peer.LoadPolicy(policyName) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}
}

// SetPolicyForUserOrGroup - PUT /openstor/admin/v3/set-policy?policy=xxx&user-or-group=?[&is-group]
func (a *Handler) SetPolicyForUserOrGroup(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SetPolicyForUserOrGroup")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.AttachPolicyAdminAction)
	if objectAPI == nil {
		return
	}

	policyName := a.proto.URLVar(r, "policyName")
	entityName := a.proto.URLVar(r, "userOrGroup")
	isGroup := a.proto.URLVar(r, "isGroup") == "true"

	if !isGroup {
		ok, _, err := a.proto.IAM.IsTempUser(entityName)
		if err != nil && err != types.ErrNoSuchUser {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
		if ok {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, types.ErrIAMActionNotAllowed), r.URL)
			return
		}
	}

	if err := a.proto.IAM.PolicyDBSet(entityName, policyName, isGroup); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Notify all other OpenStor peers to reload policy
	for _, nerr := range a.Peer.LoadPolicyMapping(entityName, isGroup) {
		if nerr.Err != nil {
			logger.GetReqInfo(ctx).SetTags("peerAddress", nerr.Host.String())
			a.proto.Logger.LogIf(ctx, nerr.Err)
		}
	}
}
