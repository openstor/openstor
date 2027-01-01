/*
 * MinIO Cloud Storage, (C) 2018-2020 MinIO, Inc.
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

package s3api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"

	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

const (
	// STS API version.
	stsAPIVersion       = "2011-06-15"
	stsVersion          = "Version"
	stsAction           = "Action"
	stsPolicy           = "Policy"
	stsToken            = "Token"
	stsWebIdentityToken = "WebIdentityToken"
	stsDurationSeconds  = "DurationSeconds"

	// STS API action constants
	clientGrants = "AssumeRoleWithClientGrants"
	webIdentity  = "AssumeRoleWithWebIdentity"
	assumeRole   = "AssumeRole"

	stsRequestBodyLimit = 10 * (1 << 20) // 10 MiB

	// JWT claim keys
	expClaim = "exp"
	subClaim = "sub"

	// JWT claim to check the parent user
	parentClaim = "parent"
)

func (s3 *Handler) checkAssumeRoleAuth(ctx context.Context, r *http.Request) (user auth.Credentials, owner bool, isErrCodeSTS bool, stsErr STSErrorCode) {
	switch s3.getRequestAuthType(r) {
	default:
		return user, false, true, ErrSTSAccessDenied
	case authTypeSigned:
		s3Err := s3.isReqAuthenticated(ctx, r, s3.Config.ServerRegion, serviceSTS)
		if APIErrorCode(s3Err) != ErrNone {
			return user, false, false, STSErrorCode(s3Err)
		}
		user, owner, s3Err = s3.getReqAccessKeyV4(r, s3.Config.ServerRegion, serviceSTS)
		if APIErrorCode(s3Err) != ErrNone {
			return user, false, false, STSErrorCode(s3Err)
		}
	}

	// Session tokens are not allowed in STS AssumeRole requests.
	if s3.getSessionToken(r) != "" {
		return user, owner, true, ErrSTSAccessDenied
	}

	// Temporary credentials or Service accounts cannot generate further temporary credentials.
	if user.IsTemp() || user.IsServiceAccount() {
		return user, owner, true, ErrSTSAccessDenied
	}

	return user, owner, true, ErrSTSNone
}

// AssumeRole - implementation of AWS STS API AssumeRole to get temporary
// credentials for regular users on OpenStor.
// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
func (sts *Handler) AssumeRole(w http.ResponseWriter, r *http.Request) {
	ctx := sts.newContext(r, w, "AssumeRole")

	user, owner, isErrCodeSTS, stsErr := sts.checkAssumeRoleAuth(ctx, r)
	if stsErr != ErrSTSNone {
		sts.writeSTSErrorResponse(ctx, w, isErrCodeSTS, stsErr, nil)
		return
	}
	if err := r.ParseForm(); err != nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
		return
	}

	if r.Form.Get(stsVersion) != stsAPIVersion {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSMissingParameter, fmt.Errorf("Invalid STS API version %s, expecting %s", r.Form.Get(stsVersion), stsAPIVersion))
		return
	}

	action := r.Form.Get(stsAction)
	switch action {
	case assumeRole:
	default:
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("Unsupported action %s", action))
		return
	}

	ctx = sts.newContext(r, w, action)
	defer sts.Logger.AuditLog(ctx, w, r, nil)

	sessionPolicyStr := r.Form.Get(stsPolicy)
	// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
	// The plain text that you use for both inline and managed session
	// policies shouldn't exceed 2048 characters.
	if len(sessionPolicyStr) > 2048 {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("Session policy shouldn't exceed 2048 characters"))
		return
	}

	if len(sessionPolicyStr) > 0 {
		sessionPolicy, err := iampolicy.ParseConfig(bytes.NewReader([]byte(sessionPolicyStr)))
		if err != nil {
			sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
			return
		}

		// Version in policy must not be empty
		if sessionPolicy.Version == "" {
			sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("Version cannot be empty expecting '2012-10-17'"))
			return
		}
	}

	var err error
	m := make(map[string]interface{})
	m[expClaim], err = openid.GetDefaultExpiration(r.Form.Get(stsDurationSeconds))
	if err != nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
		return
	}

	policyName := ""
	parentKind := string(iam.ParentKindIAM)
	if owner {
		parentKind = string(iam.ParentKindRoot)
	} else {
		policies, policyErr := sts.IAM.PolicyDBGet(user.AccessKey, false)
		if policyErr != nil {
			sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, policyErr)
			return
		}
		policyName = strings.Join(policies, ",")
	}
	m[sts.iamPolicyClaimNameOpenID()] = policyName
	m[iam.ClaimParentKind] = parentKind

	if len(sessionPolicyStr) > 0 {
		m[iampolicy.SessionPolicyName] = base64.StdEncoding.EncodeToString([]byte(sessionPolicyStr))
	}

	secret := sts.ActiveCred.SecretKey
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, secret)
	if err != nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInternalError, err)
		return
	}

	// Set the parent of the temporary access key, this is useful
	// in obtaining service accounts by this cred.
	cred.ParentUser = user.AccessKey

	// Set the newly generated credentials.
	if cred, err = sts.IAM.SetTempUserWithCredentials(cred.AccessKey, cred, policyName, iam.ParentProof{SecretKey: user.SecretKey}); err != nil {
		sts.writeSTSSetTempUserError(ctx, w, err)
		return
	}

	// Notify all other OpenStor peers to reload temp users
	for _, nerr := range sts.Notify.LoadUser(cred.AccessKey, true) {
		if nerr != nil {
			sts.Logger.LogIf(ctx, nerr)
		}
	}

	assumeRoleResponse := &AssumeRoleResponse{
		Result: AssumeRoleResult{
			Credentials: cred,
		},
	}

	assumeRoleResponse.ResponseMetadata.RequestID = w.Header().Get(xhttp.AmzRequestID)
	sts.writeSuccessResponseXML(w, sts.encodeResponse(assumeRoleResponse))
}

func (sts *Handler) AssumeRoleWithSSO(w http.ResponseWriter, r *http.Request) {
	ctx := sts.newContext(r, w, "AssumeRoleSSOCommon")

	// Parse the incoming form data.
	if err := r.ParseForm(); err != nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
		return
	}

	if r.Form.Get(stsVersion) != stsAPIVersion {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSMissingParameter, fmt.Errorf("Invalid STS API version %s, expecting %s", r.Form.Get("Version"), stsAPIVersion))
		return
	}

	action := r.Form.Get(stsAction)
	switch action {
	case clientGrants, webIdentity:
	default:
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("Unsupported action %s", action))
		return
	}

	ctx = sts.newContext(r, w, action)
	defer sts.Logger.AuditLog(ctx, w, r, nil)

	if sts.OpenIDValidators == nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSNotInitialized, types.ErrServerNotInitialized)
		return
	}

	v, err := sts.OpenIDValidators.Get("jwt")
	if err != nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
		return
	}

	token := r.Form.Get(stsToken)
	if token == "" {
		token = r.Form.Get(stsWebIdentityToken)
	}

	m, err := v.Validate(token, r.Form.Get(stsDurationSeconds))
	if err != nil {
		switch err {
		case openid.ErrTokenExpired:
			switch action {
			case clientGrants:
				sts.writeSTSErrorResponse(ctx, w, true, ErrSTSClientGrantsExpiredToken, err)
			case webIdentity:
				sts.writeSTSErrorResponse(ctx, w, true, ErrSTSWebIdentityExpiredToken, err)
			}
			return
		case auth.ErrInvalidDuration:
			sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
			return
		}
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
		return
	}

	// JWT has requested a custom claim with policy value set.
	// This is a OpenStor STS API specific value, this value should
	// be set and configured on your identity provider as part of
	// JWT custom claims.
	var policyName string
	policySet, ok := authz.GetPoliciesFromClaims(m, sts.iamPolicyClaimNameOpenID())
	if ok {
		policyName = sts.IAM.CurrentPolicies(strings.Join(policySet.ToSlice(), ","))
	}

	if policyName == "" {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue,
			fmt.Errorf("%s claim missing from the JWT token, credentials will not be generated", sts.iamPolicyClaimNameOpenID()))
		return
	}
	m[sts.iamPolicyClaimNameOpenID()] = policyName

	sessionPolicyStr := r.Form.Get(stsPolicy)
	// https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html
	// The plain text that you use for both inline and managed session
	// policies shouldn't exceed 2048 characters.
	if len(sessionPolicyStr) > 2048 {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("Session policy should not exceed 2048 characters"))
		return
	}

	if len(sessionPolicyStr) > 0 {
		sessionPolicy, err := iampolicy.ParseConfig(bytes.NewReader([]byte(sessionPolicyStr)))
		if err != nil {
			sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
			return
		}

		// Version in policy must not be empty
		if sessionPolicy.Version == "" {
			sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("Invalid session policy version"))
			return
		}

		m[iampolicy.SessionPolicyName] = base64.StdEncoding.EncodeToString([]byte(sessionPolicyStr))
	}

	issuer, _ := m["iss"].(string)
	var tokenAudiences []string
	switch aud := m["aud"].(type) {
	case string:
		tokenAudiences = []string{aud}
	case []interface{}:
		for _, item := range aud {
			if s, ok := item.(string); ok {
				tokenAudiences = append(tokenAudiences, s)
			}
		}
	}
	clientID := sts.OpenIDConfig.ClientID
	if clientID == "" && len(tokenAudiences) > 0 {
		clientID = tokenAudiences[0]
	}
	var subFromToken string
	if v, ok := m[subClaim]; ok {
		subFromToken, _ = v.(string)
	}
	providerRevision := sts.IAM.CurrentOIDCProviderRevision()
	if issuer == "" || clientID == "" || subFromToken == "" || providerRevision == "" {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, fmt.Errorf("web identity token lacks a valid OIDC provider binding"))
		return
	}
	// Extract validated session id, then strip server-controlled lifecycle
	// claims supplied by the external IdP before signing session metadata.
	sid, _ := m[iam.ClaimSID].(string)
	for _, k := range []string{iam.ClaimSessionGeneration, iam.ClaimParentKind, iam.ClaimParentEpoch, iam.ClaimProviderID, iam.ClaimProviderRevision, iam.ClaimIssuedAt, iam.ClaimSID} {
		delete(m, k)
	}
	virtualParent := iam.OIDCVirtualParent(issuer, clientID, subFromToken)
	m[iam.ClaimParentKind] = string(iam.ParentKindOIDC)
	m[iam.ClaimProviderID] = "default"
	m[iam.ClaimProviderRevision] = providerRevision
	if sid != "" {
		m[iam.ClaimSID] = sid
	}

	secret := sts.ActiveCred.SecretKey
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, secret)
	if err != nil {
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInternalError, err)
		return
	}
	cred.ParentUser = virtualParent

	// Set the newly generated credentials.
	if cred, err = sts.IAM.SetTempUserWithCredentials(cred.AccessKey, cred, policyName, iam.ParentProof{ProviderRevision: providerRevision}); err != nil {
		sts.writeSTSSetTempUserError(ctx, w, err)
		return
	}

	// Notify all other OpenStor peers to reload temp users
	for _, nerr := range sts.Notify.LoadUser(cred.AccessKey, true) {
		if nerr != nil {
			sts.Logger.LogIf(ctx, nerr)
		}
	}

	var encodedSuccessResponse []byte
	switch action {
	case clientGrants:
		clientGrantsResponse := &AssumeRoleWithClientGrantsResponse{
			Result: ClientGrantsResult{
				Credentials:      cred,
				SubjectFromToken: subFromToken,
			},
		}
		clientGrantsResponse.ResponseMetadata.RequestID = w.Header().Get(xhttp.AmzRequestID)
		encodedSuccessResponse = sts.encodeResponse(clientGrantsResponse)
	case webIdentity:
		webIdentityResponse := &AssumeRoleWithWebIdentityResponse{
			Result: WebIdentityResult{
				Credentials:                 cred,
				SubjectFromWebIdentityToken: subFromToken,
			},
		}
		webIdentityResponse.ResponseMetadata.RequestID = w.Header().Get(xhttp.AmzRequestID)
		encodedSuccessResponse = sts.encodeResponse(webIdentityResponse)
	}

	sts.writeSuccessResponseXML(w, encodedSuccessResponse)
}

func (sts *Handler) writeSTSSetTempUserError(ctx context.Context, w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, iam.ErrSessionLimitExceeded):
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSLimitExceeded, err)
	case errors.Is(err, iam.ErrInvalidTempCredential), errors.Is(err, iam.ErrInvalidIdentity), errors.Is(err, types.ErrNoSuchUser):
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInvalidParameterValue, err)
	default:
		sts.writeSTSErrorResponse(ctx, w, true, ErrSTSInternalError, err)
	}
}

// AssumeRoleWithWebIdentity - implementation of AWS STS API supporting OAuth2.0
// users from web identity provider such as Facebook, Google, or any OpenID
// Connect-compatible identity provider.
//
// Eg:-
//
//	$ curl https://openstor:9000/?Action=AssumeRoleWithWebIdentity&WebIdentityToken=<jwt>
func (sts *Handler) AssumeRoleWithWebIdentity(w http.ResponseWriter, r *http.Request) {
	sts.AssumeRoleWithSSO(w, r)
}

// AssumeRoleWithClientGrants - implementation of AWS STS extension API supporting
// OAuth2.0 client credential grants.
//
// Eg:-
//
//	$ curl https://openstor:9000/?Action=AssumeRoleWithClientGrants&Token=<jwt>
func (sts *Handler) AssumeRoleWithClientGrants(w http.ResponseWriter, r *http.Request) {
	sts.AssumeRoleWithSSO(w, r)
}
