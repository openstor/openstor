/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package s3api

import (
	"context"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/iam"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

// IssueOIDCWebIdentityCredentials issues one bounded OIDC temporary credential
// through the shared IAM versioned registry and STS session-token format. It is
// used by the browser OIDC callback flow.
func (s3 *Handler) IssueOIDCWebIdentityCredentials(ctx context.Context, claims map[string]interface{}, policyName, parentUser, providerID, providerRevision string) (auth.Credentials, error) {
	m := make(map[string]interface{}, len(claims)+8)
	for k, v := range claims {
		// Strip internal lifecycle claims from the external assertion; the server
		// sets them authoritatively below so an external token cannot forge them.
		switch k {
		case iam.ClaimSessionGeneration, iam.ClaimParentEpoch, iam.ClaimParentKind,
			iam.ClaimProviderID, iam.ClaimProviderRevision, iam.ClaimIssuedAt, iam.ClaimSID:
			continue
		}
		m[k] = v
	}
	// Preserve the OIDC session id (sid) for Back-Channel Logout targeting; only
	// non-empty string values from the validated ID token are propagated.
	sid, _ := claims[iam.ClaimSID].(string)
	m[iam.ClaimParentKind] = string(iam.ParentKindOIDC)
	m[iam.ClaimProviderID] = providerID
	m[iam.ClaimProviderRevision] = providerRevision
	if sid != "" {
		m[iam.ClaimSID] = sid
	}
	if policyName != "" {
		m[s3.iamPolicyClaimNameOpenID()] = policyName
	}
	cred, err := serverauth.GetNewCredentialsWithMetadata(m, s3.ActiveCred.SecretKey)
	if err != nil {
		return auth.Credentials{}, err
	}
	cred.ParentUser = parentUser
	if cred, err = s3.IAM.SetTempUserWithCredentials(cred.AccessKey, cred, policyName, iam.ParentProof{ProviderRevision: providerRevision}); err != nil {
		return auth.Credentials{}, err
	}
	return cred, nil
}
