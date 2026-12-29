/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package iam

import (
	"encoding/base64"

	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/types"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

// ErrAuthentication reports an invalid credential token.
var ErrAuthentication = types.ErrAuthentication

// ClaimsFromToken validates and decodes a session token using the root secret.
// It enforces mandatory policy claims and decodes any inline session policy.
func (sys *Sys) ClaimsFromToken(token string) (map[string]interface{}, error) {
	if token == "" {
		return map[string]interface{}{}, nil
	}

	claims, err := serverauth.ExtractClaims(token, sys.rootCreds.SecretKey)
	if err != nil {
		return nil, ErrAuthentication
	}

	_, pokOpenID := claims.MapClaims[sys.claimNameOpenID()]
	_, pokSA := claims.MapClaims[sys.claimNameSA()]
	if !pokOpenID && !pokSA {
		return nil, ErrAuthentication
	}

	sp, spok := claims.Lookup(iampolicy.SessionPolicyName)
	if !spok {
		return claims.Map(), nil
	}
	spBytes, err := base64.StdEncoding.DecodeString(sp)
	if err != nil {
		sys.logger.LogIf(sys.ctx, err)
		return nil, ErrAuthentication
	}
	claims.MapClaims[iampolicy.SessionPolicyName] = string(spBytes)

	return claims.Map(), nil
}
