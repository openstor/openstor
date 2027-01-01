/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package iam

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
)

// CredentialKind distinguishes long-term native users, service accounts and
// temporary STS credentials stored in the versioned UserIdentity record.
type CredentialKind string

// CredentialKind values classify persisted identities.
const (
	CredentialKindLongTerm       CredentialKind = "long-term"
	CredentialKindServiceAccount CredentialKind = "service-account"
	CredentialKindTemp           CredentialKind = "temp"
)

// ParentKind distinguishes the authority family of a temporary credential.
type ParentKind string

// ParentKind values identify the authority family of an identity.
const (
	ParentKindRoot ParentKind = "root"
	ParentKindIAM  ParentKind = "iam"
	ParentKindOIDC ParentKind = "oidc"
)

// Signed session-token claim names carrying the versioned identity metadata.
const (
	ClaimSessionGeneration = "sessionGeneration"
	ClaimParentEpoch       = "parentEpoch"
	ClaimParentKind        = "parentKind"
	ClaimProviderID        = "providerId"
	ClaimProviderRevision  = "providerRevision"
	ClaimSID               = "sid"
	ClaimIssuedAt          = "issuedAt"
)

// ErrInvalidIdentity is returned when an IAM identity record fails validation.
var ErrInvalidIdentity = errors.New("invalid IAM identity record")

func randomIdentityValue() (string, error) {
	var data [32]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(data[:]), nil
}

func newSessionGeneration() (string, error) { return randomIdentityValue() }
func newParentEpoch() (string, error)       { return randomIdentityValue() }

// UserIdentity is the single versioned identity record persisted and cached
// for users, service accounts and temporary STS credentials.
type UserIdentity struct {
	Version           int              `json:"version"`
	Credentials       auth.Credentials `json:"credentials"`
	CredentialKind    CredentialKind   `json:"credentialKind,omitempty"`
	ParentKind        ParentKind       `json:"parentKind,omitempty"`
	ParentEpoch       string           `json:"parentEpoch,omitempty"`
	SessionGeneration string           `json:"sessionGeneration,omitempty"`
	ProviderID        string           `json:"providerId,omitempty"`
	ProviderRevision  string           `json:"providerRevision,omitempty"`
	SID               string           `json:"sid,omitempty"`
	IssuedAt          time.Time        `json:"issuedAt,omitempty"`
}

// NewUserIdentity constructs a UserIdentity from credentials and infers its kind.
func NewUserIdentity(cred auth.Credentials) UserIdentity {
	u := UserIdentity{Version: 1, Credentials: cred}
	switch {
	case cred.IsTemp():
		u.CredentialKind = CredentialKindTemp
	case cred.IsServiceAccount():
		u.CredentialKind = CredentialKindServiceAccount
	default:
		u.CredentialKind = CredentialKindLongTerm
	}
	return u
}

// normalizeLegacy fills only credential-kind for records written before the
// versioned identity fields existed. Temporary records with missing required
// versioned fields are rejected rather than guessed.
func (u *UserIdentity) normalizeLegacy(userType UserType) bool {
	if u.Version == 0 {
		u.Version = 1
	}
	if u.CredentialKind == "" {
		switch userType {
		case ServiceAccountUser:
			u.CredentialKind = CredentialKindServiceAccount
		case STSUser:
			u.CredentialKind = CredentialKindTemp
		default:
			if u.Credentials.IsTemp() {
				u.CredentialKind = CredentialKindTemp
			} else if u.Credentials.IsServiceAccount() {
				u.CredentialKind = CredentialKindServiceAccount
			} else {
				u.CredentialKind = CredentialKindLongTerm
			}
		}
	}
	return u.validShape(userType)
}

func (u UserIdentity) validShape(userType UserType) bool {
	if u.Credentials.AccessKey == "" {
		return false
	}
	switch u.CredentialKind {
	case CredentialKindLongTerm:
		return userType == RegularUser && !u.Credentials.IsTemp() && !u.Credentials.IsServiceAccount()
	case CredentialKindServiceAccount:
		return userType == ServiceAccountUser && u.Credentials.IsServiceAccount()
	case CredentialKindTemp:
		if userType != STSUser || !u.Credentials.IsTemp() {
			return false
		}
		if u.Credentials.Expiration.IsZero() || u.Credentials.Expiration.Equal(time.Unix(0, 0).UTC()) {
			return false
		}
		if u.SessionGeneration == "" || u.Credentials.ParentUser == "" {
			return false
		}
		switch u.ParentKind {
		case ParentKindRoot, ParentKindIAM:
			return u.ParentEpoch != ""
		case ParentKindOIDC:
			return u.ProviderID != "" && u.ProviderRevision != ""
		default:
			return false
		}
	default:
		return false
	}
}

// CredentialsCopy returns the wire credentials stored in the identity.
func (u UserIdentity) CredentialsCopy() auth.Credentials { return u.Credentials }

// IsTemp reports whether the identity is a temporary credential.
func (u UserIdentity) IsTemp() bool { return u.Credentials.IsTemp() }

// IsServiceAccount reports whether the identity is a service account.
func (u UserIdentity) IsServiceAccount() bool { return u.Credentials.IsServiceAccount() }

// IsExpired reports whether the identity credentials have expired.
func (u UserIdentity) IsExpired() bool { return u.Credentials.IsExpired() }

// IsValid reports whether the identity credentials are currently valid.
func (u UserIdentity) IsValid() bool { return u.Credentials.IsValid() }
