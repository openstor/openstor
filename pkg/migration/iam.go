// Copyright (c) 2026 OpenStor contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package migration

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
)

// IAMFormatV1 is the target IAM format.json document.
type IAMFormatV1 struct {
	Version int `json:"version"`
}

// IAMCredentialsV1 is the target-compatible credential object stored in an
// identity.json document. It mirrors the OpenStor credential persistence
// fields without exposing internal server types to callers.
type IAMCredentialsV1 struct {
	AccessKey    string    `json:"accessKey,omitempty"`
	SecretKey    string    `json:"secretKey,omitempty"`
	Expiration   time.Time `json:"expiration,omitempty"`
	SessionToken string    `json:"sessionToken,omitempty"`
	Status       string    `json:"status,omitempty"`
	ParentUser   string    `json:"parentUser,omitempty"`
	Groups       []string  `json:"groups,omitempty"`
}

// IAMUserIdentityV1 is the target user/service-account identity.json document.
type IAMUserIdentityV1 struct {
	Version     int              `json:"version"`
	Credentials IAMCredentialsV1 `json:"credentials"`
}

// IAMGroupV1 is the target group members.json document.
type IAMGroupV1 struct {
	Version int      `json:"version"`
	Status  string   `json:"status"`
	Members []string `json:"members"`
}

// IAMMappedPolicyV1 is the target policydb mapping document.
type IAMMappedPolicyV1 struct {
	Version  int    `json:"version"`
	Policies string `json:"policy"`
}

// DecodeIAMFormat decodes and validates the target IAM format document.
func DecodeIAMFormat(data []byte) (IAMFormatV1, error) {
	var out IAMFormatV1
	if err := decodeStrictJSON(data, &out); err != nil {
		return out, fmt.Errorf("migration: decode IAM format: %w", err)
	}
	if out.Version != 1 {
		return IAMFormatV1{}, fmt.Errorf("migration: unsupported IAM format version %d", out.Version)
	}
	return out, nil
}

// EncodeIAMFormat encodes the target IAM format document.
func EncodeIAMFormat(in IAMFormatV1) ([]byte, error) {
	if in.Version != 1 {
		return nil, fmt.Errorf("migration: unsupported IAM format version %d", in.Version)
	}
	return json.Marshal(in)
}

// DecodeIAMUserIdentity decodes and validates a target identity.json document.
func DecodeIAMUserIdentity(data []byte) (IAMUserIdentityV1, error) {
	var out IAMUserIdentityV1
	if err := decodeStrictJSON(data, &out); err != nil {
		return out, fmt.Errorf("migration: decode IAM identity: %w", err)
	}
	if err := out.Validate(); err != nil {
		return IAMUserIdentityV1{}, err
	}
	return out, nil
}

// EncodeIAMUserIdentity encodes a validated target identity.json document.
func EncodeIAMUserIdentity(in IAMUserIdentityV1) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

// Validate checks a target identity document.
func (in IAMUserIdentityV1) Validate() error {
	if in.Version != 1 {
		return fmt.Errorf("migration: unsupported IAM identity version %d", in.Version)
	}
	if in.Credentials.AccessKey == "" || in.Credentials.SecretKey == "" {
		return errors.New("migration: IAM identity credentials are incomplete")
	}
	if in.Credentials.Status != "" && in.Credentials.Status != "on" && in.Credentials.Status != "off" {
		return fmt.Errorf("migration: invalid IAM credential status %q", in.Credentials.Status)
	}
	return nil
}

// DecodeIAMGroup decodes and validates target group members.json.
func DecodeIAMGroup(data []byte) (IAMGroupV1, error) {
	var out IAMGroupV1
	if err := decodeStrictJSON(data, &out); err != nil {
		return out, fmt.Errorf("migration: decode IAM group: %w", err)
	}
	if err := out.Validate(); err != nil {
		return IAMGroupV1{}, err
	}
	return out, nil
}

// EncodeIAMGroup encodes a validated target group members.json.
func EncodeIAMGroup(in IAMGroupV1) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

// Validate checks a target group document.
func (in IAMGroupV1) Validate() error {
	if in.Version != 1 {
		return fmt.Errorf("migration: unsupported IAM group version %d", in.Version)
	}
	if in.Status != "enabled" && in.Status != "disabled" {
		return fmt.Errorf("migration: invalid IAM group status %q", in.Status)
	}
	seen := make(map[string]struct{}, len(in.Members))
	for _, member := range in.Members {
		if member == "" {
			return errors.New("migration: empty IAM group member")
		}
		if _, ok := seen[member]; ok {
			return fmt.Errorf("migration: duplicate IAM group member %q", member)
		}
		seen[member] = struct{}{}
	}
	return nil
}

// DecodeIAMMappedPolicy decodes and validates target policy mapping JSON.
func DecodeIAMMappedPolicy(data []byte) (IAMMappedPolicyV1, error) {
	var out IAMMappedPolicyV1
	if err := decodeStrictJSON(data, &out); err != nil {
		return out, fmt.Errorf("migration: decode IAM policy mapping: %w", err)
	}
	if err := out.Validate(); err != nil {
		return IAMMappedPolicyV1{}, err
	}
	return out, nil
}

// EncodeIAMMappedPolicy encodes a validated target policy mapping JSON.
func EncodeIAMMappedPolicy(in IAMMappedPolicyV1) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

// Validate checks a target policy mapping document.
func (in IAMMappedPolicyV1) Validate() error {
	if in.Version != 1 {
		return fmt.Errorf("migration: unsupported IAM policy mapping version %d", in.Version)
	}
	if in.Policies == "" {
		return errors.New("migration: empty IAM mapped policy")
	}
	return nil
}

// DecodeIAMPolicy decodes and validates a target IAM policy document.
func DecodeIAMPolicy(data []byte) (iampolicy.Policy, error) {
	parsed, err := iampolicy.ParseConfig(bytes.NewReader(data))
	if err != nil {
		return iampolicy.Policy{}, fmt.Errorf("migration: decode IAM policy: %w", err)
	}
	return *parsed, nil
}

// EncodeIAMPolicy validates and encodes a target IAM policy document.
func EncodeIAMPolicy(policy iampolicy.Policy) ([]byte, error) {
	data, err := json.Marshal(policy)
	if err != nil {
		return nil, fmt.Errorf("migration: encode IAM policy: %w", err)
	}
	if _, err := DecodeIAMPolicy(data); err != nil {
		return nil, err
	}
	return data, nil
}
