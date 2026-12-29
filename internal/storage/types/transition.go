/*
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

package types

import "github.com/openstor/openstor-sdk/v8/pkg/admin"

const (
	TransitionReferenceKey     = ReservedMetadataPrefixLower + "transition-reference"
	TransitionIdentityMetadata = "openstor-transition-id"
	TransitionDeleteIntentKey  = ReservedMetadataPrefixLower + "transition-delete-intent"
	TransitionRestorePartsKey  = ReservedMetadataPrefixLower + "transition-restore-parts"
)

// TransitionedObject identifies one remote object independently of lifecycle
// rules and the source version's position in the version history. It contains
// no credentials.
type TransitionedObject struct {
	ARN          string `json:"arn"`
	Key          string `json:"key"`
	VersionID    string `json:"versionId,omitempty"`
	StorageClass string `json:"storageClass,omitempty"`
}

// Validate reports whether the transition reference has a supported ILM ARN
// and a destination key.
func (r *TransitionedObject) Validate() bool {
	if r == nil || r.Key == "" {
		return false
	}
	arn, err := admin.ParseARN(r.ARN)
	return err == nil && arn.Type == admin.ILMService && arn.Bucket != ""
}
