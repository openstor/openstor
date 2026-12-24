// MinIO Cloud Storage, (C) 2017-2019 MinIO, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package crypto

import (
	"github.com/openstor/openstor/pkg/env"
)

const (
	// EnvKMSMasterKey specifies a local master key used to protect
	// SSE-S3 per-object keys. Valid values are "KEY_ID:32_BYTE_HEX_VALUE".
	EnvKMSMasterKey = "OPENSTOR_KMS_MASTER_KEY"
)

// NewKMSFromEnv initializes the local master-key KMS when configured.
// An empty environment variable leaves encryption disabled and returns nil.
func NewKMSFromEnv() (KMS, error) {
	masterKey := env.Get(EnvKMSMasterKey, "")
	if masterKey == "" {
		return nil, nil
	}
	return ParseMasterKey(masterKey)
}
