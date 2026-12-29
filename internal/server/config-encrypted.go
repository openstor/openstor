/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package server

import (
	"bytes"
	"fmt"
	"unicode/utf8"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/storage/types"
)

func (rt *App) handleEncryptedConfigBackend(objAPI types.ObjectLayer) error {
	encrypted, err := rt.checkBackendEncrypted(objAPI)
	if err != nil {
		return fmt.Errorf("Unable to check config encryption: %w", err)
	}
	if encrypted {
		if !rt.configEncrypted || !rt.activeCred.IsValid() {
			return config.ErrMissingCredentialsBackendEncrypted(nil)
		}
		return nil
	}
	if !rt.configEncrypted {
		return nil
	}
	if !rt.activeCred.IsValid() {
		return config.ErrMissingCredentialsBackendEncrypted(nil)
	}
	// Fresh backends have no server config yet. An existing unencrypted config
	// is legacy data; OpenStor does not migrate it automatically.
	if data, err := types.ReadConfig(rt.ctx, objAPI, openstorConfigPrefix+types.SlashSeparator+openstorConfigFile); err == nil {
		if utf8.Valid(data) {
			return fmt.Errorf("unencrypted legacy configuration cannot be migrated; start with a new backend")
		}
		return fmt.Errorf("encrypted configuration exists without its encryption marker")
	} else if err != types.ErrConfigNotFound {
		return err
	}
	return types.SaveConfig(rt.ctx, objAPI, backendEncryptedFile, []byte("encrypted"))
}

const (
	backendEncryptedFile = "backend-encrypted"
)

func (rt *App) checkBackendEncrypted(objAPI types.ObjectLayer) (bool, error) {
	data, err := types.ReadConfig(rt.ctx, objAPI, backendEncryptedFile)
	if err != nil && err != types.ErrConfigNotFound {
		return false, err
	}
	return err == nil && bytes.Equal(data, []byte("encrypted")), nil
}

func decryptData(edata []byte, creds ...auth.Credentials) ([]byte, error) {
	var err error
	var data []byte
	for _, cred := range creds {
		data, err = admin.DecryptData(cred.String(), bytes.NewReader(edata))
		if err != nil {
			if err == admin.ErrMaliciousData {
				continue
			}
			return nil, err
		}
		break
	}
	return data, err
}
