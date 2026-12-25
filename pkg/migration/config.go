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
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/api"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/config/notify"
	"github.com/openstor/openstor/internal/config/scanner"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/logger"
)

// ServerConfigKV is one target server-config key/value pair.
type ServerConfigKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// ServerConfig is the target config/config.json document.
type ServerConfig map[string]map[string][]ServerConfigKV

// DecodeServerConfig strictly decodes and validates a target server config.
func DecodeServerConfig(data []byte) (ServerConfig, error) {
	var out ServerConfig
	if err := decodeStrictJSON(data, &out); err != nil {
		return nil, fmt.Errorf("migration: decode server config: %w", err)
	}
	if err := out.Validate(); err != nil {
		return nil, err
	}
	return out, nil
}

// EncodeServerConfig validates and encodes a target server config.
func EncodeServerConfig(in ServerConfig) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(in)
}

// Validate checks supported subsystems, targets, and keys against OpenStor's
// target configuration defaults.
func (s ServerConfig) Validate() error {
	allowed := allowedServerConfigKVS()
	for subSys, targets := range s {
		defaults, ok := allowed[subSys]
		if !ok {
			return fmt.Errorf("migration: unsupported server config subsystem %q", subSys)
		}
		if len(targets) == 0 {
			return fmt.Errorf("migration: server config subsystem %q has no targets", subSys)
		}
		for target, kvs := range targets {
			if target == "" {
				return fmt.Errorf("migration: server config subsystem %q has empty target", subSys)
			}
			valid := make(map[string]struct{}, len(defaults))
			for _, kv := range defaults {
				valid[kv.Key] = struct{}{}
			}
			valid[config.Comment] = struct{}{}
			seen := make(map[string]struct{}, len(kvs))
			for _, kv := range kvs {
				if _, ok := valid[kv.Key]; !ok {
					return fmt.Errorf("migration: unsupported key %q in server config subsystem %q target %q", kv.Key, subSys, target)
				}
				if _, dup := seen[kv.Key]; dup {
					return fmt.Errorf("migration: duplicate key %q in server config subsystem %q target %q", kv.Key, subSys, target)
				}
				seen[kv.Key] = struct{}{}
				if strings.ContainsRune(kv.Key, '\n') || strings.ContainsRune(kv.Value, '\x00') {
					return fmt.Errorf("migration: invalid server config value for %s/%s", subSys, kv.Key)
				}
			}
			if err := validateServerConfigValues(subSys, target, kvs); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateServerConfigValues(subSys, target string, kvs []ServerConfigKV) error {
	if target == "" {
		return errors.New("migration: empty server config target")
	}
	defaults := allowedServerConfigKVS()[subSys]
	toKVS := func() config.KVS {
		out := make(config.KVS, 0, len(defaults)+len(kvs))
		out = append(out, defaults...)
		for _, kv := range kvs {
			out.Set(kv.Key, kv.Value)
		}
		return out
	}
	var err error
	switch subSys {
	case config.CredentialsSubSys:
		_, err = config.LookupCreds(toKVS())
	case config.RegionSubSys:
		_, err = config.LookupRegion(toKVS())
	case config.APISubSys:
		_, err = api.LookupConfig(toKVS())
	case config.CompressionSubSys:
		_, err = compress.LookupConfig(toKVS())
	case config.HealSubSys:
		_, err = heal.LookupConfig(toKVS())
	case config.ScannerSubSys:
		_, err = scanner.LookupConfig(toKVS())
	case config.StorageClassSubSys:
		_, err = storageclass.LookupConfig(toKVS(), 4)
	default:
		// Key-set validation above is the target contract for webhook/OpenID
		// configurations that may perform external I/O at server startup.
	}
	if err != nil {
		return fmt.Errorf("migration: invalid server config %s/%s: %w", subSys, target, err)
	}
	return nil
}

func allowedServerConfigKVS() map[string]config.KVS {
	return map[string]config.KVS{
		config.CredentialsSubSys:    config.DefaultCredentialKVS,
		config.RegionSubSys:         config.DefaultRegionKVS,
		config.APISubSys:            api.DefaultKVS,
		config.StorageClassSubSys:   storageclass.DefaultKVS,
		config.CompressionSubSys:    compress.DefaultKVS,
		config.IdentityOpenIDSubSys: openid.DefaultKVS,
		config.HealSubSys:           heal.DefaultKVS,
		config.ScannerSubSys:        scanner.DefaultKVS,
		config.LoggerWebhookSubSys:  logger.DefaultKVS,
		config.AuditWebhookSubSys:   logger.DefaultAuditKVS,
		config.NotifyWebhookSubSys:  notify.DefaultWebhookKVS,
	}
}
