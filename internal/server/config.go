/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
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
	"context"
	"encoding/json"
	"errors"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	jsoniter "github.com/json-iterator/go"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/madmin"
)

const (
	openstorConfigPrefix = "config"

	kvPrefix = ".kv"

	// Captures all the previous SetKV operations and allows rollback.
	openstorConfigHistoryPrefix = openstorConfigPrefix + "/history"

	// OpenStor configuration file.
	openstorConfigFile = "config.json"
)

func (rt *App) listServerConfigHistory(ctx context.Context, objAPI types.ObjectLayer, withData bool, count int) (
	[]madmin.ConfigHistoryEntry, error) {

	var configHistory []madmin.ConfigHistoryEntry

	// List all kvs
	marker := ""
	for {
		res, err := objAPI.ListObjects(ctx, types.OpenStorMetaBucket, openstorConfigHistoryPrefix, marker, "", types.MaxObjectList)
		if err != nil {
			return nil, err
		}
		for _, obj := range res.Objects {
			cfgEntry := madmin.ConfigHistoryEntry{
				RestoreID:  strings.TrimSuffix(path.Base(obj.Name), kvPrefix),
				CreateTime: obj.ModTime, // ModTime is createTime for config history entries.
			}
			if withData {
				data, err := types.ReadConfig(ctx, objAPI, obj.Name)
				if err != nil {
					return nil, err
				}
				if rt.configEncrypted && !utf8.Valid(data) {
					data, err = madmin.DecryptData(rt.activeCred.String(), bytes.NewReader(data))
					if err != nil {
						return nil, err
					}
				}
				cfgEntry.Data = string(data)
			}
			configHistory = append(configHistory, cfgEntry)
			count--
			if count == 0 {
				break
			}
		}
		if !res.IsTruncated {
			// We are done here
			break
		}
		marker = res.NextMarker
	}
	sort.Slice(configHistory, func(i, j int) bool {
		return configHistory[i].CreateTime.Before(configHistory[j].CreateTime)
	})
	return configHistory, nil
}

func (rt *App) delServerConfigHistory(ctx context.Context, objAPI types.ObjectLayer, uuidKV string) error {
	historyFile := types.PathJoin(openstorConfigHistoryPrefix, uuidKV+kvPrefix)
	_, err := objAPI.DeleteObject(ctx, types.OpenStorMetaBucket, historyFile, types.ObjectOptions{})
	return err
}

func (rt *App) readServerConfigHistory(ctx context.Context, objAPI types.ObjectLayer, uuidKV string) ([]byte, error) {
	historyFile := types.PathJoin(openstorConfigHistoryPrefix, uuidKV+kvPrefix)
	data, err := types.ReadConfig(ctx, objAPI, historyFile)
	if err != nil {
		return nil, err
	}

	if rt.configEncrypted && !utf8.Valid(data) {
		data, err = madmin.DecryptData(rt.activeCred.String(), bytes.NewReader(data))
	}

	return data, err
}

func (rt *App) saveServerConfigHistory(ctx context.Context, objAPI types.ObjectLayer, kv []byte) error {
	uuidKV := types.MustGetUUID() + kvPrefix
	historyFile := types.PathJoin(openstorConfigHistoryPrefix, uuidKV)

	var err error
	if rt.configEncrypted {
		kv, err = madmin.EncryptData(rt.activeCred.String(), kv)
		if err != nil {
			return err
		}
	}

	// Save the new config KV settings into the history path.
	return types.SaveConfig(ctx, objAPI, historyFile, kv)
}

func (rt *App) saveServerConfig(ctx context.Context, objAPI types.ObjectLayer, config interface{}) error {
	data, err := json.Marshal(config)
	if err != nil {
		return err
	}

	if rt.configEncrypted {
		data, err = madmin.EncryptData(rt.activeCred.String(), data)
		if err != nil {
			return err
		}
	}

	configFile := path.Join(openstorConfigPrefix, openstorConfigFile)
	// Save the new config in the std config path
	return types.SaveConfig(ctx, objAPI, configFile, data)
}

func (rt *App) readServerConfig(ctx context.Context, objAPI types.ObjectLayer) (config.Config, error) {
	configFile := path.Join(openstorConfigPrefix, openstorConfigFile)
	configData, err := types.ReadConfig(ctx, objAPI, configFile)
	if err != nil {
		// Config not found for some reason, allow things to continue
		// by initializing a new fresh config in safe mode.
		if err == types.ErrConfigNotFound && rt.newObjectLayerFn() == nil {
			return newServerConfig(), nil
		}
		return nil, err
	}

	if rt.configEncrypted && !utf8.Valid(configData) {
		configData, err = madmin.DecryptData(rt.activeCred.String(), bytes.NewReader(configData))
		if err != nil {
			if err == madmin.ErrMaliciousData {
				return nil, config.ErrInvalidCredentialsBackendEncrypted(nil)
			}
			return nil, err
		}
	}

	var srvCfg = config.New()
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(configData, &srvCfg); err != nil {
		return nil, err
	}

	// Add any missing entries and reject unknown configuration.
	return srvCfg.Merge()
}

// ConfigSys - config system.
type ConfigSys struct{ app *App }

// Load - load config.json.
func (sys *ConfigSys) Load(objAPI types.ObjectLayer) error {
	return sys.app.initConfig(objAPI)
}

// Init - initializes config system from config.json.
func (sys *ConfigSys) Init(objAPI types.ObjectLayer) error {
	if objAPI == nil {
		return types.ErrInvalidArgument
	}

	return sys.app.initConfig(objAPI)
}

// NewConfigSys - creates new config system object.
func (rt *App) newConfigSys() *ConfigSys {
	return &ConfigSys{app: rt}
}

// Initialize and load config from the local config directory.
func (rt *App) initConfig(objAPI types.ObjectLayer) error {
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}
	err := rt.loadConfig(objAPI)
	if errors.Is(err, types.ErrConfigNotFound) {
		if err = rt.newSrvConfig(objAPI); err != nil {
			return err
		}
		return rt.loadConfig(objAPI)
	}
	return err
}
