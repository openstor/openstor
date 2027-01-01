/*
 * MinIO Cloud Storage, (C) 2016-2019 MinIO, Inc.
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
	"context"
	"fmt"
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/api"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/config/heal"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/config/notify"
	"github.com/openstor/openstor/internal/config/scanner"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/logger/target/http"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/env"
)

func (rt *App) initHelp() {
	var kvs = map[string]config.KVS{
		config.CompressionSubSys:    compress.DefaultKVS,
		config.IdentityOpenIDSubSys: openid.DefaultKVS,
		config.RegionSubSys:         config.DefaultRegionKVS,
		config.APISubSys:            api.DefaultKVS,
		config.CredentialsSubSys:    config.DefaultCredentialKVS,
		config.LoggerWebhookSubSys:  logger.DefaultKVS,
		config.AuditWebhookSubSys:   logger.DefaultAuditKVS,
		config.HealSubSys:           heal.DefaultKVS,
		config.ScannerSubSys:        scanner.DefaultKVS,
	}
	for k, v := range notify.DefaultNotificationKVS {
		kvs[k] = v
	}
	kvs[config.StorageClassSubSys] = storageclass.DefaultKVS
	config.RegisterDefaultKVS(kvs)

	var helpSubSys = config.HelpKVS{
		{
			Key:         config.RegionSubSys,
			Description: "label the location of the server",
		},
		{
			Key:         config.CompressionSubSys,
			Description: "enable server side compression of objects",
		},
		{
			Key:         config.IdentityOpenIDSubSys,
			Description: "enable OpenID SSO support",
		},
		{
			Key:         config.APISubSys,
			Description: "manage global HTTP API call specific features, such as throttling, authentication types, etc.",
		},
		{
			Key:         config.HealSubSys,
			Description: "manage object healing frequency and bitrot verification checks",
		},
		{
			Key:         config.ScannerSubSys,
			Description: "manage namespace scanning for usage calculation, lifecycle, healing and more",
		},
		{
			Key:             config.LoggerWebhookSubSys,
			Description:     "send server logs to webhook endpoints",
			MultipleTargets: true,
		},
		{
			Key:             config.AuditWebhookSubSys,
			Description:     "send audit logs to webhook endpoints",
			MultipleTargets: true,
		},
		{
			Key:             config.NotifyWebhookSubSys,
			Description:     "publish bucket notifications to webhook endpoints",
			MultipleTargets: true,
		},
	}

	if rt.isErasure {
		helpSubSys = append(helpSubSys, config.HelpKV{})
		copy(helpSubSys[2:], helpSubSys[1:])
		helpSubSys[1] = config.HelpKV{
			Key:         config.StorageClassSubSys,
			Description: "define object level redundancy",
		}
	}

	var helpMap = map[string]config.HelpKVS{
		"":                          helpSubSys,
		config.RegionSubSys:         config.RegionHelp,
		config.APISubSys:            api.Help,
		config.StorageClassSubSys:   storageclass.Help,
		config.CompressionSubSys:    compress.Help,
		config.HealSubSys:           heal.Help,
		config.ScannerSubSys:        scanner.Help,
		config.IdentityOpenIDSubSys: openid.Help,
		config.LoggerWebhookSubSys:  logger.Help,
		config.AuditWebhookSubSys:   logger.HelpAudit,
		config.NotifyWebhookSubSys:  notify.HelpWebhook,
	}

	config.RegisterHelpSubSys(helpMap)
}

func (rt *App) validateConfig(s config.Config, setDriveCounts []int) error {
	defer env.LockSetEnv()()

	env.SetEnvOff()
	defer env.SetEnvOn()

	if _, err := config.LookupCreds(s[config.CredentialsSubSys][config.Default]); err != nil {
		return err
	}
	if _, err := config.LookupRegion(s[config.RegionSubSys][config.Default]); err != nil {
		return err
	}
	if _, err := api.LookupConfig(s[config.APISubSys][config.Default]); err != nil {
		return err
	}
	if rt.isErasure {
		for _, setDriveCount := range setDriveCounts {
			if _, err := storageclass.LookupConfig(s[config.StorageClassSubSys][config.Default], setDriveCount); err != nil {
				return err
			}
		}
	}
	compCfg, err := compress.LookupConfig(s[config.CompressionSubSys][config.Default])
	if err != nil {
		return err
	}
	if objAPI := rt.newObjectLayerFn(); objAPI != nil && compCfg.Enabled && !objAPI.IsCompressionSupported() {
		return fmt.Errorf("Backend does not support compression")
	}
	if _, err = heal.LookupConfig(s[config.HealSubSys][config.Default]); err != nil {
		return err
	}
	if _, err = scanner.LookupConfig(s[config.ScannerSubSys][config.Default]); err != nil {
		return err
	}
	env.SetEnvOn()
	_, err = crypto.NewKMSFromEnv()
	env.SetEnvOff()
	if err != nil {
		return err
	}
	if _, err := openid.LookupConfig(s[config.IdentityOpenIDSubSys][config.Default],
		rt.NewHTTPTransport(), xhttp.DrainBody); err != nil {
		return err
	}
	if _, err := logger.LookupConfig(s); err != nil {
		return err
	}
	return notify.TestNotificationTargets(rt.ctx, s, rt.NewHTTPTransport(), rt.notify.ConfiguredTargetIDs(), rt.logger)
}

func (rt *App) initAPIConfig(cfg api.Config, setDriveCounts []int) {
	rt.apiConfig.InitWithEndpoints(cfg, setDriveCounts, len(rt.endpoints.Hostnames()))
	if rt.bucket != nil && rt.bucket.Replication != nil {
		rt.bucket.Replication.Resize(cfg.ReplicationWorkers)
	}
}

func (rt *App) lookupConfigs(s config.Config, setDriveCounts []int) {
	ctx := rt.ctx
	var err error
	if !rt.activeCred.IsValid() {
		rt.activeCred, err = config.LookupCreds(s[config.CredentialsSubSys][config.Default])
		if err != nil {
			rt.logger.LogIf(ctx, fmt.Errorf("Invalid credentials configuration: %w", err))
		}
	}

	rt.serverRegion, err = config.LookupRegion(s[config.RegionSubSys][config.Default])
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Invalid region configuration: %w", err))
	}

	apiConfig, err := api.LookupConfig(s[config.APISubSys][config.Default])
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Invalid api configuration: %w", err))
	}
	rt.initAPIConfig(apiConfig, setDriveCounts)

	if rt.isErasure {
		var sc storageclass.Config
		for _, setDriveCount := range setDriveCounts {
			var scErr error
			sc, scErr = storageclass.LookupConfig(s[config.StorageClassSubSys][config.Default], setDriveCount)
			if scErr != nil {
				rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize storage class config: %w", scErr))
				break
			}
		}
		next := rt.currentRuntimeConfig().Snapshot()
		next.StorageClass = sc
		if _, scErr := rt.currentRuntimeConfig().Apply(next); scErr != nil {
			rt.logger.LogIf(ctx, fmt.Errorf("Unable to apply storage class snapshot: %w", scErr))
		}
	}

	rt.kms, err = crypto.NewKMSFromEnv()
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Unable to setup KMS with current KMS config: %w", err))
	}

	rt.openIDConfig, err = openid.LookupConfig(s[config.IdentityOpenIDSubSys][config.Default],
		rt.NewHTTPTransport(), xhttp.DrainBody)
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize OpenID: %w", err))
	}
	rt.openIDValidators = getOpenIDValidators(rt.openIDConfig)
	if rt.iam != nil {
		if err := rt.iam.SetOIDCConfig(rt.openIDConfig); err != nil {
			rt.logger.LogIf(ctx, fmt.Errorf("Unable to persist OIDC provider configuration: %w", err))
		}
	}

	loggerCfg, err := logger.LookupConfig(s)
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize logger: %w", err))
	}
	loggerUserAgent := rt.getUserAgent(rt.getOpenStorMode())
	for k, l := range loggerCfg.HTTP {
		if l.Enabled {
			if err = rt.logger.AddTarget(
				http.New(
					http.WithTargetName(k),
					http.WithEndpoint(l.Endpoint),
					http.WithAuthToken(l.AuthToken),
					http.WithUserAgent(loggerUserAgent),
					http.WithLogKind(string(logger.All)),
					http.WithLogOnceFunc(rt.logger.LogOnceIf),
					http.WithTransport(rt.NewHTTPTransport()),
				),
			); err != nil {
				rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize console HTTP target: %w", err))
			}
		}
	}
	for k, l := range loggerCfg.Audit {
		if l.Enabled {
			if err = rt.logger.AddAuditTarget(
				http.New(
					http.WithTargetName(k),
					http.WithEndpoint(l.Endpoint),
					http.WithAuthToken(l.AuthToken),
					http.WithUserAgent(loggerUserAgent),
					http.WithLogKind(string(logger.All)),
					http.WithLogOnceFunc(rt.logger.LogOnceIf),
					http.WithTransport(rt.NewHTTPTransportWithClientCerts(l.ClientCert, l.ClientKey)),
				),
			); err != nil {
				rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize audit HTTP target: %w", err))
			}
		}
	}

	rt.configTargetList, err = notify.GetNotificationTargets(rt.ctx, s, rt.NewHTTPTransport(), false, rt.logger)
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize notification target(s): %w", err))
	}
	rt.envTargetList, err = notify.GetNotificationTargets(rt.ctx, newServerConfig(), rt.NewHTTPTransport(), true, rt.logger)
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Unable to initialize notification target(s): %w", err))
	}

	rt.logger.LogIf(ctx, rt.applyDynamicConfig(ctx, rt.newObjectLayerFn(), s))
}

// applyDynamicConfig will apply dynamic config values.
// Dynamic systems should be in config.SubSystemsDynamic as well.
func (rt *App) applyDynamicConfig(ctx context.Context, objAPI types.ObjectLayer, s config.Config) error {
	if objAPI == nil {
		return nil
	}

	// Read all dynamic configs.
	// API
	apiConfig, err := api.LookupConfig(s[config.APISubSys][config.Default])
	if err != nil {
		rt.logger.LogIf(ctx, fmt.Errorf("Invalid api configuration: %w", err))
	}

	// Compression
	cmpCfg, err := compress.LookupConfig(s[config.CompressionSubSys][config.Default])
	if err != nil {
		return fmt.Errorf("Unable to setup Compression: %w", err)
	}

	// Validate if the object layer supports compression.
	if cmpCfg.Enabled && !objAPI.IsCompressionSupported() {
		return fmt.Errorf("Backend does not support compression")
	}

	// Heal
	healCfg, err := heal.LookupConfig(s[config.HealSubSys][config.Default])
	if err != nil {
		return fmt.Errorf("Unable to apply heal config: %w", err)
	}

	// Scanner
	scannerCfg, err := scanner.LookupConfig(s[config.ScannerSubSys][config.Default])
	if err != nil {
		return fmt.Errorf("Unable to apply scanner config: %w", err)
	}

	// Validate and publish the immutable heal/scanner snapshot before
	// mutating any other live configuration.
	nextSnapshot := rt.currentRuntimeConfig().Snapshot()
	nextSnapshot.Heal = healCfg
	nextSnapshot.Scanner = scannerCfg
	if err := nextSnapshot.Validate(); err != nil {
		return fmt.Errorf("Unable to apply runtime snapshot: %w", err)
	}

	// Apply configurations.
	// We should not fail after this.
	rt.initAPIConfig(apiConfig, objAPI.SetDriveCounts())

	rt.compressState.Mu.Lock()
	rt.compressState.Config = cmpCfg
	rt.compressState.Mu.Unlock()

	if _, err := rt.currentRuntimeConfig().Apply(nextSnapshot); err != nil {
		return fmt.Errorf("Unable to apply runtime snapshot: %w", err)
	}

	// Update all dynamic config values in memory.
	rt.serverConfigMu.Lock()
	defer rt.serverConfigMu.Unlock()
	if rt.serverConfig != nil {
		for k := range config.SubSystemsDynamic {
			rt.serverConfig[k] = s[k]
		}
	}
	return nil
}

// Help - return sub-system level help
type Help struct {
	SubSys          string         `json:"subSys"`
	Description     string         `json:"description"`
	MultipleTargets bool           `json:"multipleTargets"`
	KeysHelp        config.HelpKVS `json:"keysHelp"`
}

// GetHelp - returns help for sub-sys, a key for a sub-system or all the help.
func GetHelp(subSys, key string, envOnly bool) (Help, error) {
	if len(subSys) == 0 {
		return Help{KeysHelp: config.HelpSubSysMap[subSys]}, nil
	}
	subSystemValue := strings.SplitN(subSys, config.SubSystemSeparator, 2)
	if len(subSystemValue) == 0 {
		return Help{}, config.Errorf("invalid number of arguments %s", subSys)
	}

	subSys = subSystemValue[0]

	subSysHelp, ok := config.HelpSubSysMap[""].Lookup(subSys)
	if !ok {
		return Help{}, config.Errorf("unknown sub-system %s", subSys)
	}

	h, ok := config.HelpSubSysMap[subSys]
	if !ok {
		return Help{}, config.Errorf("unknown sub-system %s", subSys)
	}
	if key != "" {
		value, ok := h.Lookup(key)
		if !ok {
			return Help{}, config.Errorf("unknown key %s for sub-system %s",
				key, subSys)
		}
		h = config.HelpKVS{value}
	}

	envHelp := config.HelpKVS{}
	if envOnly {
		// Only for multiple targets, make sure
		// to list the ENV, for regular k/v EnableKey is
		// implicit, for ENVs we cannot make it implicit.
		if subSysHelp.MultipleTargets {
			envK := config.EnvPrefix + strings.Join([]string{
				strings.ToTitle(subSys), strings.ToTitle(admin.EnableKey),
			}, config.EnvWordDelimiter)
			envHelp = append(envHelp, config.HelpKV{
				Key:         envK,
				Description: fmt.Sprintf("enable %s target, default is 'off'", subSys),
				Optional:    false,
				Type:        "on|off",
			})
		}
		for _, hkv := range h {
			envK := config.EnvPrefix + strings.Join([]string{
				strings.ToTitle(subSys), strings.ToTitle(hkv.Key),
			}, config.EnvWordDelimiter)
			envHelp = append(envHelp, config.HelpKV{
				Key:         envK,
				Description: hkv.Description,
				Optional:    hkv.Optional,
				Type:        hkv.Type,
			})
		}
		h = envHelp
	}

	return Help{
		SubSys:          subSys,
		Description:     subSysHelp.Description,
		MultipleTargets: subSysHelp.MultipleTargets,
		KeysHelp:        h,
	}, nil
}

func newServerConfig() config.Config {
	return config.New()
}

// newSrvConfig - initialize a new server config, saves env parameters if
// found, otherwise use default parameters
func (rt *App) newSrvConfig(objAPI types.ObjectLayer) error {
	// Initialize server config.
	srvCfg := newServerConfig()

	// hold the mutex lock before a new config is assigned.
	rt.serverConfigMu.Lock()
	rt.serverConfig = srvCfg
	rt.serverConfigMu.Unlock()

	// Save config into file.
	return rt.saveServerConfig(rt.ctx, objAPI, rt.serverConfig)
}

func (rt *App) getValidConfig(objAPI types.ObjectLayer) (config.Config, error) {
	return rt.readServerConfig(rt.ctx, objAPI)
}

// loadConfig - loads a new config from disk, overrides params
// from env if found and valid
func (rt *App) loadConfig(objAPI types.ObjectLayer) error {
	srvCfg, err := rt.getValidConfig(objAPI)
	if err != nil {
		return err
	}

	// Override any values from ENVs.
	rt.lookupConfigs(srvCfg, objAPI.SetDriveCounts())

	// hold the mutex lock before a new config is assigned.
	rt.serverConfigMu.Lock()
	rt.serverConfig = srvCfg
	rt.serverConfigMu.Unlock()

	return nil
}

// getOpenIDValidators - returns ValidatorList which contains
// enabled providers in server config.
// A new authentication provider is added like below
// * Add a new provider in pkg/iam/openid package.
func getOpenIDValidators(cfg openid.Config) *openid.Validators {
	validators := openid.NewValidators()

	if cfg.JWKS.URL != nil {
		validators.Add(openid.NewJWT(cfg))
	}

	return validators
}
