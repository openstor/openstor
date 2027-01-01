/*
 * MinIO Cloud Storage, (C) 2017-2019 MinIO, Inc.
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
	"crypto/x509"
	"encoding/gob"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fatih/color"
	dns2 "github.com/miekg/dns"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	serverauth "github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/certs"
	"github.com/openstor/openstor/pkg/console"
	"github.com/openstor/openstor/pkg/env"
	"github.com/openstor/openstor/pkg/handlers"
)

func (rt *App) initRuntime() {
	rand.Seed(time.Now().UTC().UnixNano())

	rt.logger.Init(rt.cfg.GOPATH, rt.cfg.GOROOT)
	rt.logger.RegisterError(config.FmtError)

	if IsKubernetes() || rt.IsDocker() || rt.IsBOSH() || IsDCOS() || IsKubernetesReplicaSet() || IsPCFTile() {
		rt.dnsCache = xhttp.NewDNSCache(30*time.Second, 5*time.Second, rt.logger.LogOnceIf)
	} else {
		rt.dnsCache = xhttp.NewDNSCache(10*time.Minute, 5*time.Second, rt.logger.LogOnceIf)
	}

	rt.forwarder = handlers.NewForwarder(&handlers.Forwarder{
		PassHost:     true,
		RoundTripper: rt.newHTTPTransport(1 * time.Hour),
		Logger: func(err error) {
			if err != nil && !errors.Is(err, context.Canceled) {
				rt.logger.LogIf(rt.ctx, err)
			}
		},
	})

	console.SetColor("Debug", color.New())

	gob.Register(types.StorageErr(""))
}

func (rt *App) verifyObjectLayerFeatures(name string, objAPI types.ObjectLayer) error {
	if (rt.kms != nil) && !objAPI.IsEncryptionSupported() {
		return fmt.Errorf("encryption support is requested but '%s' does not support encryption: %w", name, types.ErrInvalidArgument)
	}
	rt.compressState.Mu.Lock()
	enabled := rt.compressState.Config.Enabled
	rt.compressState.Mu.Unlock()
	if enabled && !objAPI.IsCompressionSupported() {
		return fmt.Errorf("compression support is requested but '%s' does not support compression: %w", name, types.ErrInvalidArgument)
	}
	return nil
}

func (rt *App) handleCommonEnvVars() error {
	var err error
	rt.fsOSync, err = config.ParseBool(env.Get(config.EnvFSOSync, config.EnableOff))
	if err != nil {
		return config.ErrInvalidFSOSyncValue(err)
	}

	domains := env.Get(config.EnvDomain, "")
	if len(domains) != 0 {
		for _, domainName := range strings.Split(domains, config.ValueSeparator) {
			if _, ok := dns2.IsDomainName(domainName); !ok {
				return config.ErrInvalidDomainValue(nil).Msg("Unknown value `%s`", domainName)
			}
			rt.domainNames = append(rt.domainNames, domainName)
		}
		sort.Strings(rt.domainNames)
		lcpSuf := lcpSuffix(rt.domainNames)
		for _, domainName := range rt.domainNames {
			if domainName == lcpSuf && len(rt.domainNames) > 1 {
				return config.ErrOverlappingDomainValue(nil).Msg("Overlapping domains `%s` not allowed", rt.domainNames)
			}
		}
	}

	publicIPs := env.Get(config.EnvPublicIPs, "")
	if len(publicIPs) != 0 {
		openstorEndpoints := strings.Split(publicIPs, config.ValueSeparator)
		var domainIPs = set.NewStringSet()
		for _, endpoint := range openstorEndpoints {
			if net.ParseIP(endpoint) == nil {
				addrs, lookupErr := net.LookupHost(endpoint)
				if lookupErr != nil {
					return lookupErr
				}
				for _, addr := range addrs {
					domainIPs.Add(addr)
				}
			}
			domainIPs.Add(endpoint)
		}
		rt.updateDomainIPs(domainIPs)
	} else {
		domainIPs := rt.mustGetLocalIP4()
		for _, host := range rt.endpoints.Hostnames() {
			domainIPs.Add(host)
		}
		rt.updateDomainIPs(domainIPs)
	}

	if env.IsSet(config.EnvRootUser) || env.IsSet(config.EnvRootPassword) {
		cred, err := serverauth.CreateCredentials(env.Get(config.EnvRootUser, ""), env.Get(config.EnvRootPassword, ""))
		if err != nil {
			return config.ErrInvalidCredentials(err)
		}
		rt.activeCred = cred
		rt.configEncrypted = true
	}
	return nil
}

func (rt *App) logStartupMessage(msg string) {
	if rt.consoleSys != nil {
		rt.consoleSys.Send(msg, string(logger.All))
	}
	rt.logger.StartupMessage(msg)
}

func (rt *App) getTLSConfig() (x509Certs []*x509.Certificate, manager *certs.Manager, secureConn bool, err error) {
	if !(isFile(rt.getPublicCertFile()) && isFile(rt.getPrivateKeyFile())) {
		return nil, nil, false, nil
	}

	if x509Certs, err = config.ParsePublicCertFile(rt.getPublicCertFile()); err != nil {
		return nil, nil, false, err
	}

	manager, err = certs.NewManager(rt.ctx, rt.getPublicCertFile(), rt.getPrivateKeyFile(), config.LoadX509KeyPair)
	if err != nil {
		return nil, nil, false, err
	}

	root, err := os.Open(rt.certsDir.Get())
	if err != nil {
		return nil, nil, false, err
	}
	defer root.Close()

	files, err := root.Readdir(-1)
	if err != nil {
		return nil, nil, false, err
	}
	for _, file := range files {
		if file.Mode().IsRegular() || file.Name() == "CAs" || strings.HasPrefix(file.Name(), "..") {
			continue
		}
		if file.Mode()&os.ModeSymlink == os.ModeSymlink {
			file, err = os.Stat(filepath.Join(root.Name(), file.Name()))
			if err != nil {
				continue
			}
			if !file.IsDir() {
				continue
			}
		}

		var (
			certFile = filepath.Join(root.Name(), file.Name(), publicCertFile)
			keyFile  = filepath.Join(root.Name(), file.Name(), privateKeyFile)
		)
		if !isFile(certFile) || !isFile(keyFile) {
			continue
		}
		if err = manager.AddCertificate(certFile, keyFile); err != nil {
			err = fmt.Errorf("Unable to load TLS certificate '%s,%s': %w", certFile, keyFile, err)
			rt.logger.LogIf(rt.ctx, err, logger.OpenStor)
		}
	}
	secureConn = true
	return x509Certs, manager, secureConn, nil
}

func (rt *App) loadConsoleTLSConfig() error {
	if rt.consoleCertsDir == nil {
		return nil
	}
	if rt.cli.ConsoleAddr == "" {
		return errors.New("--console-certs-dir requires --console-address to be set")
	}

	dir := rt.consoleCertsDir.Get()
	certFile := filepath.Join(dir, publicCertFile)
	keyFile := filepath.Join(dir, privateKeyFile)
	if !isFile(certFile) || !isFile(keyFile) {
		return fmt.Errorf("console certs directory %q must contain %s and %s",
			dir, publicCertFile, privateKeyFile)
	}

	if mainDir := rt.certsDir.Get(); mainDir != "" {
		mainAbs, mErr := filepath.Abs(mainDir)
		consoleAbs, cErr := filepath.Abs(dir)
		if mErr == nil && cErr == nil && mainAbs == consoleAbs {
			rt.logger.Info("--console-certs-dir matches --certs-dir, console listener will reuse the S3 TLS keypair")
			return nil
		}
	}

	x509Certs, err := config.ParsePublicCertFile(certFile)
	if err != nil {
		return fmt.Errorf("unable to parse console %s: %w", publicCertFile, err)
	}

	manager, err := certs.NewManager(rt.ctx, certFile, keyFile, config.LoadX509KeyPair)
	if err != nil {
		return fmt.Errorf("unable to load console TLS keypair: %w", err)
	}

	rt.consolePublicCerts = x509Certs
	rt.consoleTLSCerts = manager
	rt.consoleIsTLS = true

	if rt.rootCAs != nil {
		for _, c := range x509Certs {
			rt.rootCAs.AddCert(c)
		}
	}
	return nil
}

func contextCanceled(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}
