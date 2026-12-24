/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017, 2018 MinIO, Inc.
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
	"os"
	"path/filepath"

	homedir "github.com/mitchellh/go-homedir"
	"github.com/openstor/openstor/internal/storage/types"
)

const (
	// Default openstor configuration directory where below configuration files/directories are stored.
	defaultOpenStorConfigDir = ".openstor"

	// Directory contains below files/directories for HTTPS configuration.
	certsDir = "certs"

	// Directory contains all CA certificates other than system defaults for HTTPS.
	certsCADir = "CAs"

	// Public certificate file for HTTPS.
	publicCertFile = "public.crt"

	// Private key file for HTTPS.
	privateKeyFile = "private.key"
)

// ConfigDir - points to a user set directory.
type ConfigDir struct {
	path string
}

func getDefaultConfigDir() string {
	homeDir, err := homedir.Dir()
	if err != nil {
		return ""
	}

	return filepath.Join(homeDir, defaultOpenStorConfigDir)
}

func getDefaultCertsDir() string {
	return filepath.Join(getDefaultConfigDir(), certsDir)
}

func getDefaultCertsCADir() string {
	return filepath.Join(getDefaultCertsDir(), certsCADir)
}

// Get - returns current directory.
func (dir *ConfigDir) Get() string {
	return dir.path
}

// Attempts to create all directories, ignores any permission denied errors.
func mkdirAllIgnorePerm(path string) error {
	err := os.MkdirAll(path, 0700)
	if err != nil {
		// It is possible in kubernetes like deployments this directory
		// is already mounted and is not writable, ignore any write errors.
		if types.IsPermission(err) {
			err = nil
		}
	}
	return err
}

func (rt *App) getConfigFile() string {
	return filepath.Join(rt.configDir.Get(), openstorConfigFile)
}

func (rt *App) getPublicCertFile() string {
	return filepath.Join(rt.certsDir.Get(), publicCertFile)
}

func (rt *App) getPrivateKeyFile() string {
	return filepath.Join(rt.certsDir.Get(), privateKeyFile)
}

// DefaultConfigDir returns the default configuration directory.
func DefaultConfigDir() *ConfigDir { return &ConfigDir{path: getDefaultConfigDir()} }

// DefaultCertsDir returns the default certificates directory.
func DefaultCertsDir() *ConfigDir { return &ConfigDir{path: getDefaultCertsDir()} }

// NewConfigDir wraps an explicit directory path.
func NewConfigDir(path string) *ConfigDir { return &ConfigDir{path: path} }
