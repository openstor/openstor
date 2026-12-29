/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package bucket

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"path"
	"time"

	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-kits/sio"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/bucket/versioning"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/fips"
	"github.com/openstor/openstor/pkg/kms"
)

const (
	legacyBucketObjectLockEnabledConfigFile = "object-lock-enabled.json"
	legacyBucketObjectLockEnabledConfig     = `{"x-amz-bucket-object-lock-enabled":true}`
)

// EnabledBucketObjectLockConfig returns the object-lock configuration document.
func EnabledBucketObjectLockConfig() []byte {
	return []byte(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`)
}

// EnabledBucketVersioningConfig returns the enabled versioning configuration document.
func EnabledBucketVersioningConfig() []byte {
	return []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
}

//go:generate msgp -file $GOFILE

// BucketMetadata contains bucket metadata.
// When adding/removing fields, regenerate the marshal code using the go generate above.
// Only changing meaning of fields requires a version bump.
// bucketMetadataFormat refers to the format.
// bucketMetadataVersion can be used to track a rolling upgrade of a field.
type BucketMetadata struct {
	Name                        string
	Created                     time.Time
	LockEnabled                 bool // legacy not used anymore.
	PolicyConfigJSON            []byte
	NotificationConfigXML       []byte
	LifecycleConfigXML          []byte
	ObjectLockConfigXML         []byte
	VersioningConfigXML         []byte
	EncryptionConfigXML         []byte
	TaggingConfigXML            []byte
	QuotaConfigJSON             []byte
	ReplicationConfigXML        []byte
	BucketTargetsConfigJSON     []byte
	BucketTargetsConfigMetaJSON []byte

	// Unexported fields. Must be updated atomically.
	policyConfig           *policy.Policy
	notificationConfig     *event.Config
	lifecycleConfig        *lifecycle.Lifecycle
	objectLockConfig       *objectlock.Config
	versioningConfig       *versioning.Versioning
	sseConfig              *bucketsse.BucketSSEConfig
	taggingConfig          *tags.Tags
	quotaConfig            *admin.BucketQuota
	replicationConfig      *replication.Config
	bucketTargetConfig     *admin.BucketTargets
	bucketTargetConfigMeta map[string]string
}

// newBucketMetadata creates BucketMetadata with the supplied name and Created to Now.
func NewBucketMetadata(name string) BucketMetadata {
	return BucketMetadata{
		Name:    name,
		Created: types.UTCNow(),
		notificationConfig: &event.Config{
			XMLNS: "http://s3.amazonaws.com/doc/2006-03-01/",
		},
		quotaConfig: &admin.BucketQuota{},
		versioningConfig: &versioning.Versioning{
			XMLNS: "http://s3.amazonaws.com/doc/2006-03-01/",
		},
		bucketTargetConfig:     &admin.BucketTargets{},
		bucketTargetConfigMeta: make(map[string]string),
	}
}

// Load - loads the metadata of bucket by name from ObjectLayer api.
// If an error is returned the returned metadata will be default initialized.
func (b *BucketMetadata) Load(ctx context.Context, api types.ObjectLayer, name string, log *logger.Runtime) error {
	if name == "" {
		if log != nil {
			log.LogIf(ctx, errors.New("bucket name cannot be empty"))
		}
		return errors.New("bucket name cannot be empty")
	}
	configFile := path.Join(BucketConfigPrefix, name, bucketMetadataFile)
	data, err := types.ReadConfig(ctx, api, configFile)
	if err != nil {
		return err
	}
	if len(data) <= 4 {
		return fmt.Errorf("loadBucketMetadata: no data")
	}
	// Read header
	switch binary.LittleEndian.Uint16(data[0:2]) {
	case bucketMetadataFormat:
	default:
		return fmt.Errorf("loadBucketMetadata: unknown format: %d", binary.LittleEndian.Uint16(data[0:2]))
	}
	switch binary.LittleEndian.Uint16(data[2:4]) {
	case bucketMetadataVersion:
	default:
		return fmt.Errorf("loadBucketMetadata: unknown version: %d", binary.LittleEndian.Uint16(data[2:4]))
	}
	// OK, parse data.
	_, err = b.UnmarshalMsg(data[4:])
	b.Name = name // in-case parsing failed for some reason, make sure bucket name is not empty.
	return err
}

// loadBucketMetadata loads and migrates to bucket metadata.
func (s *Sys) loadBucketMetadata(ctx context.Context, objectAPI types.ObjectLayer, bucket string) (BucketMetadata, error) {
	// Loading can migrate legacy files and encrypt targets, both of which
	// persist the complete metadata object. Serialize those writes with CAS.
	if s.deps.BucketMetadataTransactionSupported != nil && s.deps.BucketMetadataTransactionSupported(objectAPI) {
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		lock := objectAPI.NewNSLock(types.OpenStorMetaBucket, MetadataTransactionKey(bucket))
		ctx, err := lock.GetLock(ctx, newMetadataLockTimeout())
		if err != nil {
			return NewBucketMetadata(bucket), err
		}
		defer lock.Unlock()
		return s.loadBucketMetadataUnlocked(ctx, objectAPI, bucket)
	}
	return s.loadBucketMetadataUnlocked(ctx, objectAPI, bucket)
}

// Caller owns the transaction lock for native FS/erasure. Gateway loads retain
// their existing backend-specific behavior and never advertise CAS.
func (s *Sys) loadBucketMetadataUnlocked(ctx context.Context, objectAPI types.ObjectLayer, bucket string) (BucketMetadata, error) {
	b := NewBucketMetadata(bucket)
	err := b.Load(ctx, objectAPI, b.Name, s.deps.logger())
	if err != nil && !errors.Is(err, types.ErrConfigNotFound) {
		return b, err
	}

	// Old bucket without bucket metadata. Hence we migrate existing settings.
	if err := b.convertLegacyConfigs(ctx, objectAPI, s.deps.KMS); err != nil {
		return b, err
	}
	// migrate unencrypted remote targets
	return b, b.migrateTargetConfig(ctx, objectAPI, s.deps.KMS)
}

// parseAllConfigs will parse all configs and populate the private fields.
// The first error encountered is returned.
func (b *BucketMetadata) parseAllConfigs(kmsConfig kms.KMS) (err error) {
	if len(b.PolicyConfigJSON) != 0 {
		b.policyConfig, err = policy.ParseConfig(bytes.NewReader(b.PolicyConfigJSON), b.Name)
		if err != nil {
			return err
		}
	} else {
		b.policyConfig = nil
	}

	if len(b.NotificationConfigXML) != 0 {
		if err = xml.Unmarshal(b.NotificationConfigXML, b.notificationConfig); err != nil {
			return err
		}
	}

	if len(b.LifecycleConfigXML) != 0 {
		b.lifecycleConfig, err = lifecycle.ParseLifecycleConfig(bytes.NewReader(b.LifecycleConfigXML))
		if err != nil {
			return err
		}
	} else {
		b.lifecycleConfig = nil
	}

	if len(b.EncryptionConfigXML) != 0 {
		b.sseConfig, err = bucketsse.ParseBucketSSEConfig(bytes.NewReader(b.EncryptionConfigXML))
		if err != nil {
			return err
		}
	} else {
		b.sseConfig = nil
	}

	if len(b.TaggingConfigXML) != 0 {
		b.taggingConfig, err = tags.ParseBucketXML(bytes.NewReader(b.TaggingConfigXML))
		if err != nil {
			return err
		}
	} else {
		b.taggingConfig = nil
	}

	if bytes.Equal(b.ObjectLockConfigXML, EnabledBucketObjectLockConfig()) {
		b.VersioningConfigXML = EnabledBucketVersioningConfig()
	}

	if len(b.ObjectLockConfigXML) != 0 {
		b.objectLockConfig, err = objectlock.ParseObjectLockConfig(bytes.NewReader(b.ObjectLockConfigXML))
		if err != nil {
			return err
		}
	} else {
		b.objectLockConfig = nil
	}

	if len(b.VersioningConfigXML) != 0 {
		b.versioningConfig, err = versioning.ParseConfig(bytes.NewReader(b.VersioningConfigXML))
		if err != nil {
			return err
		}
	}

	if len(b.QuotaConfigJSON) != 0 {
		b.quotaConfig, err = ParseBucketQuota(b.Name, b.QuotaConfigJSON)
		if err != nil {
			return err
		}
	}

	if len(b.ReplicationConfigXML) != 0 {
		b.replicationConfig, err = replication.ParseConfig(bytes.NewReader(b.ReplicationConfigXML))
		if err != nil {
			return err
		}
	} else {
		b.replicationConfig = nil
	}

	if len(b.BucketTargetsConfigJSON) != 0 {
		b.bucketTargetConfig, err = ParseBucketTargetConfig(kmsConfig, b.Name, b.BucketTargetsConfigJSON, b.BucketTargetsConfigMetaJSON)
		if err != nil {
			return err
		}
	} else {
		b.bucketTargetConfig = &admin.BucketTargets{}
	}
	return nil
}

func (b *BucketMetadata) convertLegacyConfigs(ctx context.Context, objectAPI types.ObjectLayer, kmsConfig kms.KMS) error {
	legacyConfigs := []string{
		legacyBucketObjectLockEnabledConfigFile,
		BucketPolicyConfig,
		BucketNotificationConfig,
		BucketLifecycleConfig,
		BucketQuotaConfigFile,
		BucketSSEConfig,
		BucketTaggingConfig,
		BucketReplicationConfig,
		BucketTargetsFile,
		ObjectLockConfig,
	}

	configs := make(map[string][]byte)

	// Handle migration from lockEnabled to newer format.
	if b.LockEnabled {
		configs[ObjectLockConfig] = EnabledBucketObjectLockConfig()
		b.LockEnabled = false // legacy value unset it
		// we are only interested in b.ObjectLockConfigXML or ObjectLockConfig value
	}

	for _, legacyFile := range legacyConfigs {
		configFile := path.Join(BucketConfigPrefix, b.Name, legacyFile)

		configData, err := types.ReadConfig(ctx, objectAPI, configFile)
		if err != nil {
			switch err.(type) {
			case types.ObjectExistsAsDirectory:
				// in FS mode it possible that we have actual
				// files in this folder with `.openstor.sys/buckets/bucket/configFile`
				continue
			}
			if errors.Is(err, types.ErrConfigNotFound) {
				// legacy file config not found, proceed to look for new metadata.
				continue
			}

			return err
		}
		configs[legacyFile] = configData
	}

	if len(configs) == 0 {
		// nothing to update, return right away.
		return b.parseAllConfigs(nil)
	}

	for legacyFile, configData := range configs {
		switch legacyFile {
		case legacyBucketObjectLockEnabledConfigFile:
			if string(configData) == legacyBucketObjectLockEnabledConfig {
				b.ObjectLockConfigXML = EnabledBucketObjectLockConfig()
				b.VersioningConfigXML = EnabledBucketVersioningConfig()
				b.LockEnabled = false // legacy value unset it
				// we are only interested in b.ObjectLockConfigXML
			}
		case BucketPolicyConfig:
			b.PolicyConfigJSON = configData
		case BucketNotificationConfig:
			b.NotificationConfigXML = configData
		case BucketLifecycleConfig:
			b.LifecycleConfigXML = configData
		case BucketSSEConfig:
			b.EncryptionConfigXML = configData
		case BucketTaggingConfig:
			b.TaggingConfigXML = configData
		case ObjectLockConfig:
			b.ObjectLockConfigXML = configData
			b.VersioningConfigXML = EnabledBucketVersioningConfig()
		case BucketQuotaConfigFile:
			b.QuotaConfigJSON = configData
		case BucketReplicationConfig:
			b.ReplicationConfigXML = configData
		case BucketTargetsFile:
			b.BucketTargetsConfigJSON = configData
		}
	}

	if err := b.Save(ctx, objectAPI, kmsConfig); err != nil {
		return err
	}

	for legacyFile := range configs {
		configFile := path.Join(BucketConfigPrefix, b.Name, legacyFile)
		if err := types.DeleteConfig(ctx, objectAPI, configFile); err != nil && !errors.Is(err, types.ErrConfigNotFound) {
			// A future load would import this leftover legacy file again.
			// Do not let a following RMW commit acknowledge settings that the
			// next migration could replace with the old document.
			return err
		}
	}

	return nil
}

// Save config to supplied ObjectLayer api.
func (b *BucketMetadata) Save(ctx context.Context, api types.ObjectLayer, kmsConfigs ...kms.KMS) error {
	var kmsConfig kms.KMS
	if len(kmsConfigs) > 0 {
		kmsConfig = kmsConfigs[0]
	}
	if err := b.parseAllConfigs(kmsConfig); err != nil {
		return err
	}

	data := make([]byte, 4)

	// Initialize the header.
	binary.LittleEndian.PutUint16(data[0:2], bucketMetadataFormat)
	binary.LittleEndian.PutUint16(data[2:4], bucketMetadataVersion)

	// Marshal the bucket metadata
	data, err := b.MarshalMsg(data)
	if err != nil {
		return err
	}

	configFile := path.Join(BucketConfigPrefix, b.Name, bucketMetadataFile)
	return types.SaveConfig(ctx, api, configFile, data)
}

// deleteBucketMetadata deletes bucket metadata
// If config does not exist no error is returned.
func (s *Sys) DeleteBucketMetadata(ctx context.Context, obj types.ObjectDeleter, bucket string) error {
	metadataFiles := []string{
		types.DataUsageCacheName,
		lifecycleTargetRegistryFile,
		bucketMetadataFile,
	}
	for _, metaFile := range metadataFiles {
		configFile := path.Join(BucketConfigPrefix, bucket, metaFile)
		if err := types.DeleteConfig(ctx, obj, configFile); err != nil && err != types.ErrConfigNotFound {
			return err
		}
	}
	return nil
}

// migrate config for remote targets by encrypting data if currently unencrypted and kms is configured.
func (b *BucketMetadata) migrateTargetConfig(ctx context.Context, objectAPI types.ObjectLayer, kmsConfig kms.KMS) error {
	var err error
	// early return if no targets or already encrypted
	if len(b.BucketTargetsConfigJSON) == 0 || kmsConfig == nil || len(b.BucketTargetsConfigMetaJSON) != 0 {
		return nil
	}

	encBytes, metaBytes, err := encryptBucketMetadata(kmsConfig, b.Name, b.BucketTargetsConfigJSON, bucketTargetsCtx(b.Name))
	if err != nil {
		return err
	}

	b.BucketTargetsConfigJSON = encBytes
	b.BucketTargetsConfigMetaJSON = metaBytes
	return b.Save(ctx, objectAPI, kmsConfig)
}

// bucketTargetsCtx returns the canonical KMS binding context used to
// wrap the bucket-targets configuration blob for a given bucket. The
// PUT path (encryptBucketMetadata) and the GET path
// (decryptBucketMetadata) MUST construct the AEAD AAD via this helper
// so the two sides cannot drift apart silently.
//
// SECURITY: All keys and values of the returned Context are derived
// from server-controlled state (the bucket name and a fixed file
// constant). The client cannot influence either, so this binding is
// not exposed as an attacker-controlled surface. See backlog row 32
// (bucket-level branch) for the audit trail.
func bucketTargetsCtx(bucket string) kms.Context {
	return kms.Context{
		bucket:            bucket,
		BucketTargetsFile: BucketTargetsFile,
	}
}

// encrypt bucket metadata if kms is configured.
func encryptBucketMetadata(kmsConfig kms.KMS, bucket string, input []byte, kmsContext kms.Context) (output, metabytes []byte, err error) {
	if kmsConfig == nil {
		output = input
		return
	}

	metadata := make(map[string]string)
	key, err := kmsConfig.GenerateKey("", kmsContext)
	if err != nil {
		return
	}

	outbuf := bytes.NewBuffer(nil)
	objectKey := crypto.GenerateKey(key.Plaintext, rand.Reader)
	sealedKey := objectKey.Seal(key.Plaintext, crypto.GenerateIV(rand.Reader), crypto.S3.String(), bucket, "")
	crypto.S3.CreateMetadata(metadata, key.KeyID, key.Ciphertext, sealedKey)
	_, err = sio.Encrypt(outbuf, bytes.NewBuffer(input), sio.Config{Key: objectKey[:], MinVersion: sio.Version20, CipherSuites: fips.CipherSuitesDARE()})
	if err != nil {
		return output, metabytes, err
	}
	metabytes, err = json.Marshal(metadata)
	if err != nil {
		return
	}
	return outbuf.Bytes(), metabytes, nil
}

// decrypt bucket metadata if kms is configured.
func decryptBucketMetadata(kmsConfig kms.KMS, input []byte, bucket string, meta map[string]string, kmsContext kms.Context) ([]byte, error) {
	if kmsConfig == nil {
		return nil, crypto.ErrKMSNotConfigured
	}
	keyID, kmsKey, sealedKey, err := crypto.S3.ParseMetadata(meta)
	if err != nil {
		return nil, err
	}
	extKey, err := kmsConfig.DecryptKey(keyID, kmsKey, kmsContext)
	if err != nil {
		return nil, err
	}
	var objectKey crypto.ObjectKey
	if err = objectKey.Unseal(extKey, sealedKey, crypto.S3.String(), bucket, ""); err != nil {
		return nil, err
	}

	outbuf := bytes.NewBuffer(nil)
	_, err = sio.Decrypt(outbuf, bytes.NewBuffer(input), sio.Config{Key: objectKey[:], MinVersion: sio.Version20, CipherSuites: fips.CipherSuitesDARE()})
	return outbuf.Bytes(), err
}

// LoadBucketMetadata loads and migrates bucket metadata.
func (s *Sys) LoadBucketMetadata(ctx context.Context, objectAPI types.ObjectLayer, bucket string) (BucketMetadata, error) {
	return s.loadBucketMetadata(ctx, objectAPI, bucket)
}

// GetLifecycleConfig returns the stored bucket configuration.
func (b BucketMetadata) GetLifecycleConfig() *lifecycle.Lifecycle { return b.lifecycleConfig }

// GetVersioningConfig returns the stored bucket configuration.
func (b BucketMetadata) GetVersioningConfig() *versioning.Versioning { return b.versioningConfig }

// GetNotificationConfig returns the stored bucket configuration.
func (b BucketMetadata) GetNotificationConfig() *event.Config { return b.notificationConfig }

// GetBucketTargetsConfig implements the exported API.
func (b BucketMetadata) GetBucketTargetsConfig() *admin.BucketTargets   { return b.bucketTargetConfig }
func (b BucketMetadata) GetReplicationConfigValue() *replication.Config { return b.replicationConfig }
