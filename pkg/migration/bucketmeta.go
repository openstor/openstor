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
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/bucket"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/bucket/versioning"
	"github.com/openstor/openstor/pkg/event"
	"github.com/tinylib/msgp/msgp"
)

const (
	bucketMetadataFormat  = 1
	bucketMetadataVersion = 1
)

// BucketMetadataInput is the complete semantic target bucket metadata document.
// The older MinIO-only UpdatedAt fields are absent from OpenStor.
type BucketMetadataInput struct {
	Name                        string
	Created                     time.Time
	LockEnabled                 bool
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
}

func isBucketMetadataField(key string) bool {
	switch key {
	case "Name", "Created", "LockEnabled", "PolicyConfigJSON",
		"NotificationConfigXML", "LifecycleConfigXML", "ObjectLockConfigXML",
		"VersioningConfigXML", "EncryptionConfigXML", "TaggingConfigXML",
		"QuotaConfigJSON", "ReplicationConfigXML", "BucketTargetsConfigJSON",
		"BucketTargetsConfigMetaJSON":
		return true
	default:
		return false
	}
}

// DecodeBucketMetadata strictly decodes and validates target .metadata.bin bytes.
func DecodeBucketMetadata(data []byte) (BucketMetadataInput, error) {
	var out BucketMetadataInput
	if len(data) <= 4 {
		return out, errors.New("migration: bucket metadata too short")
	}
	if binary.LittleEndian.Uint16(data[0:2]) != bucketMetadataFormat {
		return out, fmt.Errorf("migration: unsupported bucket metadata format %d", binary.LittleEndian.Uint16(data[0:2]))
	}
	if binary.LittleEndian.Uint16(data[2:4]) != bucketMetadataVersion {
		return out, fmt.Errorf("migration: unsupported bucket metadata version %d", binary.LittleEndian.Uint16(data[2:4]))
	}
	payload := data[4:]
	if err := validateMsgpMapFields(payload, isBucketMetadataField); err != nil {
		return out, fmt.Errorf("migration: bucket metadata fields: %w", err)
	}
	var bm bucket.BucketMetadata
	rest, err := bm.UnmarshalMsg(payload)
	if err != nil {
		return out, fmt.Errorf("migration: decode bucket metadata: %w", err)
	}
	if len(rest) != 0 {
		return out, errors.New("migration: trailing bucket metadata bytes")
	}
	out = BucketMetadataInput{
		Name: bm.Name, Created: bm.Created, LockEnabled: bm.LockEnabled,
		PolicyConfigJSON: bm.PolicyConfigJSON, NotificationConfigXML: bm.NotificationConfigXML,
		LifecycleConfigXML: bm.LifecycleConfigXML, ObjectLockConfigXML: bm.ObjectLockConfigXML,
		VersioningConfigXML: bm.VersioningConfigXML, EncryptionConfigXML: bm.EncryptionConfigXML,
		TaggingConfigXML: bm.TaggingConfigXML, QuotaConfigJSON: bm.QuotaConfigJSON,
		ReplicationConfigXML: bm.ReplicationConfigXML, BucketTargetsConfigJSON: bm.BucketTargetsConfigJSON,
		BucketTargetsConfigMetaJSON: bm.BucketTargetsConfigMetaJSON,
	}
	if err := out.Validate(); err != nil {
		return BucketMetadataInput{}, err
	}
	return out, nil
}

// EncodeBucketMetadata validates and encodes target .metadata.bin bytes.
func EncodeBucketMetadata(in BucketMetadataInput) ([]byte, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	bm := bucket.BucketMetadata{
		Name: in.Name, Created: in.Created, LockEnabled: in.LockEnabled,
		PolicyConfigJSON: in.PolicyConfigJSON, NotificationConfigXML: in.NotificationConfigXML,
		LifecycleConfigXML: in.LifecycleConfigXML, ObjectLockConfigXML: in.ObjectLockConfigXML,
		VersioningConfigXML: in.VersioningConfigXML, EncryptionConfigXML: in.EncryptionConfigXML,
		TaggingConfigXML: in.TaggingConfigXML, QuotaConfigJSON: in.QuotaConfigJSON,
		ReplicationConfigXML: in.ReplicationConfigXML, BucketTargetsConfigJSON: in.BucketTargetsConfigJSON,
		BucketTargetsConfigMetaJSON: in.BucketTargetsConfigMetaJSON,
	}
	out := make([]byte, 4, bm.Msgsize()+4)
	binary.LittleEndian.PutUint16(out[0:2], bucketMetadataFormat)
	binary.LittleEndian.PutUint16(out[2:4], bucketMetadataVersion)
	out, err := bm.MarshalMsg(out)
	if err != nil {
		return nil, fmt.Errorf("migration: encode bucket metadata: %w", err)
	}
	return out, nil
}

// Validate checks every target bucket metadata field and document.
func (in BucketMetadataInput) Validate() error {
	if in.Name == "" {
		return errors.New("migration: bucket metadata name is empty")
	}
	if len(in.PolicyConfigJSON) != 0 {
		if _, err := policy.ParseConfig(bytes.NewReader(in.PolicyConfigJSON), in.Name); err != nil {
			return fmt.Errorf("migration: invalid bucket policy: %w", err)
		}
	}
	if len(in.NotificationConfigXML) != 0 {
		if err := ValidateNotificationXML(in.NotificationConfigXML); err != nil {
			return err
		}
	}
	if len(in.LifecycleConfigXML) != 0 {
		lc, err := lifecycle.ParseLifecycleConfig(bytes.NewReader(in.LifecycleConfigXML))
		if err != nil {
			return fmt.Errorf("migration: invalid bucket lifecycle: %w", err)
		}
		if err := lc.Validate(); err != nil {
			return fmt.Errorf("migration: invalid bucket lifecycle: %w", err)
		}
	}
	if len(in.EncryptionConfigXML) != 0 {
		if _, err := bucketsse.ParseBucketSSEConfig(bytes.NewReader(in.EncryptionConfigXML)); err != nil {
			return fmt.Errorf("migration: invalid bucket encryption: %w", err)
		}
	}
	if len(in.TaggingConfigXML) != 0 {
		if _, err := tags.ParseBucketXML(bytes.NewReader(in.TaggingConfigXML)); err != nil {
			return fmt.Errorf("migration: invalid bucket tagging: %w", err)
		}
	}
	if len(in.ObjectLockConfigXML) != 0 {
		if _, err := objectlock.ParseObjectLockConfig(bytes.NewReader(in.ObjectLockConfigXML)); err != nil {
			return fmt.Errorf("migration: invalid object lock config: %w", err)
		}
	}
	if len(in.VersioningConfigXML) != 0 {
		if _, err := versioning.ParseConfig(bytes.NewReader(in.VersioningConfigXML)); err != nil {
			return fmt.Errorf("migration: invalid versioning config: %w", err)
		}
	}
	if len(in.QuotaConfigJSON) != 0 {
		var quota admin.BucketQuota
		if err := decodeStrictJSON(in.QuotaConfigJSON, &quota); err != nil {
			return fmt.Errorf("migration: invalid quota config: %w", err)
		}
		if !quota.IsValid() {
			return errors.New("migration: invalid quota config")
		}
	}
	if len(in.ReplicationConfigXML) != 0 {
		if _, err := replication.ParseConfig(bytes.NewReader(in.ReplicationConfigXML)); err != nil {
			return fmt.Errorf("migration: invalid replication config: %w", err)
		}
	}
	if len(in.BucketTargetsConfigJSON) != 0 {
		var targets admin.BucketTargets
		if err := decodeStrictJSON(in.BucketTargetsConfigJSON, &targets); err != nil {
			return fmt.Errorf("migration: invalid bucket targets: %w", err)
		}
	}
	if len(in.BucketTargetsConfigMetaJSON) != 0 {
		var meta map[string]string
		if err := decodeStrictJSON(in.BucketTargetsConfigMetaJSON, &meta); err != nil {
			return fmt.Errorf("migration: invalid bucket targets metadata: %w", err)
		}
	}
	return nil
}

// ValidateNotificationXML parses framework-level bucket notification XML and
// rejects unsupported or malformed documents.
func ValidateNotificationXML(data []byte) error {
	if err := validateNotificationXMLShape(data); err != nil {
		return err
	}
	var cfg event.Config
	if err := xml.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("migration: invalid notification XML: %w", err)
	}
	if len(cfg.TopicList) != 0 || len(cfg.LambdaList) != 0 {
		return errors.New("migration: non-Webhook notification configuration is unsupported")
	}
	for _, queue := range cfg.QueueList {
		if queue.ARN.String() == "" {
			return errors.New("migration: empty notification ARN")
		}
		if queue.ARN.TargetID.Name != "webhook" {
			return fmt.Errorf("migration: notification target type %q is unsupported", queue.ARN.TargetID.Name)
		}
		if queue.ARN.TargetID.ID == "" {
			return errors.New("migration: notification target id is empty")
		}
	}
	return nil
}

func validateNotificationXMLShape(data []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	stack := make([]string, 0, 8)
	textParent := func() string {
		if len(stack) == 0 {
			return ""
		}
		return stack[len(stack)-1]
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("migration: invalid notification XML: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			depth := len(stack)
			allowed := false
			switch depth {
			case 0:
				allowed = t.Name.Local == "NotificationConfiguration"
			case 1:
				allowed = t.Name.Local == "QueueConfiguration"
			case 2:
				switch t.Name.Local {
				case "Id", "Queue", "Event", "Filter":
					allowed = true
				}
			case 3:
				allowed = t.Name.Local == "S3Key"
			case 4:
				allowed = t.Name.Local == "FilterRule"
			case 5:
				allowed = t.Name.Local == "Name" || t.Name.Local == "Value"
			}
			if !allowed {
				return fmt.Errorf("migration: unsupported notification XML element <%s>", t.Name.Local)
			}
			for _, attr := range t.Attr {
				if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" {
					continue
				}
				return fmt.Errorf("migration: unsupported notification XML attribute %q", attr.Name.Local)
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) == 0 {
				return errors.New("migration: malformed notification XML")
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(bytes.TrimSpace(t)) == 0 {
				continue
			}
			switch textParent() {
			case "Id", "Queue", "Event", "Name", "Value":
			default:
				return errors.New("migration: unexpected notification XML text")
			}
		case xml.Comment, xml.ProcInst:
			// Allowed non-semantic XML nodes.
		default:
			return errors.New("migration: unsupported notification XML node")
		}
	}
	if len(stack) != 0 {
		return errors.New("migration: incomplete notification XML")
	}
	return nil
}
func validateMsgpMapFields(data []byte, allowed func(string) bool) error {
	count, rest, err := msgp.ReadMapHeaderBytes(data)
	if err != nil {
		return err
	}
	for i := uint32(0); i < count; i++ {
		var key []byte
		key, rest, err = msgp.ReadMapKeyZC(rest)
		if err != nil {
			return err
		}
		if !allowed(string(key)) {
			return fmt.Errorf("unknown field %q", string(key))
		}
		rest, err = msgp.Skip(rest)
		if err != nil {
			return err
		}
	}
	if len(rest) != 0 {
		return errors.New("trailing bytes")
	}
	return nil
}
