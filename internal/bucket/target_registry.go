// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package bucket

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
)

const lifecycleTargetRegistryFile = ".transition-targets.json"
const LifecycleTargetRegistryMaxSize = 4 << 20
const LifecycleTargetRegistryMaxJobs = 10000

type LifecycleTargetPin struct {
	SourceKey       string    `json:"sourceKey"`
	SourceVersionID string    `json:"sourceVersionID"`
	ModTime         time.Time `json:"modTime"`
	ETag            string    `json:"etag"`
	ARN             string    `json:"arn"`
	RemoteKey       string    `json:"remoteKey"`
}

type LifecycleTargetRegistry struct {
	Version    int                           `json:"version"`
	LegacyARNs []string                      `json:"legacyARNs,omitempty"`
	Jobs       map[string]LifecycleTargetPin `json:"jobs"`
}

func LifecycleRegistryKey(bucket string) string {
	return types.PathJoin(BucketConfigPrefix, bucket, lifecycleTargetRegistryFile)
}

// Callers own lifecycleTargetLock. The registry precedes each pending reference
// and permits target removal to check exact source versions without relying on
// a possibly stale listing cache. Legacy targets are conservatively retained.
func ReadLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucket string, targets *admin.BucketTargets) (LifecycleTargetRegistry, bool, error) {
	registry := LifecycleTargetRegistry{Version: 1, Jobs: make(map[string]LifecycleTargetPin)}
	r, err := obj.GetObjectNInfo(ctx, types.OpenStorMetaBucket, LifecycleRegistryKey(bucket), nil, http.Header{}, types.ReadLock, types.ObjectOptions{})
	if err != nil {
		if !types.IsErrObjectNotFound(err) {
			return registry, false, err
		}
		if targets != nil {
			for _, target := range targets.Targets {
				if target.Type == admin.ILMService {
					registry.LegacyARNs = append(registry.LegacyARNs, target.Arn)
				}
			}
		}
		return registry, false, nil
	}
	defer r.Close()
	if r.ObjInfo.Size < 0 || r.ObjInfo.Size > LifecycleTargetRegistryMaxSize {
		return registry, false, types.ErrInvalidArgument
	}
	data, err := io.ReadAll(io.LimitReader(r, LifecycleTargetRegistryMaxSize+1))
	if err != nil {
		return registry, false, err
	}
	if len(data) > LifecycleTargetRegistryMaxSize || !types.ValidConfigurationJSONEncoding(data) {
		return registry, false, types.ErrInvalidArgument
	}
	unique := json.NewDecoder(bytes.NewReader(data))
	value, err := DecodeUniqueBucketJSON(unique, 0)
	if err != nil {
		return registry, false, err
	}
	root, ok := value.(map[string]interface{})
	if !ok || !BucketJSONKeys(root, "version", "legacyARNs", "jobs") {
		return registry, false, types.ErrInvalidArgument
	}
	jobs, ok := root["jobs"].(map[string]interface{})
	if !ok {
		return registry, false, types.ErrInvalidArgument
	}
	for _, value := range jobs {
		pin, ok := value.(map[string]interface{})
		if !ok || !BucketJSONKeys(pin, "sourceKey", "sourceVersionID", "modTime", "etag", "arn", "remoteKey") {
			return registry, false, types.ErrInvalidArgument
		}
	}
	if _, err := unique.Token(); err != io.EOF {
		return registry, false, types.ErrInvalidArgument
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&registry); err != nil {
		return registry, false, err
	}
	if decoder.Decode(new(interface{})) != io.EOF || registry.Version != 1 || registry.Jobs == nil || len(registry.Jobs) > LifecycleTargetRegistryMaxJobs {
		return registry, false, types.ErrInvalidArgument
	}
	seen := make(map[string]bool)
	for _, arn := range registry.LegacyARNs {
		parsed, err := admin.ParseARN(arn)
		if err != nil || parsed.Type != admin.ILMService || seen[arn] {
			return registry, false, types.ErrInvalidArgument
		}
		seen[arn] = true
	}
	for identity, pin := range registry.Jobs {
		if pin.SourceKey == "" || pin.RemoteKey == "" || pin.ModTime.IsZero() || pin.ETag == "" {
			return registry, false, types.ErrInvalidArgument
		}
		arn, err := admin.ParseARN(pin.ARN)
		if err != nil || arn.Type != admin.ILMService {
			return registry, false, types.ErrInvalidArgument
		}
		raw, _ := json.Marshal(pin)
		digest := sha256.Sum256(raw)
		if identity != hex.EncodeToString(digest[:]) {
			return registry, false, types.ErrInvalidArgument
		}
	}
	return registry, true, nil
}

func SaveLifecycleTargetRegistry(ctx context.Context, obj types.ObjectLayer, bucket string, registry LifecycleTargetRegistry) error {
	if len(registry.Jobs) > LifecycleTargetRegistryMaxJobs {
		return types.ErrInvalidArgument
	}
	data, err := json.Marshal(registry)
	if err != nil {
		return err
	}
	if len(data) > LifecycleTargetRegistryMaxSize {
		return types.ErrInvalidArgument
	}
	return types.SaveConfig(ctx, obj, LifecycleRegistryKey(bucket), data)
}

// FreshBucketTargets implements the exported API.
func (s *Sys) FreshBucketTargets(ctx context.Context, obj types.ObjectLayer, bucket string) (BucketMetadata, *admin.BucketTargets, error) {
	meta, err := s.loadBucketMetadata(ctx, obj, bucket)
	if err != nil {
		return meta, nil, err
	}
	targets, err := ParseBucketTargetConfig(s.deps.KMS, bucket, meta.BucketTargetsConfigJSON, meta.BucketTargetsConfigMetaJSON)
	if err != nil {
		return meta, nil, err
	}
	if targets == nil {
		targets = &admin.BucketTargets{}
	}
	seen := make(map[string]bool)
	for i, target := range targets.Targets {
		arn, err := admin.ParseARN(target.Arn)
		if err != nil || !target.Type.IsValid() || arn.Type != target.Type || arn.Bucket != target.TargetBucket || target.Credentials == nil || seen[target.Arn] {
			return meta, nil, types.ErrInvalidArgument
		}
		seen[target.Arn] = true
		target.SourceBucket = bucket
		targets.Targets[i] = CloneBucketTarget(target)
	}
	return meta, targets, nil
}

func (s *Sys) PinLifecycleTarget(ctx context.Context, obj types.ObjectLayer, bucket string, oi types.ObjectInfo, ref *types.TransitionedObject) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if !ref.Validate() || oi.Name == "" || oi.Bucket != bucket || oi.ModTime.IsZero() || oi.ETag == "" {
		return types.ErrInvalidArgument
	}
	_, targets, err := s.FreshBucketTargets(ctx, obj, bucket)
	if err != nil {
		return err
	}
	found := false
	for _, target := range targets.Targets {
		if target.Arn == ref.ARN && target.Type == admin.ILMService {
			found = true
		}
	}
	if !found {
		return types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	registry, _, err := ReadLifecycleTargetRegistry(ctx, obj, bucket, targets)
	if err != nil {
		return err
	}
	pin := LifecycleTargetPin{SourceKey: oi.Name, SourceVersionID: oi.VersionID, ModTime: oi.ModTime, ETag: oi.ETag, ARN: ref.ARN, RemoteKey: ref.Key}
	identity, err := json.Marshal(pin)
	if err != nil {
		return err
	}
	digest := sha256.Sum256(identity)
	identityKey := hex.EncodeToString(digest[:])
	registry.Jobs[identityKey] = pin
	data, err := json.Marshal(registry)
	if err != nil {
		return err
	}
	if len(registry.Jobs) >= LifecycleTargetRegistryMaxJobs*3/4 || len(data) >= LifecycleTargetRegistryMaxSize*3/4 {
		if err := ReclaimLifecycleTargetPins(ctx, obj, bucket, &registry, oi.Name, identityKey); err != nil {
			return err
		}
	}
	return SaveLifecycleTargetRegistry(ctx, obj, bucket, registry)
}

// Caller owns target lock and its current source object's write lock. Read
// that key without recursively taking its object lock, including other versions
// of the same key. Other keys use normal read locks and fresh exact versions.
func ReclaimLifecycleTargetPins(ctx context.Context, obj types.ObjectLayer, bucket string, registry *LifecycleTargetRegistry, lockedKey, keepIdentity string) error {
	processed := 0
	for identity, pin := range registry.Jobs {
		if processed >= 1000 {
			break
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 2*time.Second {
			break
		}
		if identity == keepIdentity {
			continue
		}
		processed++
		version := pin.SourceVersionID
		if version == "" {
			version = types.NullVersionID
		}
		oi, err := obj.GetObjectInfo(ctx, bucket, pin.SourceKey, types.ObjectOptions{VersionID: version, NoLock: pin.SourceKey == lockedKey})
		if err != nil {
			if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
				delete(registry.Jobs, identity)
				continue
			}
			return err // retain unknown identities, never erase evidence on I/O failure
		}
		if !oi.ModTime.Equal(pin.ModTime) || oi.ETag != pin.ETag {
			delete(registry.Jobs, identity)
			continue
		}
		if oi.TransitionStatus != "" || oi.TransitionedObject != nil || oi.UserDefined[types.TransitionReferenceKey] != "" {
			continue
		}
		delete(registry.Jobs, identity)
	}
	return nil
}

// Matching jobs retain the physical destination. Missing/replaced source
// identities can be reclaimed under the same target lock that gates prepare.
func LifecycleTargetReferenced(ctx context.Context, obj types.ObjectLayer, bucket, arn string, registry *LifecycleTargetRegistry) (bool, error) {
	for _, legacy := range registry.LegacyARNs {
		if legacy == arn {
			return true, nil
		}
	}
	referenced := false
	for identity, pin := range registry.Jobs {
		if pin.ARN != arn {
			continue
		}
		version := pin.SourceVersionID
		if version == "" {
			version = types.NullVersionID
		}
		oi, err := obj.GetObjectInfo(ctx, bucket, pin.SourceKey, types.ObjectOptions{VersionID: version})
		if err != nil {
			if types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err) {
				delete(registry.Jobs, identity)
				continue
			}
			return false, err
		}
		if !oi.ModTime.Equal(pin.ModTime) || oi.ETag != pin.ETag {
			delete(registry.Jobs, identity)
			continue
		}
		if oi.TransitionStatus == lifecycle.TransitionPending || oi.TransitionStatus == lifecycle.TransitionComplete {
			referenced = true
			continue
		}
		if oi.TransitionStatus != "" {
			return false, types.ErrInvalidArgument
		}
		delete(registry.Jobs, identity)
	}
	return referenced, nil
}

func LifecycleTargetMutationContext(ctx context.Context, obj types.ObjectLayer, bucket string) (context.Context, func(), error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	lock := LifecycleTargetLock(obj, bucket)
	locked, err := lock.GetLock(ctx, storagelock.NewDynamicTimeout(10*time.Second, time.Second))
	if err != nil {
		cancel()
		return ctx, func() {}, err
	}
	return locked, func() { lock.Unlock(); cancel() }, nil
}

func LifecycleTargetLock(objAPI types.ObjectLayer, bucket string) storagelock.RWLocker {
	return objAPI.NewNSLock(types.OpenStorMetaBucket, types.PathJoin(BucketConfigPrefix, bucket, ".targets.lock"))
}
