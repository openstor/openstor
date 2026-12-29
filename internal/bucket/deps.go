/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package bucket

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/kms"
)

type Deps struct {
	ObjectLayer         types.ObjectLayer
	ObjectLayerFunc     func() types.ObjectLayer
	Context             context.Context
	Logger              *logger.Runtime
	KMS                 kms.KMS
	IsErasure           bool
	IsDistErasure       bool
	DefaultStorageClass string
	ServerRegion        string
	LocalPort           string
	ReplicationWorkers  int
	BandwidthMonitor    *bandwidth.Monitor
	OperationTimeout    *lock.DynamicTimeout

	NotifyLoadBucketMetadata           func(ctx context.Context, bucket string)
	SendEvent                          func(ctx context.Context, eventName event.Name, bucket string, obj types.ObjectInfo, host string)
	EmitRestoreEvent                   func(ctx context.Context, bucket string, obj types.ObjectInfo)
	ApplyExpiry                        func(ctx context.Context, objLayer types.ObjectLayer, obj types.ObjectInfo, restoredObject, applyOnVersion bool) bool
	ExecuteExpiry                      func(ctx context.Context, objLayer types.ObjectLayer, queued types.ObjectInfo, restoredObject, applyOnVersion bool, expected *types.ObjectInfo) (bool, error)
	NewGetObjectReader                 func(*types.HTTPRangeSpec, types.ObjectInfo, types.ObjectOptions, ...func()) (types.ObjReaderFn, int64, int64, error)
	LifecycleTransitionSupported       func(types.ObjectLayer) bool
	UpdateReplicationMetadata          func(ctx context.Context, api types.ObjectLayer, bucket, object string, oi types.ObjectInfo, isObjectReplication bool) error
	LoadDataUsage                      func(ctx context.Context, api types.ObjectLayer) (admin.DataUsageInfo, error)
	NewRemoteTargetHTTPTransport       func() http.RoundTripper
	IsLocalHost                        func(host, port, localPort string) (bool, error)
	TotalNodes                         func() int
	BucketConfigSupported              func(file string) bool
	BucketMetadataTransactionSupported func(types.ObjectLayer) bool
	BucketMetadataErasureBackend       func(types.ObjectLayer) bool
}

func (d *Deps) context() context.Context {
	if d != nil && d.Context != nil {
		return d.Context
	}
	return context.Background()
}

func (d *Deps) logger() *logger.Runtime {
	if d == nil {
		return nil
	}
	return d.Logger
}

func (d *Deps) objectLayer() types.ObjectLayer {
	if d == nil {
		return nil
	}
	if d.ObjectLayer != nil {
		return d.ObjectLayer
	}
	if d.ObjectLayerFunc != nil {
		return d.ObjectLayerFunc()
	}
	return nil
}

type Sys struct {
	deps Deps

	Metadata             *BucketMetadataSys
	Policy               *PolicySys
	Versioning           *BucketVersioningSys
	ObjectLock           *BucketObjectLockSys
	SSEConfig            *BucketSSEConfigSys
	Quota                *BucketQuotaSys
	Targets              *BucketTargetSys
	Lifecycle            *LifecycleSys
	Replication          *ReplicationPool
	ReplicationStats     *ReplicationStats
	Expiry               *ExpiryState
	Transition           *TransitionState
	TransitionConcurrent int

	replicationLocks replicationSerializationState
}

func NewSys(ctx context.Context, deps Deps) (*Sys, error) {
	if ctx == nil {
		return nil, fmt.Errorf("bucket: nil context")
	}
	if deps.Logger == nil {
		return nil, fmt.Errorf("bucket: nil logger")
	}
	if deps.Context == nil {
		deps.Context = ctx
	}
	if deps.OperationTimeout == nil {
		deps.OperationTimeout = lock.NewDynamicTimeout(10*time.Minute, 5*time.Minute)
	}
	if deps.ReplicationWorkers <= 0 {
		deps.ReplicationWorkers = runtime.GOMAXPROCS(0)
	}
	s := &Sys{deps: deps}
	s.Metadata = &BucketMetadataSys{metadataMap: make(map[string]BucketMetadata), owner: s}
	s.Policy = &PolicySys{owner: s}
	s.Versioning = &BucketVersioningSys{owner: s}
	s.ObjectLock = &BucketObjectLockSys{owner: s}
	s.SSEConfig = &BucketSSEConfigSys{owner: s}
	s.Quota = &BucketQuotaSys{owner: s}
	s.Targets = &BucketTargetSys{owner: s, arnRemotesMap: make(map[string]*TargetClient), targetsMap: make(map[string][]admin.BucketTarget), bucketRemotes: make(map[string]map[string]*TargetClient)}
	s.Lifecycle = &LifecycleSys{owner: s}
	s.ReplicationStats = newReplicationStats(deps)
	s.Expiry = newExpiryState(s)
	s.Transition = newTransitionState(s)
	if runtime.GOMAXPROCS(0)/2 == 0 {
		s.TransitionConcurrent = 1
	} else {
		s.TransitionConcurrent = runtime.GOMAXPROCS(0) / 2
	}
	return s, nil
}

func (s *Sys) Deps() *Deps                    { return &s.deps }
func (s *Sys) Context() context.Context       { return s.deps.context() }
func (s *Sys) Logger() *logger.Runtime        { return s.deps.Logger }
func (s *Sys) ObjectLayer() types.ObjectLayer { return s.deps.objectLayer() }

func newMetadataLockTimeout() *lock.DynamicTimeout {
	return lock.NewDynamicTimeout(10*time.Second, time.Second)
}

func (s *Sys) lifecycleTransitionSupported(object types.ObjectLayer) bool {
	if s != nil && s.deps.LifecycleTransitionSupported != nil {
		return s.deps.LifecycleTransitionSupported(object)
	}
	return false
}
