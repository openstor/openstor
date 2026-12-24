/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"context"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"net/http"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
)

func newBucketSys() *bucketpkg.Sys {
	sys, err := bucketpkg.NewSys(GlobalContext, bucketpkg.Deps{
		ObjectLayerFunc:     newObjectLayerFn,
		Context:             GlobalContext,
		Logger:              globalLogger,
		KMS:                 GlobalKMS,
		IsErasure:           globalIsErasure,
		IsDistErasure:       globalIsDistErasure,
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
		ServerRegion:        globalServerRegion,
		LocalPort:           globalOpenStorPort,
		ReplicationWorkers:  globalAPIConfig.getReplicationWorkers(),
		BandwidthMonitor:    globalBucketMonitor,
		OperationTimeout:    globalOperationTimeout,
		NotifyLoadBucketMetadata: func(ctx context.Context, b string) {
			if serverState.notify != nil {
				serverState.notify.LoadBucketMetadata(ctx, b)
			}
		},
		SendEvent: func(ctx context.Context, eventName event.Name, b string, obj types.ObjectInfo, host string) {
			sendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: b, Object: obj, Host: host})
		},
		EmitRestoreEvent: func(ctx context.Context, b string, obj types.ObjectInfo) {
			var args notifypkg.EventArgs
			if v, ok := bucketpkg.RestoreEventFromContext(ctx); ok {
				if parsed, ok := v.(notifypkg.EventArgs); ok {
					args = parsed
				}
			}
			if args.ReqParams == nil && args.Host == "" {
				args = notifypkg.EventArgs{ReqParams: map[string]string{"region": globalServerRegion}, Host: "Internal: [RESTORE]"}
			}
			args.EventName, args.BucketName, args.Object = event.ObjectRestorePostCompleted, b, obj
			sendEvent(args)
		},
		ApplyExpiry:        applyExpiryRule,
		ExecuteExpiry:      executeExpiry,
		NewGetObjectReader: NewGetObjectReader,
		LifecycleTransitionSupported: func(object types.ObjectLayer) bool {
			backend, ok := object.(*xl.ErasureServerPools)
			return ok && backend.SinglePool() && !globalIsDistErasure
		},
		UpdateReplicationMetadata: func(ctx context.Context, api types.ObjectLayer, b, object string, objInfo types.ObjectInfo, isObjectReplication bool) error {
			z, ok := api.(*xl.ErasureServerPools)
			if !ok {
				return nil
			}
			poolIdx, err := z.GetPoolIdx(ctx, b, object, objInfo.Size)
			if err != nil {
				return err
			}
			fi := types.FileInfo{}
			fi.VersionID = objInfo.VersionID
			fi.Metadata = make(map[string]string, len(objInfo.UserDefined))
			for k, v := range objInfo.UserDefined {
				fi.Metadata[k] = v
			}
			return z.UpdateObjectMetaInPoolSet(ctx, poolIdx, b, object, fi)
		},
		LoadDataUsage: func(ctx context.Context, api types.ObjectLayer) (madmin.DataUsageInfo, error) {
			return cmdXLRuntime().LoadDataUsageFromBackend(ctx, api)
		},
		NewRemoteTargetHTTPTransport: func() http.RoundTripper { return NewRemoteTargetHTTPTransport() },
		IsLocalHost:                  isLocalHost,
		TotalNodes: func() int {
			peers, _ := endpointServerPoolsPeers(globalEndpoints)
			if len(peers) == 0 {
				return 1
			}
			return len(peers)
		},
		BucketConfigSupported:              bucketConfigSupported,
		BucketMetadataTransactionSupported: bucketMetadataTransactionSupported,
		BucketMetadataErasureBackend:       bucketMetadataErasureBackend,
	})
	if err != nil {
		globalLogger.FatalIf(err, "Unable to initialize bucket subsystem")
	}
	return sys
}
