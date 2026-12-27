/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"fmt"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"net/http"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
)

func (rt *App) newBucketSys() (*bucketpkg.Sys, error) {
	sys, err := bucketpkg.NewSys(rt.ctx, bucketpkg.Deps{
		ObjectLayerFunc:     rt.newObjectLayerFn,
		Context:             rt.ctx,
		Logger:              rt.logger,
		KMS:                 rt.kms,
		IsErasure:           rt.isErasure,
		IsDistErasure:       rt.isDistErasure,
		DefaultStorageClass: globalOpenStorDefaultStorageClass,
		ServerRegion:        rt.serverRegion,
		LocalPort:           rt.openStorPort,
		ReplicationWorkers:  rt.apiConfig.GetReplicationWorkers(),
		BandwidthMonitor:    rt.bucketMonitor,
		OperationTimeout:    rt.operationTimeout,
		NotifyLoadBucketMetadata: func(ctx context.Context, b string) {
			if rt.notify != nil {
				rt.notify.LoadBucketMetadata(ctx, b)
			}
		},
		SendEvent: func(ctx context.Context, eventName event.Name, b string, obj types.ObjectInfo, host string) {
			rt.sendEvent(notifypkg.EventArgs{EventName: eventName, BucketName: b, Object: obj, Host: host})
		},
		EmitRestoreEvent: func(ctx context.Context, b string, obj types.ObjectInfo) {
			var args notifypkg.EventArgs
			if v, ok := bucketpkg.RestoreEventFromContext(ctx); ok {
				if parsed, ok := v.(notifypkg.EventArgs); ok {
					args = parsed
				}
			}
			if args.ReqParams == nil && args.Host == "" {
				args = notifypkg.EventArgs{ReqParams: map[string]string{"region": rt.serverRegion}, Host: "Internal: [RESTORE]"}
			}
			args.EventName, args.BucketName, args.Object = event.ObjectRestorePostCompleted, b, obj
			rt.sendEvent(args)
		},
		ApplyExpiry:   rt.applyExpiryRule,
		ExecuteExpiry: rt.executeExpiry,
		NewGetObjectReader: func(rs *types.HTTPRangeSpec, oi types.ObjectInfo, opts types.ObjectOptions, cleanUpFns ...func()) (types.ObjReaderFn, int64, int64, error) {
			return rt.protocolHandler().NewGetObjectReader(rs, oi, opts, cleanUpFns...)
		},
		LifecycleTransitionSupported: func(object types.ObjectLayer) bool {
			backend, ok := object.(*xl.ErasureServerPools)
			return ok && backend.SinglePool() && !rt.isDistErasure
		},
		UpdateReplicationMetadata: func(ctx context.Context, api types.ObjectLayer, b, object string, objInfo types.ObjectInfo, isObjectReplication bool) error {
			switch z := api.(type) {
			case *xl.ErasureServerPools:
				poolIdx, err := z.GetPoolIdx(ctx, b, object, objInfo.Size)
				if err != nil {
					return err
				}
				fi := types.FileInfo{VersionID: objInfo.VersionID, Metadata: make(map[string]string, 2)}
				if status, ok := objInfo.UserDefined[xhttp.AmzBucketReplicationStatus]; ok {
					fi.Metadata[xhttp.AmzBucketReplicationStatus] = status
				}
				if objInfo.UserTags != "" {
					fi.Metadata[xhttp.AmzObjectTagging] = objInfo.UserTags
				}
				return z.UpdateObjectMetaInPoolSet(ctx, poolIdx, b, object, fi)
			case *fs.FSObjects:
				metadata := map[string]string{}
				if status, ok := objInfo.UserDefined[xhttp.AmzBucketReplicationStatus]; ok {
					metadata[xhttp.AmzBucketReplicationStatus] = status
				}
				if objInfo.UserTags != "" {
					metadata[xhttp.AmzObjectTagging] = objInfo.UserTags
				}
				_, err := z.PutObjectMetadata(ctx, b, object, types.ObjectOptions{
					VersionID:   objInfo.VersionID,
					UserDefined: metadata,
					NoLock:      true,
				})
				return err
			default:
				return fmt.Errorf("replication metadata update is unsupported for object layer %T", api)
			}
		},
		LoadDataUsage: func(ctx context.Context, api types.ObjectLayer) (madmin.DataUsageInfo, error) {
			return rt.cmdXLRuntime().LoadDataUsageFromBackend(ctx, api)
		},
		NewRemoteTargetHTTPTransport: func() http.RoundTripper { return rt.NewRemoteTargetHTTPTransport() },
		IsLocalHost:                  rt.isLocalHost,
		TotalNodes: func() int {
			peers, _ := rt.endpointServerPoolsPeers(rt.endpoints)
			if len(peers) == 0 {
				return 1
			}
			return len(peers)
		},
		BucketConfigSupported:              rt.caps.BucketConfigSupported,
		BucketMetadataTransactionSupported: func(types.ObjectLayer) bool { return rt.caps.BucketMetadataTransaction() },
		BucketMetadataErasureBackend:       func(types.ObjectLayer) bool { return rt.caps.BucketMetadataErasureBackend() },
	})
	if err != nil {
		return nil, err
	}
	return sys, nil
}
