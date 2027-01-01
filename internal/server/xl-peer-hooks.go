/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"fmt"
	"net/http"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	bucketBandwidth "github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/event"
)

var errUnsupportedSignal = fmt.Errorf("unsupported signal: only restart and stop signals are supported")

func (rt *App) cmdPeerHooks() xl.PeerHooks {
	return xl.PeerHooks{
		LocalLockServer: func() *storagelock.LocalLocker { return rt.lockServer },
		DeletePolicy: func(policyName string) error {
			return rt.iam.DeletePolicy(policyName)
		},
		LoadPolicy: func(ctx context.Context, objAPI types.ObjectLayer, policyName string) error {
			return rt.iam.LoadPolicy(objAPI, policyName)
		},
		LoadPolicyMapping: func(ctx context.Context, objAPI types.ObjectLayer, userOrGroup string, isGroup bool) error {
			return rt.iam.LoadPolicyMapping(objAPI, userOrGroup, isGroup)
		},
		DeleteServiceAccount: func(ctx context.Context, accessKey string) error {
			return rt.iam.DeleteServiceAccount(ctx, accessKey)
		},
		InvalidateTemp: func(ctx context.Context, accessKey, generation string, revision uint64) error {
			return rt.iam.InvalidateTemp(ctx, accessKey, generation, revision)
		},
		InvalidateParent: func(ctx context.Context, parentKind, parentUser, providerID, parentEpoch string, revision uint64) error {
			return rt.iam.InvalidateParent(ctx, parentKind, parentUser, providerID, parentEpoch, revision)
		},
		LoadServiceAccount: func(accessKey string) error {
			return rt.iam.LoadServiceAccount(accessKey)
		},
		DeleteUser: func(accessKey string) error {
			return rt.iam.DeleteUser(accessKey)
		},
		LoadUser: func(ctx context.Context, objAPI types.ObjectLayer, accessKey string, temp bool) error {
			userType := iam.RegularUser
			if temp {
				userType = iam.STSUser
			}
			return rt.iam.LoadUser(objAPI, accessKey, userType)
		},
		LoadGroup: func(ctx context.Context, objAPI types.ObjectLayer, group string) error {
			return rt.iam.LoadGroup(objAPI, group)
		},
		StartProfiling: func(profiles []string) error {
			rt.profilerMu.Lock()
			defer rt.profilerMu.Unlock()
			if rt.profiler == nil {
				rt.profiler = make(map[string]s3api.OpenStorProfiler, 10)
			}
			for k, v := range rt.profiler {
				for _, p := range profiles {
					if p == k {
						v.Stop()
						delete(rt.profiler, k)
					}
				}
			}
			for _, profiler := range profiles {
				prof, err := rt.startProfiler(profiler)
				if err != nil {
					return err
				}
				rt.profiler[profiler] = prof
			}
			return nil
		},
		DownloadProfileData: func() (map[string][]byte, error) { return rt.getProfileData() },
		LocalServerProperty: func(r *http.Request) admin.ServerProperties {
			return rt.admin.GetLocalServerProperty(rt.endpoints, r)
		},
		LocalDrives: func(ctx context.Context, parallel bool, r *http.Request) health.ServerDrivesInfo {
			return rt.admin.GetLocalDrives(ctx, parallel, rt.endpoints, r)
		},
		CPUInfo: func(ctx context.Context, r *http.Request) health.ServerCPUInfo {
			return rt.admin.GetLocalCPUInfo(ctx, r)
		},
		DiskHwInfo: func(ctx context.Context, r *http.Request) health.ServerDiskHwInfo {
			return rt.admin.GetLocalDiskHwInfo(ctx, r)
		},
		OsInfo: func(ctx context.Context, r *http.Request) health.ServerOsInfo { return rt.admin.GetLocalOsInfo(ctx, r) },
		ProcInfo: func(ctx context.Context, r *http.Request) health.ServerProcInfo {
			return rt.admin.GetLocalProcInfo(ctx, r)
		},
		MemInfo: func(ctx context.Context, r *http.Request) health.ServerMemInfo {
			return rt.admin.GetLocalMemInfo(ctx, r)
		},
		DispatchNetInfo: func(ctx context.Context) health.ServerNetHealthInfo { return rt.notify.NetInfo(ctx) },
		DeleteBucketMetadata: func(bucketName string) {
			rt.replicationStats.Delete(bucketName)
			rt.bucketMetadataSys.Remove(bucketName)
			if rt.metacacheMgr != nil {
				rt.metacacheMgr.DeleteBucketCache(bucketName)
			}
		},
		GetBucketStats: func(bucketName string) xl.BucketStats {
			return xl.BucketStats{ReplicationStats: toXLReplicationStats(rt.replicationStats.Get(bucketName))}
		},
		LoadBucketMetadata: func(ctx context.Context, objAPI types.ObjectLayer, bucketName string) error {
			meta, err := rt.bucketMetadataSys.LoadConfig(ctx, objAPI, bucketName)
			if err != nil {
				return err
			}
			if meta.GetNotificationConfig() != nil {
				rt.notify.AddRulesMap(bucketName, meta.GetNotificationConfig().ToRulesMap())
			}
			if meta.GetBucketTargetsConfig() != nil {
				rt.bucketTargetSys.UpdateAllTargets(bucketName, meta.GetBucketTargetsConfig())
			}
			return nil
		},
		AddNotificationRules: func(bucketName string, rulesMap event.RulesMap) {
			rt.notify.AddRulesMap(bucketName, rulesMap)
		},
		SignalService: func(ctx context.Context, objAPI types.ObjectLayer, si int) error {
			signal := serviceSignal(si)
			switch signal {
			case serviceRestart:
				rt.serviceSignalCh <- signal
			case serviceStop:
				rt.serviceSignalCh <- signal
			case serviceReloadDynamic:
				if objAPI == nil {
					return types.ErrServerNotInitialized
				}
				srvCfg, err := rt.getValidConfig(objAPI)
				if err != nil {
					return err
				}
				if err = rt.applyDynamicConfig(ctx, objAPI, srvCfg); err != nil {
					return err
				}
			default:
				return errUnsupportedSignal
			}
			return nil
		},
		SubscribeHTTPListen: func(ch chan interface{}, doneCh <-chan struct{}, match func(interface{}) bool) {
			rt.httpListen.Subscribe(ch, doneCh, match)
		},
		SubscribeTrace: func(ch chan interface{}, doneCh <-chan struct{}, opts admin.ServiceTraceOpts) {
			rt.trace.Subscribe(ch, doneCh, func(entry interface{}) bool {
				return rt.mustTrace(entry, opts)
			})
		},
		SubscribeConsoleLog: func(ch chan interface{}, doneCh <-chan struct{}) {
			rt.consoleSys.Subscribe(ch, doneCh, "", 0, string(logger.All), nil)
		},
		BackgroundHealStatus: rt.cmdGetBackgroundHealStatus,
		BandwidthReport: func(selectBuckets bucketBandwidth.SelectionFunction) *admin.BandwidthReport {
			return rt.bucketMonitor.GetReport(selectBuckets)
		},
		PeerMetrics: func(ctx context.Context) <-chan types.Metric {
			return rt.admin.ReportMetrics(ctx, rt.admin.GetGeneratorsForPeer)
		},
	}
}
