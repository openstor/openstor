/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"context"
	"fmt"
	"net/http"

	"github.com/openstor/openstor/internal/iam"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/bandwidth"
	bucketBandwidth "github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/madmin"
)

var errUnsupportedSignal = fmt.Errorf("unsupported signal: only restart and stop signals are supported")

func cmdPeerHooks() xl.PeerHooks {
	return xl.PeerHooks{
		LocalLockServer: func() *storagelock.LocalLocker { return globalLockServer },
		DeletePolicy: func(policyName string) error {
			return serverState.iam.DeletePolicy(policyName)
		},
		LoadPolicy: func(ctx context.Context, objAPI types.ObjectLayer, policyName string) error {
			return serverState.iam.LoadPolicy(objAPI, policyName)
		},
		LoadPolicyMapping: func(ctx context.Context, objAPI types.ObjectLayer, userOrGroup string, isGroup bool) error {
			return serverState.iam.LoadPolicyMapping(objAPI, userOrGroup, isGroup)
		},
		DeleteServiceAccount: func(ctx context.Context, accessKey string) error {
			return serverState.iam.DeleteServiceAccount(ctx, accessKey)
		},
		LoadServiceAccount: func(accessKey string) error {
			return serverState.iam.LoadServiceAccount(accessKey)
		},
		DeleteUser: func(accessKey string) error {
			return serverState.iam.DeleteUser(accessKey)
		},
		LoadUser: func(ctx context.Context, objAPI types.ObjectLayer, accessKey string, temp bool) error {
			userType := iam.RegularUser
			if temp {
				userType = iam.STSUser
			}
			return serverState.iam.LoadUser(objAPI, accessKey, userType)
		},
		LoadGroup: func(ctx context.Context, objAPI types.ObjectLayer, group string) error {
			return serverState.iam.LoadGroup(objAPI, group)
		},
		StartProfiling: func(profiles []string) error {
			globalProfilerMu.Lock()
			defer globalProfilerMu.Unlock()
			if globalProfiler == nil {
				globalProfiler = make(map[string]openstorProfiler, 10)
			}
			for k, v := range globalProfiler {
				for _, p := range profiles {
					if p == k {
						v.Stop()
						delete(globalProfiler, k)
					}
				}
			}
			for _, profiler := range profiles {
				prof, err := startProfiler(profiler)
				if err != nil {
					return err
				}
				globalProfiler[profiler] = prof
			}
			return nil
		},
		DownloadProfileData: func() (map[string][]byte, error) { return getProfileData() },
		LocalServerProperty: func(r *http.Request) madmin.ServerProperties {
			return getLocalServerProperty(globalEndpoints, r)
		},
		LocalDrives: func(ctx context.Context, parallel bool, r *http.Request) madmin.ServerDrivesInfo {
			return getLocalDrives(ctx, parallel, globalEndpoints, r)
		},
		CPUInfo:         func(ctx context.Context, r *http.Request) madmin.ServerCPUInfo { return getLocalCPUInfo(ctx, r) },
		DiskHwInfo:      func(ctx context.Context, r *http.Request) madmin.ServerDiskHwInfo { return getLocalDiskHwInfo(ctx, r) },
		OsInfo:          func(ctx context.Context, r *http.Request) madmin.ServerOsInfo { return getLocalOsInfo(ctx, r) },
		ProcInfo:        func(ctx context.Context, r *http.Request) madmin.ServerProcInfo { return getLocalProcInfo(ctx, r) },
		MemInfo:         func(ctx context.Context, r *http.Request) madmin.ServerMemInfo { return getLocalMemInfo(ctx, r) },
		DispatchNetInfo: func(ctx context.Context) madmin.ServerNetHealthInfo { return globalNotificationSys.NetInfo(ctx) },
		DeleteBucketMetadata: func(bucketName string) {
			globalReplicationStats.Delete(bucketName)
			globalBucketMetadataSys.Remove(bucketName)
			if localMetacacheMgr != nil {
				localMetacacheMgr.DeleteBucketCache(bucketName)
			}
		},
		GetBucketStats: func(bucketName string) xl.BucketStats {
			return xl.BucketStats{ReplicationStats: toXLReplicationStats(globalReplicationStats.Get(bucketName))}
		},
		LoadBucketMetadata: func(ctx context.Context, objAPI types.ObjectLayer, bucketName string) error {
			meta, err := globalBucketMetadataSys.LoadConfig(ctx, objAPI, bucketName)
			if err != nil {
				return err
			}
			if meta.GetNotificationConfig() != nil {
				globalNotificationSys.AddRulesMap(bucketName, meta.GetNotificationConfig().ToRulesMap())
			}
			if meta.GetBucketTargetsConfig() != nil {
				globalBucketTargetSys.UpdateAllTargets(bucketName, meta.GetBucketTargetsConfig())
			}
			return nil
		},
		AddNotificationRules: func(bucketName string, rulesMap event.RulesMap) {
			globalNotificationSys.AddRulesMap(bucketName, rulesMap)
		},
		SignalService: func(ctx context.Context, objAPI types.ObjectLayer, si int) error {
			signal := serviceSignal(si)
			switch signal {
			case serviceRestart:
				globalServiceSignalCh <- signal
			case serviceStop:
				globalServiceSignalCh <- signal
			case serviceReloadDynamic:
				if objAPI == nil {
					return types.ErrServerNotInitialized
				}
				srvCfg, err := getValidConfig(objAPI)
				if err != nil {
					return err
				}
				if err = applyDynamicConfig(ctx, objAPI, srvCfg); err != nil {
					return err
				}
			default:
				return errUnsupportedSignal
			}
			return nil
		},
		SubscribeHTTPListen: func(ch chan interface{}, doneCh <-chan struct{}, match func(interface{}) bool) {
			globalHTTPListen.Subscribe(ch, doneCh, match)
		},
		SubscribeTrace: func(ch chan interface{}, doneCh <-chan struct{}, opts madmin.ServiceTraceOpts) {
			globalTrace.Subscribe(ch, doneCh, func(entry interface{}) bool {
				return mustTrace(entry, opts)
			})
		},
		SubscribeConsoleLog: func(ch chan interface{}, doneCh <-chan struct{}) {
			globalConsoleSys.Subscribe(ch, doneCh, "", 0, string(logger.All), nil)
		},
		BackgroundHealStatus: cmdGetBackgroundHealStatus,
		BandwidthReport: func(selectBuckets bucketBandwidth.SelectionFunction) *bandwidth.Report {
			return globalBucketMonitor.GetReport(selectBuckets)
		},
		PeerMetrics: func(ctx context.Context) <-chan xl.Metric {
			return ReportMetrics(ctx, GetGeneratorsForPeer)
		},
	}
}
