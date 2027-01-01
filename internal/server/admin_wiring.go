/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"io"
	"net/http"
	"time"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/adminapi"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/logger"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/dsync"
	"github.com/openstor/openstor/pkg/event"
)

// ---- s3api.Notifier ----

func (rt *App) TargetList() *event.TargetList {
	if rt.notify == nil {
		return nil
	}
	return rt.notify.TargetList()
}

func (rt *App) AddRulesMap(bucket string, rules event.RulesMap) {
	if rt.notify != nil {
		rt.notify.AddRulesMap(bucket, rules)
	}
}

func (rt *App) SendEvent(args notifypkg.EventArgs) {
	rt.sendEvent(args)
}

func (rt *App) LoadBucketMetadata(ctx context.Context, bucket string) {
	if rt.notify != nil {
		rt.notify.LoadBucketMetadata(ctx, bucket)
	}
}

func (rt *App) DeleteBucketMetadata(ctx context.Context, bucket string) {
	if rt.notify != nil {
		rt.notify.DeleteBucketMetadata(ctx, bucket)
	}
}

func (rt *App) GetClusterBucketStats(ctx context.Context, bucket string) []s3api.ClusterBucketStats {
	if rt.notify == nil {
		return nil
	}
	stats := rt.notify.GetClusterBucketStats(ctx, bucket)
	out := make([]s3api.ClusterBucketStats, len(stats))
	for i, st := range stats {
		out[i].ReplicationStats = s3api.BucketReplicationStats{
			PendingSize:    st.ReplicationStats.PendingSize,
			ReplicatedSize: st.ReplicationStats.ReplicatedSize,
			ReplicaSize:    st.ReplicationStats.ReplicaSize,
			FailedSize:     st.ReplicationStats.FailedSize,
			PendingCount:   st.ReplicationStats.PendingCount,
			FailedCount:    st.ReplicationStats.FailedCount,
		}
	}
	return out
}

func (rt *App) LoadUser(accessKey string, temp bool) []error {
	if rt.notify == nil {
		return nil
	}
	nerrs := rt.notify.LoadUser(accessKey, temp)
	out := make([]error, len(nerrs))
	for i, nerr := range nerrs {
		out[i] = nerr.Err
	}
	return out
}

// ---- adminapi.ConfigBackend ----

func (rt *App) Read(ctx context.Context, objAPI types.ObjectLayer) (config.Config, error) {
	return rt.readServerConfig(ctx, objAPI)
}

func (rt *App) Save(ctx context.Context, objAPI types.ObjectLayer, cfg config.Config) error {
	return rt.saveServerConfig(ctx, objAPI, cfg)
}

func (rt *App) Validate(cfg config.Config, setDriveCounts []int) error {
	return rt.validateConfig(cfg, setDriveCounts)
}

func (rt *App) Default() config.Config {
	return newServerConfig()
}

func (rt *App) ApplyDynamic(ctx context.Context, objAPI types.ObjectLayer, cfg config.Config) error {
	return rt.applyDynamicConfig(ctx, objAPI, cfg)
}

func (rt *App) Help(subSys, key string, envOnly bool) (adminapi.Help, error) {
	h, err := GetHelp(subSys, key, envOnly)
	if err != nil {
		return adminapi.Help{}, err
	}
	return adminapi.Help{
		SubSys:          h.SubSys,
		Description:     h.Description,
		MultipleTargets: h.MultipleTargets,
		KeysHelp:        h.KeysHelp,
	}, nil
}

func (rt *App) Valid(objAPI types.ObjectLayer) (config.Config, error) {
	return rt.getValidConfig(objAPI)
}

func (rt *App) Current() config.Config {
	rt.serverConfigMu.RLock()
	defer rt.serverConfigMu.RUnlock()
	return rt.serverConfig
}

// ListHistory implements the exported API.
func (rt *App) ListHistory(ctx context.Context, objAPI types.ObjectLayer, withData bool, count int) ([]admin.ConfigHistoryEntry, error) {
	return rt.listServerConfigHistory(ctx, objAPI, withData, count)
}

func (rt *App) DeleteHistory(ctx context.Context, objAPI types.ObjectLayer, id string) error {
	return rt.delServerConfigHistory(ctx, objAPI, id)
}

func (rt *App) ReadHistory(ctx context.Context, objAPI types.ObjectLayer, id string) ([]byte, error) {
	return rt.readServerConfigHistory(ctx, objAPI, id)
}

func (rt *App) SaveHistory(ctx context.Context, objAPI types.ObjectLayer, kv []byte) error {
	return rt.saveServerConfigHistory(ctx, objAPI, kv)
}

func (rt *App) Encrypted() bool {
	return rt.configEncrypted
}

func (rt *App) MarkEncrypted(ctx context.Context, objAPI types.ObjectLayer) {
	_ = types.SaveConfig(ctx, objAPI, backendEncryptedFile, []byte("encrypted"))
}

// ---- adminapi.HealAdmin ----

func (rt *App) GetSequence(path string) (adminapi.HealSequenceInfo, bool) {
	if rt.allHealState == nil {
		return adminapi.HealSequenceInfo{}, false
	}
	nh, exists := rt.allHealState.GetHealSequence(path)
	if !exists || nh == nil {
		return adminapi.HealSequenceInfo{}, false
	}
	return adminapi.HealSequenceInfo{
		ClientToken:     nh.ClientToken(),
		ClientAddress:   nh.ClientAddress(),
		StartTime:       nh.StartTime(),
		HasEnded:        nh.HasEnded(),
		HasPendingItems: nh.HasPendingItems(),
	}, true
}

func (rt *App) PopStatus(path, token string) ([]byte, s3api.APIErrorCode) {
	return rt.popHealStatusJSON(path, token)
}

func (rt *App) Stop(path string) ([]byte, s3api.APIErrorCode) {
	return rt.stopHealSequence(path)
}

func (rt *App) Launch(ctx context.Context, req adminapi.HealRequest, objAPI types.ObjectLayer) ([]byte, s3api.APIErrorCode, string) {
	nh := xl.NewHealSequence(rt.ctx, req.Bucket, req.Prefix, req.ClientAddr, req.Opts, req.ForceStart, rt.cmdXLRuntime())
	return rt.launchNewHealSequence(nh, objAPI)
}

// BackgroundStatus implements the exported API.
func (rt *App) BackgroundStatus(ctx context.Context, objAPI types.ObjectLayer) (admin.BgHealState, bool) {
	return rt.cmdGetBackgroundHealStatus(ctx, objAPI)
}

func (rt *App) BackgroundSequence(token string) (adminapi.HealSequenceMetrics, bool) {
	state := rt.cmdBackgroundHealState()
	if state == nil {
		return nil, false
	}
	seq, ok := state.GetHealSequenceByToken(token)
	if !ok {
		return nil, false
	}
	return seq, true
}

// ---- adminapi.XLBridge ----

// LoadDataUsage implements the exported API.
func (rt *App) LoadDataUsage(ctx context.Context, objAPI types.ObjectLayer) (admin.DataUsageInfo, error) {
	return rt.cmdXLRuntime().LoadDataUsageFromBackend(ctx, objAPI)
}

func (rt *App) IsServerResolvable(endpoint types.Endpoint, timeout time.Duration) error {
	return rt.cmdXLRuntime().IsServerResolvable(endpoint, timeout)
}

func (rt *App) ForceUnlock(ctx context.Context, objAPI types.ObjectLayer, paths []string) (bool, error) {
	z, ok := objAPI.(*xl.ErasureServerPools)
	if !ok {
		return false, nil
	}
	var args dsync.LockArgs
	lockersMap := make(map[string]dsync.NetLocker)
	for _, path := range paths {
		if path == "" {
			continue
		}
		args.Resources = append(args.Resources, path)
		lockers, _ := z.LockersForPath(path)
		for _, locker := range lockers {
			if locker != nil {
				lockersMap[locker.String()] = locker
			}
		}
	}
	for _, locker := range lockersMap {
		locker.ForceUnlock(ctx, args)
	}
	return true, nil
}

func (rt *App) IsLocalHost(host, port, localPort string) (bool, error) {
	return rt.isLocalHost(host, port, localPort)
}

// ---- adminapi.ConsoleLogSubscriber ----

func (rt *App) Subscribe(subCh chan interface{}, doneCh <-chan struct{}, node string, last int, logKind string, filter func(entry interface{}) bool) {
	if rt.consoleSys != nil {
		rt.consoleSys.Subscribe(subCh, doneCh, node, last, logKind, filter)
	}
}

// ---- adminapi.AdminPeer ----

type adminPeerAdapter struct {
	app *App
}

func convertPeerErr(nerrs []NotificationPeerErr) []adminapi.NotificationPeerErr {
	if nerrs == nil {
		return nil
	}
	out := make([]adminapi.NotificationPeerErr, len(nerrs))
	for i, nerr := range nerrs {
		out[i] = adminapi.NotificationPeerErr{Host: nerr.Host, Err: nerr.Err}
	}
	return out
}

func (p adminPeerAdapter) SignalService(sig adminapi.ServiceSignal) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	var s serviceSignal
	switch sig {
	case adminapi.ServiceRestart:
		s = serviceRestart
	case adminapi.ServiceStop:
		s = serviceStop
	case adminapi.ServiceReloadDynamic:
		s = serviceReloadDynamic
	}
	return convertPeerErr(p.app.notify.SignalService(s))
}

func (p adminPeerAdapter) LoadUser(accessKey string, temp bool) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.LoadUser(accessKey, temp))
}

func (p adminPeerAdapter) LoadUserWithContext(ctx context.Context, accessKey string, temp bool) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.LoadUserWithContext(ctx, accessKey, temp))
}

func (p adminPeerAdapter) LoadServiceAccount(accessKey string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.LoadServiceAccount(accessKey))
}

func (p adminPeerAdapter) LoadGroup(group string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.LoadGroup(group))
}

func (p adminPeerAdapter) InvalidateTempWithContext(ctx context.Context, accessKey, generation string, revision uint64) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.InvalidateTempWithContext(ctx, accessKey, generation, revision))
}

func (p adminPeerAdapter) InvalidateParentWithContext(ctx context.Context, parentKind, parentUser, providerID, parentEpoch string, revision uint64) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.InvalidateParentWithContext(ctx, parentKind, parentUser, providerID, parentEpoch, revision))
}

func (p adminPeerAdapter) DeleteUser(accessKey string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.DeleteUser(accessKey))
}

func (p adminPeerAdapter) DeleteServiceAccount(accessKey string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.DeleteServiceAccount(accessKey))
}

func (p adminPeerAdapter) DeletePolicy(policyName string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.DeletePolicy(policyName))
}

func (p adminPeerAdapter) LoadPolicy(policyName string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.LoadPolicy(policyName))
}

func (p adminPeerAdapter) LoadPolicyMapping(userOrGroup string, isGroup bool) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.LoadPolicyMapping(userOrGroup, isGroup))
}

func (p adminPeerAdapter) StartProfiling(profiler string) []adminapi.NotificationPeerErr {
	if p.app.notify == nil {
		return nil
	}
	return convertPeerErr(p.app.notify.StartProfiling(profiler))
}

func (p adminPeerAdapter) DownloadProfilingData(ctx context.Context, writer io.Writer) bool {
	if p.app.notify == nil {
		return false
	}
	return p.app.notify.DownloadProfilingData(ctx, writer)
}

func (p adminPeerAdapter) GetLocks(ctx context.Context, r *http.Request) []*adminapi.PeerLocks {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.GetLocks(ctx, r)
}

func (p adminPeerAdapter) BackgroundHealStatus() ([]admin.BgHealState, []adminapi.NotificationPeerErr) {
	if p.app.notify == nil {
		return nil, nil
	}
	states, nerrs := p.app.notify.BackgroundHealStatus()
	return states, convertPeerErr(nerrs)
}

func (p adminPeerAdapter) ServerInfo() []admin.ServerProperties {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.ServerInfo()
}

func (p adminPeerAdapter) NetInfo(ctx context.Context) health.ServerNetHealthInfo {
	if p.app.notify == nil {
		return health.ServerNetHealthInfo{}
	}
	return p.app.notify.NetInfo(ctx)
}

func (p adminPeerAdapter) DispatchNetPerfChan(ctx context.Context) chan health.ServerNetHealthInfo {
	if p.app.notify == nil {
		ch := make(chan health.ServerNetHealthInfo)
		close(ch)
		return ch
	}
	return p.app.notify.DispatchNetPerfChan(ctx)
}

func (p adminPeerAdapter) NetPerfParallelInfo(ctx context.Context) health.ServerNetHealthInfo {
	if p.app.notify == nil {
		return health.ServerNetHealthInfo{}
	}
	return p.app.notify.NetPerfParallelInfo(ctx)
}

func (p adminPeerAdapter) DrivePerfInfoChan(ctx context.Context) chan health.ServerDrivesInfo {
	if p.app.notify == nil {
		ch := make(chan health.ServerDrivesInfo)
		close(ch)
		return ch
	}
	return p.app.notify.DrivePerfInfoChan(ctx)
}

func (p adminPeerAdapter) CPUInfo(ctx context.Context) []health.ServerCPUInfo {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.CPUInfo(ctx)
}

func (p adminPeerAdapter) DiskHwInfo(ctx context.Context) []health.ServerDiskHwInfo {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.DiskHwInfo(ctx)
}

func (p adminPeerAdapter) OsInfo(ctx context.Context) []health.ServerOsInfo {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.OsInfo(ctx)
}

func (p adminPeerAdapter) MemInfo(ctx context.Context) []health.ServerMemInfo {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.MemInfo(ctx)
}

func (p adminPeerAdapter) ProcInfo(ctx context.Context) []health.ServerProcInfo {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.ProcInfo(ctx)
}

func (p adminPeerAdapter) GetBandwidthReports(ctx context.Context, buckets ...string) admin.BandwidthReport {
	if p.app.notify == nil {
		return admin.BandwidthReport{BucketStats: map[string]admin.BandwidthDetails{}}
	}
	return p.app.notify.GetBandwidthReports(ctx, buckets...)
}

func (p adminPeerAdapter) GetARNList(onlyActive bool) []string {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.GetARNList(onlyActive)
}

func (p adminPeerAdapter) GetClusterBucketStats(ctx context.Context, bucket string) []s3api.ClusterBucketStats {
	return p.app.GetClusterBucketStats(ctx, bucket)
}

func (p adminPeerAdapter) GetClusterMetrics(ctx context.Context) chan types.Metric {
	if p.app.notify == nil {
		ch := make(chan types.Metric)
		close(ch)
		return ch
	}
	return p.app.notify.GetClusterMetrics(ctx)
}

func (p adminPeerAdapter) GetLocalDiskIDs(ctx context.Context) [][]string {
	if p.app.notify == nil {
		return nil
	}
	return p.app.notify.GetLocalDiskIDs(ctx)
}

func (p adminPeerAdapter) PeerOnlineCount() (int, int) {
	return p.app.GetPeerOnlineCount()
}

func (p adminPeerAdapter) SubscribePeerTrace(ctx context.Context, ch chan interface{}, done <-chan struct{}, opts admin.ServiceTraceOpts) {
	p.app.trace.Subscribe(ch, done, func(entry interface{}) bool {
		return p.app.mustTrace(entry, opts)
	})
}

func (p adminPeerAdapter) SubscribePeerConsoleLog(ctx context.Context, ch chan interface{}, done <-chan struct{}, node string) {
	if p.app.consoleSys != nil {
		p.app.consoleSys.Subscribe(ch, done, node, 0, string(logger.All), nil)
	}
}

// sendServiceSignal maps the admin service signal onto the runtime channel.
func (rt *App) sendServiceSignal(sig adminapi.ServiceSignal) {
	var s serviceSignal
	switch sig {
	case adminapi.ServiceRestart:
		s = serviceRestart
	case adminapi.ServiceStop:
		s = serviceStop
	case adminapi.ServiceReloadDynamic:
		s = serviceReloadDynamic
	}
	select {
	case rt.serviceSignalCh <- s:
	case <-rt.ctx.Done():
	}
}

// Keep imports referenced while adapters evolve.
var (
	_ adminapi.ConfigBackend        = (*App)(nil)
	_ adminapi.HealAdmin            = (*App)(nil)
	_ adminapi.XLBridge             = (*App)(nil)
	_ adminapi.AdminPeer            = adminPeerAdapter{}
	_ adminapi.ConsoleLogSubscriber = (*App)(nil)
	_ s3api.Notifier                = (*App)(nil)
)
