/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"net/http"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	bucketBandwidth "github.com/openstor/openstor/pkg/bucket/bandwidth"
	"github.com/openstor/openstor/pkg/event"
)

// PeerHooks provides the control-plane operations invoked by the peer REST
// server. S3, IAM, bucket, profiler, and subscription behavior stay in the
// caller and are injected explicitly.
type PeerHooks struct {
	LocalLockServer func() *storagelock.LocalLocker

	DeletePolicy         func(string) error
	LoadPolicy           func(context.Context, types.ObjectLayer, string) error
	LoadPolicyMapping    func(context.Context, types.ObjectLayer, string, bool) error
	DeleteServiceAccount func(context.Context, string) error
	InvalidateTemp       func(context.Context, string, string, uint64) error
	InvalidateParent     func(context.Context, string, string, string, string, uint64) error
	LoadServiceAccount   func(string) error
	DeleteUser           func(string) error
	LoadUser             func(context.Context, types.ObjectLayer, string, bool) error
	LoadGroup            func(context.Context, types.ObjectLayer, string) error

	StartProfiling       func([]string) error
	DownloadProfileData  func() (map[string][]byte, error)
	LocalServerProperty  func(*http.Request) admin.ServerProperties
	LocalDrives          func(context.Context, bool, *http.Request) health.ServerDrivesInfo
	CPUInfo              func(context.Context, *http.Request) health.ServerCPUInfo
	DiskHwInfo           func(context.Context, *http.Request) health.ServerDiskHwInfo
	OsInfo               func(context.Context, *http.Request) health.ServerOsInfo
	ProcInfo             func(context.Context, *http.Request) health.ServerProcInfo
	MemInfo              func(context.Context, *http.Request) health.ServerMemInfo
	DispatchNetInfo      func(context.Context) health.ServerNetHealthInfo
	DeleteBucketMetadata func(string)
	GetBucketStats       func(string) BucketStats
	LoadBucketMetadata   func(context.Context, types.ObjectLayer, string) error
	AddNotificationRules func(string, event.RulesMap)
	SignalService        func(context.Context, types.ObjectLayer, int) error
	SubscribeHTTPListen  func(chan interface{}, <-chan struct{}, func(interface{}) bool)
	SubscribeTrace       func(chan interface{}, <-chan struct{}, admin.ServiceTraceOpts)
	SubscribeConsoleLog  func(chan interface{}, <-chan struct{})
	BackgroundHealStatus func(context.Context, types.ObjectLayer) (admin.BgHealState, bool)
	BandwidthReport      func(bucketBandwidth.SelectionFunction) *admin.BandwidthReport
	PeerMetrics          func(context.Context) <-chan types.Metric
}

func (rt *Runtime) peerHook() PeerHooks {
	if rt == nil {
		return PeerHooks{}
	}
	return rt.Peer
}
