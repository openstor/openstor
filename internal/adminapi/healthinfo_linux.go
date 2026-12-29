//go:build linux
// +build linux

/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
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
 *
 */

package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/healthconvert"

	"github.com/openstor/openstor/pkg/smart"
	diskhw "github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/host"
)

// GetLocalOsInfo implements the exported API.
func (a *Handler) GetLocalOsInfo(ctx context.Context, r *http.Request) health.ServerOsInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	srvrOsInfo := health.ServerOsInfo{Addr: addr}
	var err error

	hostInfo, err := host.InfoWithContext(ctx)
	srvrOsInfo.Info = healthconvert.JSONPtr[health.HostInfoStat](hostInfo)
	if err != nil {
		return health.ServerOsInfo{
			Addr:  addr,
			Error: fmt.Sprintf("info: %v", err),
		}
	}

	sensors, err := host.SensorsTemperaturesWithContext(ctx)
	srvrOsInfo.Sensors = healthconvert.JSON[[]health.HostTemperatureStat](sensors)
	if err != nil {
		// Set error only when it's not of WARNINGS type
		if _, isWarning := err.(*host.Warnings); !isWarning {
			srvrOsInfo.Error = fmt.Sprintf("sensors-temp: %v", err)
		}
	}

	// ignore user err, as it cannot be obtained reliably inside containers
	users, _ := host.UsersWithContext(ctx)
	srvrOsInfo.Users = healthconvert.JSON[[]health.HostUserStat](users)

	return srvrOsInfo
}

// GetLocalDiskHwInfo implements the exported API.
func (a *Handler) GetLocalDiskHwInfo(ctx context.Context, r *http.Request) health.ServerDiskHwInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	parts, err := diskhw.PartitionsWithContext(ctx, true)
	if err != nil {
		return health.ServerDiskHwInfo{
			Addr:  addr,
			Error: fmt.Sprintf("partitions: %v", err),
		}
	}

	drives := []string{}
	paths := []string{}
	partitions := []health.PartitionStat{}

	for _, part := range parts {
		device := part.Device
		path := part.Mountpoint
		if strings.Index(device, "/dev/") == 0 {
			if strings.Contains(device, "loop") {
				continue
			}

			if strings.Contains(device, "/dev/fuse") {
				continue
			}

			drives = append(drives, device)
			paths = append(paths, path)
			smartInfo, err := smart.GetInfo(device)
			if err != nil {
				smartInfo.Error = fmt.Sprintf("smart: %v", err)
			}
			partition := health.PartitionStat{
				Device:     part.Device,
				Mountpoint: part.Mountpoint,
				Fstype:     part.Fstype,
				Opts:       strings.Join(part.Opts, ","),
				SmartInfo:  healthconvert.JSON[health.Info](smartInfo),
			}
			partitions = append(partitions, partition)
		}
	}

	ioCounters, err := diskhw.IOCountersWithContext(ctx, drives...)
	if err != nil {
		return health.ServerDiskHwInfo{
			Addr:  addr,
			Error: fmt.Sprintf("iocounters: %v", err),
		}
	}
	usages := []*health.DiskUsageStat{}
	for _, path := range paths {
		usage, err := diskhw.UsageWithContext(ctx, path)
		if err != nil {
			return health.ServerDiskHwInfo{
				Addr:  addr,
				Error: fmt.Sprintf("usage: %v", err),
			}
		}
		usages = append(usages, healthconvert.JSONPtr[health.DiskUsageStat](usage))
	}

	return health.ServerDiskHwInfo{
		Addr:       addr,
		Usage:      usages,
		Partitions: partitions,
		Counters:   healthconvert.JSON[map[string]health.DiskIOCountersStat](ioCounters),
		Error:      "",
	}
}
