/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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
	"os"
	"sync"
	"syscall"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/healthconvert"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/disk"
	cpuhw "github.com/shirou/gopsutil/v3/cpu"
	memhw "github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/process"
)

// GetLocalCPUInfo implements the exported API.
func (a *Handler) GetLocalCPUInfo(ctx context.Context, r *http.Request) health.ServerCPUInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	info, err := cpuhw.InfoWithContext(ctx)
	if err != nil {
		return health.ServerCPUInfo{
			Addr:  addr,
			Error: fmt.Sprintf("info: %v", err),
		}
	}

	time, err := cpuhw.TimesWithContext(ctx, false)
	if err != nil {
		return health.ServerCPUInfo{
			Addr:  addr,
			Error: fmt.Sprintf("times: %v", err),
		}
	}

	return health.ServerCPUInfo{
		Addr:     addr,
		CPUStat:  healthconvert.JSON[[]health.CPUInfoStat](info),
		TimeStat: healthconvert.JSON[[]health.CPUTimesStat](time),
	}

}

// GetLocalDrives implements the exported API.
func (a *Handler) GetLocalDrives(ctx context.Context, parallel bool, endpointServerPools types.EndpointServerPools, r *http.Request) health.ServerDrivesInfo {
	var drivesPerfInfo []health.DrivePerfInfo
	var wg sync.WaitGroup
	for _, ep := range endpointServerPools {
		for _, endpoint := range ep.Endpoints {
			// Only proceed for local endpoints
			if endpoint.IsLocal {
				if _, err := os.Stat(endpoint.Path); err != nil {
					// Since this drive is not available, add relevant details and proceed
					drivesPerfInfo = append(drivesPerfInfo, health.DrivePerfInfo{
						Path:  endpoint.Path,
						Error: fmt.Sprintf("stat: %v", err),
					})
					continue
				}
				measurePath := types.PathJoin(types.OpenStorMetaTmpBucket, types.MustGetUUID())
				measure := func(path string) {
					defer wg.Done()
					driveInfo := health.DrivePerfInfo{
						Path: path,
					}
					latency, throughput, err := disk.GetHealthInfo(ctx, path, types.PathJoin(path, measurePath))
					if err != nil {
						driveInfo.Error = fmt.Sprintf("health-info: %v", err)
					} else {
						driveInfo.Latency = healthconvert.JSON[health.Latency](latency)
						driveInfo.Throughput = healthconvert.JSON[health.Throughput](throughput)
					}
					drivesPerfInfo = append(drivesPerfInfo, driveInfo)
				}
				wg.Add(1)

				if parallel {
					go measure(endpoint.Path)
				} else {
					measure(endpoint.Path)
				}
			}
		}
	}
	wg.Wait()

	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}
	if parallel {
		return health.ServerDrivesInfo{
			Addr:     addr,
			Parallel: drivesPerfInfo,
		}
	}
	return health.ServerDrivesInfo{
		Addr:   addr,
		Serial: drivesPerfInfo,
	}
}

// GetLocalMemInfo implements the exported API.
func (a *Handler) GetLocalMemInfo(ctx context.Context, r *http.Request) health.ServerMemInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	swap, err := memhw.SwapMemoryWithContext(ctx)
	if err != nil {
		return health.ServerMemInfo{
			Addr:  addr,
			Error: fmt.Sprintf("swap: %v", err),
		}
	}

	vm, err := memhw.VirtualMemoryWithContext(ctx)
	if err != nil {
		return health.ServerMemInfo{
			Addr:  addr,
			Error: fmt.Sprintf("virtual-mem: %v", err),
		}
	}

	return health.ServerMemInfo{
		Addr:       addr,
		SwapMem:    healthconvert.JSONPtr[health.MemorySwapMemoryStat](swap),
		VirtualMem: healthconvert.JSONPtr[health.MemoryVirtualMemoryStat](vm),
	}
}

// GetLocalProcInfo implements the exported API.
func (a *Handler) GetLocalProcInfo(ctx context.Context, r *http.Request) health.ServerProcInfo {
	addr := r.Host
	if a.proto.Capabilities.IsDistErasure {
		addr = a.proto.Config.LocalNodeName
	}

	errProcInfo := func(tag string, err error) health.ServerProcInfo {
		return health.ServerProcInfo{
			Addr:  addr,
			Error: fmt.Sprintf("%s: %v", tag, err),
		}
	}

	selfPid := int32(syscall.Getpid())
	self, err := process.NewProcess(selfPid)
	if err != nil {
		return errProcInfo("new-process", err)
	}

	processes := []*process.Process{self}

	sysProcs := []health.SysProcess{}
	for _, proc := range processes {
		sysProc := health.SysProcess{}
		sysProc.Pid = proc.Pid

		bg, err := proc.BackgroundWithContext(ctx)
		if err != nil {
			return errProcInfo("background", err)
		}
		sysProc.Background = bg

		cpuPercent, err := proc.CPUPercentWithContext(ctx)
		if err != nil {
			return errProcInfo("cpu-percent", err)
		}
		sysProc.CPUPercent = cpuPercent

		children, _ := proc.ChildrenWithContext(ctx)

		for _, c := range children {
			sysProc.Children = append(sysProc.Children, c.Pid)
		}
		cmdLine, err := proc.CmdlineWithContext(ctx)
		if err != nil {
			return errProcInfo("cmdline", err)
		}
		sysProc.CmdLine = cmdLine

		conns, err := proc.ConnectionsWithContext(ctx)
		if err != nil {
			return errProcInfo("conns", err)
		}
		sysProc.ConnectionCount = len(conns)

		createTime, err := proc.CreateTimeWithContext(ctx)
		if err != nil {
			return errProcInfo("create-time", err)
		}
		sysProc.CreateTime = createTime

		cwd, err := proc.CwdWithContext(ctx)
		if err != nil {
			return errProcInfo("cwd", err)
		}
		sysProc.Cwd = cwd

		exe, err := proc.ExeWithContext(ctx)
		if err != nil {
			return errProcInfo("exe", err)
		}
		sysProc.Exe = exe

		gids, err := proc.GidsWithContext(ctx)
		if err != nil {
			return errProcInfo("gids", err)
		}
		sysProc.Gids = gids

		ioCounters, err := proc.IOCountersWithContext(ctx)
		if err != nil {
			return errProcInfo("iocounters", err)
		}
		sysProc.IOCounters = healthconvert.JSONPtr[health.ProcessIOCountersStat](ioCounters)

		isRunning, err := proc.IsRunningWithContext(ctx)
		if err != nil {
			return errProcInfo("is-running", err)
		}
		sysProc.IsRunning = isRunning

		memInfo, err := proc.MemoryInfoWithContext(ctx)
		if err != nil {
			return errProcInfo("mem-info", err)
		}
		sysProc.MemInfo = healthconvert.JSONPtr[health.ProcessMemoryInfoStat](memInfo)

		memMaps, err := proc.MemoryMapsWithContext(ctx, true)
		if err != nil {
			return errProcInfo("mem-maps", err)
		}
		if memMaps != nil {
			converted := healthconvert.JSON[[]health.ProcessMemoryMapsStat](*memMaps)
			sysProc.MemMaps = &converted
		}

		memPercent, err := proc.MemoryPercentWithContext(ctx)
		if err != nil {
			return errProcInfo("mem-percent", err)
		}
		sysProc.MemPercent = memPercent

		name, err := proc.NameWithContext(ctx)
		if err != nil {
			return errProcInfo("name", err)
		}
		sysProc.Name = name

		// Refer for more information on NetIOCounters
		// is useless https://github.com/shirou/gopsutil/issues/429

		nice, err := proc.NiceWithContext(ctx)
		if err != nil {
			return errProcInfo("nice", err)
		}
		sysProc.Nice = nice

		numCtxSwitches, err := proc.NumCtxSwitchesWithContext(ctx)
		if err != nil {
			return errProcInfo("num-ctx-switches", err)
		}
		sysProc.NumCtxSwitches = healthconvert.JSONPtr[health.ProcessNumCtxSwitchesStat](numCtxSwitches)

		numFds, err := proc.NumFDsWithContext(ctx)
		if err != nil {
			return errProcInfo("num-fds", err)
		}
		sysProc.NumFds = numFds

		numThreads, err := proc.NumThreadsWithContext(ctx)
		if err != nil {
			return errProcInfo("num-threads", err)
		}
		sysProc.NumThreads = numThreads

		pageFaults, err := proc.PageFaultsWithContext(ctx)
		if err != nil {
			return errProcInfo("page-faults", err)
		}
		sysProc.PageFaults = healthconvert.JSONPtr[health.ProcessPageFaultsStat](pageFaults)

		parent, err := proc.ParentWithContext(ctx)
		if err == nil {
			sysProc.Parent = parent.Pid
		}

		ppid, err := proc.PpidWithContext(ctx)
		if err == nil {
			sysProc.Ppid = ppid
		}

		status, err := proc.StatusWithContext(ctx)
		if err != nil {
			return errProcInfo("status", err)
		}
		sysProc.Status = status[0]

		tgid, err := proc.Tgid()
		if err != nil {
			return errProcInfo("tgid", err)
		}
		sysProc.Tgid = tgid

		times, err := proc.TimesWithContext(ctx)
		if err != nil {
			return errProcInfo("times", err)
		}
		sysProc.Times = healthconvert.JSONPtr[health.CPUTimesStat](times)

		uids, err := proc.UidsWithContext(ctx)
		if err != nil {
			return errProcInfo("uids", err)
		}
		sysProc.Uids = uids

		username, err := proc.UsernameWithContext(ctx)
		if err != nil {
			return errProcInfo("username", err)
		}
		sysProc.Username = username

		sysProcs = append(sysProcs, sysProc)
	}

	return health.ServerProcInfo{
		Addr:      addr,
		Processes: sysProcs,
	}
}
