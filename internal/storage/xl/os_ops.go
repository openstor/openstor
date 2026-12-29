/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"os"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/disk"
)

const (
	osMetricRemoveAll = iota
	osMetricMkdirAll
	osMetricRename
	osMetricOpenFile
	osMetricOpen
	osMetricOpenFileDirectIO
	osMetricLstat
	osMetricRemove
	osMetricStat
	osMetricAccess
)

func osMetricString(metric int) string {
	switch metric {
	case osMetricRemoveAll:
		return "RemoveAll"
	case osMetricMkdirAll:
		return "MkdirAll"
	case osMetricRename:
		return "Rename"
	case osMetricOpenFile:
		return "OpenFile"
	case osMetricOpen:
		return "Open"
	case osMetricOpenFileDirectIO:
		return "OpenFileDirectIO"
	case osMetricLstat:
		return "Lstat"
	case osMetricRemove:
		return "Remove"
	case osMetricStat:
		return "Stat"
	case osMetricAccess:
		return "Access"
	default:
		return "osMetric"
	}
}

func (rt *Runtime) osTrace(metric int, startTime time.Time, duration time.Duration, path string) admin.TraceInfo {
	return admin.TraceInfo{
		TraceType: admin.TraceOS,
		Time:      startTime,
		NodeName:  rt.localNodeName(),
		FuncName:  "os." + osMetricString(metric),
		OSStats: admin.TraceOSStats{
			Duration: duration,
			Path:     path,
		},
	}
}

func (rt *Runtime) updateOSMetrics(metric int, paths ...string) func() {
	if rt == nil || !rt.traceEnabled() {
		return func() {}
	}
	startTime := time.Now()
	return func() {
		duration := time.Since(startTime)
		rt.publishTrace(rt.osTrace(metric, startTime, duration, strings.Join(paths, " -> ")))
	}
}

func (rt *Runtime) RemoveAll(dirPath string) error {
	defer rt.updateOSMetrics(osMetricRemoveAll, dirPath)()
	return os.RemoveAll(dirPath)
}

func (rt *Runtime) MkdirAll(dirPath string, mode os.FileMode) error {
	defer rt.updateOSMetrics(osMetricMkdirAll, dirPath)()
	return os.MkdirAll(dirPath, mode)
}

func (rt *Runtime) Rename(src, dst string) error {
	defer rt.updateOSMetrics(osMetricRename, src, dst)()
	return os.Rename(src, dst)
}

func (rt *Runtime) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	defer rt.updateOSMetrics(osMetricOpenFile, name)()
	return os.OpenFile(name, flag, perm)
}

func (rt *Runtime) Access(name string) error {
	defer rt.updateOSMetrics(osMetricAccess, name)()
	return types.Access(name)
}

func (rt *Runtime) Open(name string) (*os.File, error) {
	defer rt.updateOSMetrics(osMetricOpen, name)()
	return os.Open(name)
}

func (rt *Runtime) OpenFileDirectIO(name string, flag int, perm os.FileMode) (*os.File, error) {
	defer rt.updateOSMetrics(osMetricOpenFileDirectIO, name)()
	return disk.OpenFileDirectIO(name, flag, perm)
}

func (rt *Runtime) Lstat(name string) (os.FileInfo, error) {
	defer rt.updateOSMetrics(osMetricLstat, name)()
	return os.Lstat(name)
}

func (rt *Runtime) Remove(deletePath string) error {
	defer rt.updateOSMetrics(osMetricRemove, deletePath)()
	return os.Remove(deletePath)
}

func (rt *Runtime) Stat(name string) (os.FileInfo, error) {
	defer rt.updateOSMetrics(osMetricStat, name)()
	return os.Stat(name)
}
