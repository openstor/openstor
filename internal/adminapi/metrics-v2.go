/*
 * MinIO Cloud Storage, (C) 2018-2020 MinIO, Inc.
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
 */

package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/procfs"
)

const (
	bucketMetricNamespace    types.MetricNamespace = "openstor_bucket"
	clusterMetricNamespace   types.MetricNamespace = "openstor_cluster"
	healMetricNamespace      types.MetricNamespace = "openstor_heal"
	interNodeMetricNamespace types.MetricNamespace = "openstor_inter_node"
	nodeMetricNamespace      types.MetricNamespace = "openstor_node"
	openstorMetricNamespace  types.MetricNamespace = "openstor"
	s3MetricNamespace        types.MetricNamespace = "openstor_s3"
)

const (
	cacheSubsystem            types.MetricSubsystem = "cache"
	capacityRawSubsystem      types.MetricSubsystem = "capacity_raw"
	capacityUsableSubsystem   types.MetricSubsystem = "capacity_usable"
	diskSubsystem             types.MetricSubsystem = "disk"
	fileDescriptorSubsystem   types.MetricSubsystem = "file_descriptor"
	goRoutines                types.MetricSubsystem = "go_routine"
	ioSubsystem               types.MetricSubsystem = "io"
	nodesSubsystem            types.MetricSubsystem = "nodes"
	objectsSubsystem          types.MetricSubsystem = "objects"
	processSubsystem          types.MetricSubsystem = "process"
	replicationSubsystem      types.MetricSubsystem = "replication"
	requestsSubsystem         types.MetricSubsystem = "requests"
	requestsRejectedSubsystem types.MetricSubsystem = "requests_rejected"
	timeSubsystem             types.MetricSubsystem = "time"
	trafficSubsystem          types.MetricSubsystem = "traffic"
	softwareSubsystem         types.MetricSubsystem = "software"
	sysCallSubsystem          types.MetricSubsystem = "syscall"
	usageSubsystem            types.MetricSubsystem = "usage"
)

const (
	authTotal      types.MetricName = "auth_total"
	canceledTotal  types.MetricName = "canceled_total"
	errorsTotal    types.MetricName = "errors_total"
	headerTotal    types.MetricName = "header_total"
	healTotal      types.MetricName = "heal_total"
	hitsTotal      types.MetricName = "hits_total"
	inflightTotal  types.MetricName = "inflight_total"
	invalidTotal   types.MetricName = "invalid_total"
	limitTotal     types.MetricName = "limit_total"
	missedTotal    types.MetricName = "missed_total"
	waitingTotal   types.MetricName = "waiting_total"
	objectTotal    types.MetricName = "object_total"
	offlineTotal   types.MetricName = "offline_total"
	onlineTotal    types.MetricName = "online_total"
	openTotal      types.MetricName = "open_total"
	readTotal      types.MetricName = "read_total"
	timestampTotal types.MetricName = "timestamp_total"
	writeTotal     types.MetricName = "write_total"
	total          types.MetricName = "total"

	failedCount   types.MetricName = "failed_count"
	failedBytes   types.MetricName = "failed_bytes"
	freeBytes     types.MetricName = "free_bytes"
	pendingBytes  types.MetricName = "pending_bytes"
	pendingCount  types.MetricName = "pending_count"
	readBytes     types.MetricName = "read_bytes"
	rcharBytes    types.MetricName = "rchar_bytes"
	receivedBytes types.MetricName = "received_bytes"
	sentBytes     types.MetricName = "sent_bytes"
	totalBytes    types.MetricName = "total_bytes"
	usedBytes     types.MetricName = "used_bytes"
	writeBytes    types.MetricName = "write_bytes"
	wcharBytes    types.MetricName = "wchar_bytes"

	usagePercent types.MetricName = "update_percent"

	commitInfo  types.MetricName = "commit_info"
	usageInfo   types.MetricName = "usage_info"
	versionInfo types.MetricName = "version_info"

	sizeDistribution = "size_distribution"
	ttfbDistribution = "ttfb_seconds_distribution"

	lastActivityTime = "last_activity_nano_seconds"
	startTime        = "starttime_seconds"
	upTime           = "uptime_seconds"
)

const (
	serverName = "server"
)

const (
	gaugeMetric     = "gaugeMetric"
	counterMetric   = "counterMetric"
	histogramMetric = "histogramMetric"
)

func (a *Handler) copyMetric(m types.Metric) types.Metric {
	metric := types.Metric{
		Description:          m.Description,
		Value:                m.Value,
		HistogramBucketLabel: m.HistogramBucketLabel,
		StaticLabels:         make(map[string]string),
		VariableLabels:       make(map[string]string),
		Histogram:            make(map[string]uint64),
	}
	for k, v := range m.StaticLabels {
		metric.StaticLabels[k] = v
	}
	for k, v := range m.VariableLabels {
		metric.VariableLabels[k] = v
	}
	for k, v := range m.Histogram {
		metric.Histogram[k] = v
	}
	return metric
}

// MetricsGroup are a group of metrics that are initialized together.
type MetricsGroup struct {
	id            string
	cacheInterval time.Duration
	cachedRead    func(ctx context.Context, mg *MetricsGroup) []types.Metric
	read          func(ctx context.Context) []types.Metric
}

func (a *Handler) cachedRead(ctx context.Context, mg *MetricsGroup) (metrics []types.Metric) {
	a.cacheLock.Lock()
	defer a.cacheLock.Unlock()
	v, ok := a.metricsGroupCache[mg.id]
	if !ok {
		if a.metricsGroupCache == nil {
			a.metricsGroupCache = make(map[string]*types.TimedValue)
		}
		interval := mg.cacheInterval
		if interval == 0 {
			interval = 30 * time.Second
		}
		v = &types.TimedValue{}
		v.Once.Do(func() {
			v.Update = func() (interface{}, error) {
				c := mg.read(ctx)
				return c, nil
			}
			v.TTL = interval
		})
		a.metricsGroupCache[mg.id] = v
	}
	c, err := v.Get()
	if err != nil {
		return []types.Metric{}
	}
	m := c.([]types.Metric)
	for i := range m {
		metrics = append(metrics, a.copyMetric(m[i]))
	}
	return metrics
}

// MetricsGenerator are functions that generate metric groups.
type MetricsGenerator func() MetricsGroup

// GetGlobalGenerators gets all the generators the report global metrics pre calculated.
func (a *Handler) GetGlobalGenerators() []MetricsGenerator {
	g := []MetricsGenerator{
		a.getBucketUsageMetrics,
		a.getOpenStorHealingMetrics,
		a.getNodeHealthMetrics,
		a.getClusterStorageMetrics,
	}
	return g
}

// GetAllGenerators gets all the metric generators.
func (a *Handler) GetAllGenerators() []MetricsGenerator {
	g := a.GetGlobalGenerators()
	g = append(g, a.GetGeneratorsForPeer()...)
	return g
}

// GetGeneratorsForPeer - gets the generators to report to peer.
func (a *Handler) GetGeneratorsForPeer() []MetricsGenerator {
	g := []MetricsGenerator{
		a.getGoMetrics,
		a.getHTTPMetrics,
		a.getLocalStorageMetrics,
		a.getOpenStorProcMetrics,
		a.getOpenStorVersionMetrics,
		a.getNetworkMetrics,
		a.getS3TTFBMetric,
	}
	return g
}

// GetSingleNodeGenerators gets the metrics that are local
func (a *Handler) GetSingleNodeGenerators() []MetricsGenerator {
	g := []MetricsGenerator{
		a.getNodeHealthMetrics,
		a.getHTTPMetrics,
		a.getNetworkMetrics,
		a.getOpenStorVersionMetrics,
		a.getS3TTFBMetric,
	}
	return g
}

func (a *Handler) getClusterCapacityTotalBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: capacityRawSubsystem,
		Name:      totalBytes,
		Help:      "Total capacity online in the cluster.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getClusterCapacityFreeBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: capacityRawSubsystem,
		Name:      freeBytes,
		Help:      "Total free capacity online in the cluster.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getClusterCapacityUsageBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: capacityUsableSubsystem,
		Name:      totalBytes,
		Help:      "Total usable capacity online in the cluster.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getClusterCapacityUsageFreeBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: capacityUsableSubsystem,
		Name:      freeBytes,
		Help:      "Total free usable capacity online in the cluster.",
		Type:      gaugeMetric,
	}
}

func (a *Handler) getNodeDiskUsedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: diskSubsystem,
		Name:      usedBytes,
		Help:      "Total storage used on a disk.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getNodeDiskFreeBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: diskSubsystem,
		Name:      freeBytes,
		Help:      "Total storage available on a disk.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getClusterDisksOfflineTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: diskSubsystem,
		Name:      offlineTotal,
		Help:      "Total disks offline.",
		Type:      gaugeMetric,
	}
}

func (a *Handler) getClusterDisksOnlineTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: diskSubsystem,
		Name:      onlineTotal,
		Help:      "Total disks online.",
		Type:      gaugeMetric,
	}
}

func (a *Handler) getClusterDisksTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: diskSubsystem,
		Name:      total,
		Help:      "Total disks.",
		Type:      gaugeMetric,
	}
}

func (a *Handler) getNodeDiskTotalBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: diskSubsystem,
		Name:      totalBytes,
		Help:      "Total storage on a disk.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getUsageLastScanActivityMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorMetricNamespace,
		Subsystem: usageSubsystem,
		Name:      lastActivityTime,
		Help:      "Time elapsed (in nano seconds) since last scan activity. This is set to 0 until first scan cycle",
		Type:      gaugeMetric,
	}
}

func (a *Handler) getBucketUsageTotalBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: usageSubsystem,
		Name:      totalBytes,
		Help:      "Total bucket size in bytes",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketUsageObjectsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: usageSubsystem,
		Name:      objectTotal,
		Help:      "Total number of objects",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketRepPendingBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: replicationSubsystem,
		Name:      pendingBytes,
		Help:      "Total bytes pending to replicate.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketRepFailedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: replicationSubsystem,
		Name:      failedBytes,
		Help:      "Total number of bytes failed at least once to replicate.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketRepSentBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: replicationSubsystem,
		Name:      sentBytes,
		Help:      "Total number of bytes replicated to the target bucket.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketRepReceivedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: replicationSubsystem,
		Name:      receivedBytes,
		Help:      "Total number of bytes replicated to this bucket from another source bucket.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketRepPendingOperationsMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: replicationSubsystem,
		Name:      pendingCount,
		Help:      "Total number of objects pending replication",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketRepFailedOperationsMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: replicationSubsystem,
		Name:      failedCount,
		Help:      "Total number of objects which failed replication",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getBucketObjectDistributionMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: bucketMetricNamespace,
		Subsystem: objectsSubsystem,
		Name:      sizeDistribution,
		Help:      "Distribution of object sizes in the bucket, includes label for the bucket name.",
		Type:      histogramMetric,
	}
}
func (a *Handler) getInternodeFailedRequests() types.MetricDescription {
	return types.MetricDescription{
		Namespace: interNodeMetricNamespace,
		Subsystem: trafficSubsystem,
		Name:      errorsTotal,
		Help:      "Total number of failed internode calls.",
		Type:      counterMetric,
	}
}

func (a *Handler) getInterNodeSentBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: interNodeMetricNamespace,
		Subsystem: trafficSubsystem,
		Name:      sentBytes,
		Help:      "Total number of bytes sent to the other peer nodes.",
		Type:      counterMetric,
	}
}
func (a *Handler) getInterNodeReceivedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: interNodeMetricNamespace,
		Subsystem: trafficSubsystem,
		Name:      receivedBytes,
		Help:      "Total number of bytes received from other peer nodes.",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3SentBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: trafficSubsystem,
		Name:      sentBytes,
		Help:      "Total number of s3 bytes sent",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3ReceivedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: trafficSubsystem,
		Name:      receivedBytes,
		Help:      "Total number of s3 bytes received.",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RequestsInFlightMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsSubsystem,
		Name:      inflightTotal,
		Help:      "Total number of S3 requests currently in flight",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getS3RequestsInQueueMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsSubsystem,
		Name:      waitingTotal,
		Help:      "Number of S3 requests in the waiting queue",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getS3RequestsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsSubsystem,
		Name:      total,
		Help:      "Total number S3 requests",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RequestsErrorsMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsSubsystem,
		Name:      errorsTotal,
		Help:      "Total number S3 requests with errors",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RequestsCanceledMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsSubsystem,
		Name:      canceledTotal,
		Help:      "Total number S3 requests that were canceled from the client while processing",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RejectedAuthRequestsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsRejectedSubsystem,
		Name:      authTotal,
		Help:      "Total number S3 requests rejected for auth failure.",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RejectedHeaderRequestsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsRejectedSubsystem,
		Name:      headerTotal,
		Help:      "Total number S3 requests rejected for invalid header.",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RejectedTimestampRequestsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsRejectedSubsystem,
		Name:      timestampTotal,
		Help:      "Total number S3 requests rejected for invalid timestamp.",
		Type:      counterMetric,
	}
}
func (a *Handler) getS3RejectedInvalidRequestsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: requestsRejectedSubsystem,
		Name:      invalidTotal,
		Help:      "Total number S3 invalid requests.",
		Type:      counterMetric,
	}
}
func (a *Handler) getCacheHitsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: cacheSubsystem,
		Name:      hitsTotal,
		Help:      "Total number of disk cache hits",
		Type:      counterMetric,
	}
}
func (a *Handler) getCacheHitsMissedTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: cacheSubsystem,
		Name:      missedTotal,
		Help:      "Total number of disk cache misses",
		Type:      counterMetric,
	}
}
func (a *Handler) getCacheUsagePercentMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: openstorNamespace,
		Name:      usagePercent,
		Help:      "Total percentage cache usage",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getCacheUsageInfoMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: cacheSubsystem,
		Name:      usageInfo,
		Help:      "Total percentage cache usage, value of 1 indicates high and 0 low, label level is set as well",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getCacheUsedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: cacheSubsystem,
		Name:      usedBytes,
		Help:      "Current cache usage in bytes",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getCacheTotalBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: cacheSubsystem,
		Name:      totalBytes,
		Help:      "Total size of cache disk in bytes",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getCacheSentBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorNamespace,
		Subsystem: cacheSubsystem,
		Name:      sentBytes,
		Help:      "Total number of bytes served from cache",
		Type:      counterMetric,
	}
}
func (a *Handler) getHealObjectsTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: healMetricNamespace,
		Subsystem: objectsSubsystem,
		Name:      total,
		Help:      "Objects scanned in current self healing run",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getHealObjectsHealTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: healMetricNamespace,
		Subsystem: objectsSubsystem,
		Name:      healTotal,
		Help:      "Objects healed in current self healing run",
		Type:      gaugeMetric,
	}
}

func (a *Handler) getHealObjectsFailTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: healMetricNamespace,
		Subsystem: objectsSubsystem,
		Name:      errorsTotal,
		Help:      "Objects for which healing failed in current self healing run",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getHealLastActivityTimeMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: healMetricNamespace,
		Subsystem: timeSubsystem,
		Name:      lastActivityTime,
		Help:      "Time elapsed (in nano seconds) since last self healing activity. This is set to -1 until initial self heal activity",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getNodeOnlineTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: nodesSubsystem,
		Name:      onlineTotal,
		Help:      "Total number of OpenStor nodes online.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getNodeOfflineTotalMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: clusterMetricNamespace,
		Subsystem: nodesSubsystem,
		Name:      offlineTotal,
		Help:      "Total number of OpenStor nodes offline.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorVersionMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorMetricNamespace,
		Subsystem: softwareSubsystem,
		Name:      versionInfo,
		Help:      "OpenStor Release tag for the server",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorCommitMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: openstorMetricNamespace,
		Subsystem: softwareSubsystem,
		Name:      commitInfo,
		Help:      "Git commit hash for the OpenStor release.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getS3TTFBDistributionMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: s3MetricNamespace,
		Subsystem: timeSubsystem,
		Name:      ttfbDistribution,
		Help:      "Distribution of the time to first byte across API calls.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorFDOpenMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: fileDescriptorSubsystem,
		Name:      openTotal,
		Help:      "Total number of open file descriptors by the OpenStor Server process.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorFDLimitMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: fileDescriptorSubsystem,
		Name:      limitTotal,
		Help:      "Limit on total number of open file descriptors for the OpenStor Server process.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorProcessIOWriteBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: ioSubsystem,
		Name:      writeBytes,
		Help:      "Total bytes written by the process to the underlying storage system, /proc/[pid]/io write_bytes",
		Type:      counterMetric,
	}
}
func (a *Handler) getOpenStorProcessIOReadBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: ioSubsystem,
		Name:      readBytes,
		Help:      "Total bytes read by the process from the underlying storage system, /proc/[pid]/io read_bytes",
		Type:      counterMetric,
	}
}
func (a *Handler) getOpenStorProcessIOWriteCachedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: ioSubsystem,
		Name:      wcharBytes,
		Help:      "Total bytes written by the process to the underlying storage system including page cache, /proc/[pid]/io wchar",
		Type:      counterMetric,
	}
}
func (a *Handler) getOpenStorProcessIOReadCachedBytesMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: ioSubsystem,
		Name:      rcharBytes,
		Help:      "Total bytes read by the process from the underlying storage system including cache, /proc/[pid]/io rchar",
		Type:      counterMetric,
	}
}
func (a *Handler) getOpenStorProcessSysCallRMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: sysCallSubsystem,
		Name:      readTotal,
		Help:      "Total read SysCalls to the kernel. /proc/[pid]/io syscr",
		Type:      counterMetric,
	}
}
func (a *Handler) getOpenStorProcessSysCallWMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: sysCallSubsystem,
		Name:      writeTotal,
		Help:      "Total write SysCalls to the kernel. /proc/[pid]/io syscw",
		Type:      counterMetric,
	}
}
func (a *Handler) getOpenStorGORoutineCountMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: goRoutines,
		Name:      total,
		Help:      "Total number of go routines running.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorProcessStartTimeMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: processSubsystem,
		Name:      startTime,
		Help:      "Start time for OpenStor process per node, time in seconds since Unix epoc.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorProcessUptimeMD() types.MetricDescription {
	return types.MetricDescription{
		Namespace: nodeMetricNamespace,
		Subsystem: processSubsystem,
		Name:      upTime,
		Help:      "Uptime for OpenStor process per node in seconds.",
		Type:      gaugeMetric,
	}
}
func (a *Handler) getOpenStorProcMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "OpenStorProcMetrics",
		cachedRead: a.cachedRead,
		read: func(ctx context.Context) (metrics []types.Metric) {
			if runtime.GOOS == "windows" {
				return nil
			}
			metrics = make([]types.Metric, 0, 20)
			p, err := procfs.Self()
			if err != nil {
				a.proto.Logger.LogOnceIf(ctx, err, nodeMetricNamespace)
				return
			}
			var openFDs int
			openFDs, err = p.FileDescriptorsLen()
			if err != nil {
				a.proto.Logger.LogOnceIf(ctx, err, a.getOpenStorFDOpenMD())
				return
			}
			l, err := p.Limits()
			if err != nil {
				a.proto.Logger.LogOnceIf(ctx, err, a.getOpenStorFDLimitMD())
				return
			}
			io, err := p.IO()
			if err != nil {
				a.proto.Logger.LogOnceIf(ctx, err, ioSubsystem)
				return
			}
			stat, err := p.Stat()
			if err != nil {
				a.proto.Logger.LogOnceIf(ctx, err, processSubsystem)
				return
			}
			startTime, err := stat.StartTime()
			if err != nil {
				a.proto.Logger.LogOnceIf(ctx, err, startTime)
				return
			}

			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorFDOpenMD(),
					Value:       float64(openFDs),
				},
			)
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorFDLimitMD(),
					Value:       float64(l.OpenFiles),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessSysCallRMD(),
					Value:       float64(io.SyscR),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessSysCallWMD(),
					Value:       float64(io.SyscW),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessIOReadBytesMD(),
					Value:       float64(io.ReadBytes),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessIOWriteBytesMD(),
					Value:       float64(io.WriteBytes),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessIOReadCachedBytesMD(),
					Value:       float64(io.RChar),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessIOWriteCachedBytesMD(),
					Value:       float64(io.WChar),
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessStartTimeMD(),
					Value:       startTime,
				})
			metrics = append(metrics,
				types.Metric{
					Description: a.getOpenStorProcessUptimeMD(),
					Value:       time.Since(a.BootTime).Seconds(),
				})
			return
		},
	}
}
func (a *Handler) getGoMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "GoMetrics",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {
			metrics = append(metrics, types.Metric{
				Description: a.getOpenStorGORoutineCountMD(),
				Value:       float64(runtime.NumGoroutine()),
			})
			return
		},
	}
}
func (a *Handler) getS3TTFBMetric() MetricsGroup {
	return MetricsGroup{
		id:         "s3TTFBMetric",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {

			// Read prometheus metric on this channel
			ch := make(chan prometheus.Metric)
			var wg sync.WaitGroup
			wg.Add(1)

			// Read prometheus histogram data and convert it to internal metric data
			go func() {
				defer wg.Done()
				for promMetric := range ch {
					dtoMetric := &dto.Metric{}
					err := promMetric.Write(dtoMetric)
					if err != nil {
						a.proto.Logger.LogIf(a.proto.Context, err)
						return
					}
					h := dtoMetric.GetHistogram()
					for _, b := range h.Bucket {
						labels := make(map[string]string)
						for _, lp := range dtoMetric.GetLabel() {
							labels[*lp.Name] = *lp.Value
						}
						labels["le"] = fmt.Sprintf("%.3f", *b.UpperBound)
						metric := types.Metric{
							Description:    a.getS3TTFBDistributionMD(),
							VariableLabels: labels,
							Value:          float64(b.GetCumulativeCount()),
						}
						metrics = append(metrics, metric)
					}
				}

			}()

			s3api.HTTPRequestsDuration.Collect(ch)
			close(ch)
			wg.Wait()
			return
		},
	}
}

func (a *Handler) getOpenStorVersionMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "OpenStorVersionMetrics",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {
			metrics = append(metrics, types.Metric{
				Description:    a.getOpenStorCommitMD(),
				VariableLabels: map[string]string{"commit": a.proto.Config.CommitID},
			})
			metrics = append(metrics, types.Metric{
				Description:    a.getOpenStorVersionMD(),
				VariableLabels: map[string]string{"version": a.proto.Config.Version},
			})
			return
		},
	}
}

func (a *Handler) getNodeHealthMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "NodeHealthMetrics",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {
			nodesUp, nodesDown := a.Peer.PeerOnlineCount()
			metrics = append(metrics, types.Metric{
				Description: a.getNodeOnlineTotalMD(),
				Value:       float64(nodesUp),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getNodeOfflineTotalMD(),
				Value:       float64(nodesDown),
			})
			return
		},
	}
}

func (a *Handler) getOpenStorHealingMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "openstorHealingMetrics",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {
			metrics = make([]types.Metric, 0, 5)
			if !a.proto.Capabilities.IsErasure {
				return
			}
			bgSeq, exists := a.Heal.BackgroundSequence(types.BgHealingUUID)
			if !exists {
				return
			}

			if bgSeq.LastHealActivity().IsZero() {
				return
			}

			metrics = append(metrics, types.Metric{
				Description: a.getHealLastActivityTimeMD(),
				Value:       float64(time.Since(bgSeq.LastHealActivity())),
			})
			metrics = append(metrics, a.getObjectsScanned(bgSeq)...)
			metrics = append(metrics, a.getScannedItems(bgSeq)...)
			metrics = append(metrics, a.getFailedItems(bgSeq)...)
			return
		},
	}
}

func (a *Handler) getFailedItems(seq HealSequenceMetrics) (m []types.Metric) {
	m = make([]types.Metric, 0, 1)
	for k, v := range seq.HealFailedItemsMap() {
		s := strings.Split(k, ",")
		m = append(m, types.Metric{
			Description: a.getHealObjectsFailTotalMD(),
			VariableLabels: map[string]string{
				"mount_path":    s[0],
				"volume_status": s[1],
			},
			Value: float64(v),
		})
	}
	return
}

func (a *Handler) getScannedItems(seq HealSequenceMetrics) (m []types.Metric) {
	items := seq.HealedItemsMap()
	m = make([]types.Metric, 0, len(items))
	for k, v := range items {
		m = append(m, types.Metric{
			Description:    a.getHealObjectsHealTotalMD(),
			VariableLabels: map[string]string{"type": string(k)},
			Value:          float64(v),
		})
	}
	return
}

func (a *Handler) getObjectsScanned(seq HealSequenceMetrics) (m []types.Metric) {
	items := seq.HealedItemsMap()
	m = make([]types.Metric, 0, len(items))
	for k, v := range seq.ScannedItemsMap() {
		m = append(m, types.Metric{
			Description:    a.getHealObjectsTotalMD(),
			VariableLabels: map[string]string{"type": string(k)},
			Value:          float64(v),
		})
	}
	return
}
func (a *Handler) getHTTPMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "httpMetrics",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {
			httpStats := a.proto.ToServerHTTPStats()
			metrics = make([]types.Metric, 0, 3+
				len(httpStats.CurrentS3Requests.APIStats)+
				len(httpStats.TotalS3Requests.APIStats)+
				len(httpStats.TotalS3Errors.APIStats))
			metrics = append(metrics, types.Metric{
				Description: a.getS3RejectedAuthRequestsTotalMD(),
				Value:       float64(httpStats.TotalS3RejectedAuth),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getS3RejectedTimestampRequestsTotalMD(),
				Value:       float64(httpStats.TotalS3RejectedTime),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getS3RejectedHeaderRequestsTotalMD(),
				Value:       float64(httpStats.TotalS3RejectedHeader),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getS3RejectedInvalidRequestsTotalMD(),
				Value:       float64(httpStats.TotalS3RejectedInvalid),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getS3RequestsInQueueMD(),
				Value:       float64(httpStats.S3RequestsInQueue),
			})
			for api, value := range httpStats.CurrentS3Requests.APIStats {
				metrics = append(metrics, types.Metric{
					Description:    a.getS3RequestsInFlightMD(),
					Value:          float64(value),
					VariableLabels: map[string]string{"api": api},
				})
			}
			for api, value := range httpStats.TotalS3Requests.APIStats {
				metrics = append(metrics, types.Metric{
					Description:    a.getS3RequestsTotalMD(),
					Value:          float64(value),
					VariableLabels: map[string]string{"api": api},
				})
			}
			for api, value := range httpStats.TotalS3Errors.APIStats {
				metrics = append(metrics, types.Metric{
					Description:    a.getS3RequestsErrorsMD(),
					Value:          float64(value),
					VariableLabels: map[string]string{"api": api},
				})
			}
			for api, value := range httpStats.TotalS3Canceled.APIStats {
				metrics = append(metrics, types.Metric{
					Description:    a.getS3RequestsCanceledMD(),
					Value:          float64(value),
					VariableLabels: map[string]string{"api": api},
				})
			}
			return
		},
	}
}

func (a *Handler) getNetworkMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "networkMetrics",
		cachedRead: a.cachedRead,
		read: func(_ context.Context) (metrics []types.Metric) {
			metrics = make([]types.Metric, 0, 10)
			metrics = append(metrics, types.Metric{
				Description: a.getInternodeFailedRequests(),
				Value:       float64(a.proto.LoadAndResetRPCNetworkErrsCounter()),
			})
			connStats := a.proto.ToServerConnStats()
			metrics = append(metrics, types.Metric{
				Description: a.getInterNodeSentBytesMD(),
				Value:       float64(connStats.TotalOutputBytes),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getInterNodeReceivedBytesMD(),
				Value:       float64(connStats.TotalInputBytes),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getS3SentBytesMD(),
				Value:       float64(connStats.S3OutputBytes),
			})
			metrics = append(metrics, types.Metric{
				Description: a.getS3ReceivedBytesMD(),
				Value:       float64(connStats.S3InputBytes),
			})
			return
		},
	}
}

func (a *Handler) getBucketUsageMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "BucketUsageMetrics",
		cachedRead: a.cachedRead,
		read: func(ctx context.Context) (metrics []types.Metric) {
			metrics = make([]types.Metric, 0, 50)
			objLayer := a.proto.NewObjectLayerFn()
			// Service not initialized yet
			if objLayer == nil {
				return
			}

			dataUsageInfo, err := a.XLBridge.LoadDataUsage(ctx, objLayer)
			if err != nil {
				return
			}

			// data usage has not captured any data yet.
			if dataUsageInfo.LastUpdate.IsZero() {
				return
			}

			metrics = append(metrics, types.Metric{
				Description: a.getUsageLastScanActivityMD(),
				Value:       float64(time.Since(dataUsageInfo.LastUpdate)),
			})

			for bucket, usage := range dataUsageInfo.BucketsUsage {
				stat := a.getLatestReplicationStats(bucket, usage)

				metrics = append(metrics, types.Metric{
					Description:    a.getBucketUsageTotalBytesMD(),
					Value:          float64(usage.Size),
					VariableLabels: map[string]string{"bucket": bucket},
				})

				metrics = append(metrics, types.Metric{
					Description:    a.getBucketUsageObjectsTotalMD(),
					Value:          float64(usage.ObjectsCount),
					VariableLabels: map[string]string{"bucket": bucket},
				})

				if stat.HasReplicationUsage() {
					metrics = append(metrics, types.Metric{
						Description:    a.getBucketRepPendingBytesMD(),
						Value:          float64(stat.PendingSize),
						VariableLabels: map[string]string{"bucket": bucket},
					})
					metrics = append(metrics, types.Metric{
						Description:    a.getBucketRepFailedBytesMD(),
						Value:          float64(stat.FailedSize),
						VariableLabels: map[string]string{"bucket": bucket},
					})
					metrics = append(metrics, types.Metric{
						Description:    a.getBucketRepSentBytesMD(),
						Value:          float64(stat.ReplicatedSize),
						VariableLabels: map[string]string{"bucket": bucket},
					})
					metrics = append(metrics, types.Metric{
						Description:    a.getBucketRepReceivedBytesMD(),
						Value:          float64(stat.ReplicaSize),
						VariableLabels: map[string]string{"bucket": bucket},
					})
					metrics = append(metrics, types.Metric{
						Description:    a.getBucketRepPendingOperationsMD(),
						Value:          float64(stat.PendingCount),
						VariableLabels: map[string]string{"bucket": bucket},
					})
					metrics = append(metrics, types.Metric{
						Description:    a.getBucketRepFailedOperationsMD(),
						Value:          float64(stat.FailedCount),
						VariableLabels: map[string]string{"bucket": bucket},
					})
				}

				metrics = append(metrics, types.Metric{
					Description:          a.getBucketObjectDistributionMD(),
					Histogram:            usage.ObjectSizesHistogram,
					HistogramBucketLabel: "range",
					VariableLabels:       map[string]string{"bucket": bucket},
				})

			}
			return
		},
	}
}
func (a *Handler) getLocalStorageMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "localStorageMetrics",
		cachedRead: a.cachedRead,
		read: func(ctx context.Context) (metrics []types.Metric) {
			objLayer := a.proto.NewObjectLayerFn()
			// Service not initialized yet
			if objLayer == nil {
				return
			}

			metrics = make([]types.Metric, 0, 50)
			storageInfo, _ := objLayer.LocalStorageInfo(ctx)
			for _, disk := range storageInfo.Disks {
				metrics = append(metrics, types.Metric{
					Description:    a.getNodeDiskUsedBytesMD(),
					Value:          float64(disk.UsedSpace),
					VariableLabels: map[string]string{"disk": disk.DrivePath},
				})

				metrics = append(metrics, types.Metric{
					Description:    a.getNodeDiskFreeBytesMD(),
					Value:          float64(disk.AvailableSpace),
					VariableLabels: map[string]string{"disk": disk.DrivePath},
				})

				metrics = append(metrics, types.Metric{
					Description:    a.getNodeDiskTotalBytesMD(),
					Value:          float64(disk.TotalSpace),
					VariableLabels: map[string]string{"disk": disk.DrivePath},
				})
			}
			return
		},
	}
}
func (a *Handler) getClusterStorageMetrics() MetricsGroup {
	return MetricsGroup{
		id:         "ClusterStorageMetrics",
		cachedRead: a.cachedRead,
		read: func(ctx context.Context) (metrics []types.Metric) {
			objLayer := a.proto.NewObjectLayerFn()
			// Service not initialized yet
			if objLayer == nil {
				return
			}

			// Fetch disk space info, ignore errors
			metrics = make([]types.Metric, 0, 10)
			storageInfo, _ := objLayer.StorageInfo(ctx)
			onlineDisks, offlineDisks := types.GetOnlineOfflineDisksStats(storageInfo.Disks)
			totalDisks := onlineDisks.Merge(offlineDisks)

			metrics = append(metrics, types.Metric{
				Description: a.getClusterCapacityTotalBytesMD(),
				Value:       float64(a.proto.GetTotalCapacity(storageInfo.Disks)),
			})

			metrics = append(metrics, types.Metric{
				Description: a.getClusterCapacityFreeBytesMD(),
				Value:       float64(a.proto.GetTotalCapacityFree(storageInfo.Disks)),
			})

			metrics = append(metrics, types.Metric{
				Description: a.getClusterCapacityUsageBytesMD(),
				Value:       a.proto.GetTotalUsableCapacity(storageInfo.Disks, storageInfo),
			})

			metrics = append(metrics, types.Metric{
				Description: a.getClusterCapacityUsageFreeBytesMD(),
				Value:       a.proto.GetTotalUsableCapacityFree(storageInfo.Disks, storageInfo),
			})

			metrics = append(metrics, types.Metric{
				Description: a.getClusterDisksOfflineTotalMD(),
				Value:       float64(offlineDisks.Sum()),
			})

			metrics = append(metrics, types.Metric{
				Description: a.getClusterDisksOnlineTotalMD(),
				Value:       float64(onlineDisks.Sum()),
			})

			metrics = append(metrics, types.Metric{
				Description: a.getClusterDisksTotalMD(),
				Value:       float64(totalDisks.Sum()),
			})
			return
		},
	}
}

type openstorClusterCollector struct {
	desc  *prometheus.Desc
	proto *Handler
}

func (a *Handler) newOpenStorClusterCollector() *openstorClusterCollector {
	return &openstorClusterCollector{
		desc:  prometheus.NewDesc("openstor_stats", "Statistics exposed by OpenStor server", nil, nil),
		proto: a,
	}
}

// Describe sends the super-set of all possible descriptors of metrics
func (c *openstorClusterCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

// Collect is called by the Prometheus registry when collecting metrics.
func (c *openstorClusterCollector) Collect(out chan<- prometheus.Metric) {

	var wg sync.WaitGroup
	publish := func(in <-chan types.Metric) {
		defer wg.Done()
		for metric := range in {
			labels, values := c.proto.getOrderedLabelValueArrays(metric.VariableLabels)
			if metric.Description.Type == histogramMetric {
				if metric.Histogram == nil {
					continue
				}
				for k, v := range metric.Histogram {
					l := append(labels, metric.HistogramBucketLabel)
					lv := append(values, k)
					out <- prometheus.MustNewConstMetric(
						prometheus.NewDesc(
							prometheus.BuildFQName(string(metric.Description.Namespace),
								string(metric.Description.Subsystem),
								string(metric.Description.Name)),
							metric.Description.Help,
							l,
							metric.StaticLabels,
						),
						prometheus.GaugeValue,
						float64(v),
						lv...)
				}
				continue
			}
			metricType := prometheus.GaugeValue
			switch metric.Description.Type {
			case counterMetric:
				metricType = prometheus.CounterValue
			}
			toPost := prometheus.MustNewConstMetric(
				prometheus.NewDesc(
					prometheus.BuildFQName(string(metric.Description.Namespace),
						string(metric.Description.Subsystem),
						string(metric.Description.Name)),
					metric.Description.Help,
					labels,
					metric.StaticLabels,
				),
				metricType,
				metric.Value,
				values...)
			out <- toPost
		}
	}

	// Call peer api to fetch metrics
	peerCh := c.proto.Peer.GetClusterMetrics(c.proto.proto.Context)
	selfCh := c.proto.ReportMetrics(c.proto.proto.Context, c.proto.GetAllGenerators)
	wg.Add(2)
	go publish(peerCh)
	go publish(selfCh)
	wg.Wait()
}

// ReportMetrics reports serialized metrics to the channel passed for the metrics generated.
func (a *Handler) ReportMetrics(ctx context.Context, generators func() []MetricsGenerator) <-chan types.Metric {
	ch := make(chan types.Metric)
	go func() {
		defer close(ch)
		a.populateAndPublish(generators, func(m types.Metric) bool {
			if m.VariableLabels == nil {
				m.VariableLabels = make(map[string]string)
			}
			m.VariableLabels[serverName] = a.proto.Config.LocalNodeName
			for {
				select {
				case ch <- m:
					return true
				case <-ctx.Done():
					return false
				}
			}
		})
	}()
	return ch
}

// openstorCollectorV2 is the Custom Collector
type openstorCollectorV2 struct {
	generator func() []MetricsGenerator
	desc      *prometheus.Desc
	proto     *Handler
}

// Describe sends the super-set of all possible descriptors of metrics
func (c *openstorCollectorV2) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.desc
}

// populateAndPublish populates and then publishes the metrics generated by the generator function.
func (a *Handler) populateAndPublish(generatorFn func() []MetricsGenerator, publish func(m types.Metric) bool) {
	generators := generatorFn()
	for _, g := range generators {
		metricsGroup := g()
		metrics := metricsGroup.cachedRead(a.proto.Context, &metricsGroup)
		for _, metric := range metrics {
			if !publish(metric) {
				return
			}
		}
	}
}

// Collect is called by the Prometheus registry when collecting metrics.
func (c *openstorCollectorV2) Collect(ch chan<- prometheus.Metric) {

	// Expose OpenStor's version information
	s3api.OpenStorVersionInfo.WithLabelValues(c.proto.proto.Config.Version, c.proto.proto.Config.CommitID).Set(1.0)

	c.proto.populateAndPublish(c.generator, func(metric types.Metric) bool {
		labels, values := c.proto.getOrderedLabelValueArrays(metric.VariableLabels)
		values = append(values, c.proto.proto.Config.LocalNodeName)
		labels = append(labels, serverName)

		if metric.Description.Type == histogramMetric {
			if metric.Histogram == nil {
				return true
			}
			for k, v := range metric.Histogram {
				labels = append(labels, metric.HistogramBucketLabel)
				values = append(values, k)
				ch <- prometheus.MustNewConstMetric(
					prometheus.NewDesc(
						prometheus.BuildFQName(string(metric.Description.Namespace),
							string(metric.Description.Subsystem),
							string(metric.Description.Name)),
						metric.Description.Help,
						labels,
						metric.StaticLabels,
					),
					prometheus.GaugeValue,
					float64(v),
					values...)
			}
			return true
		}

		metricType := prometheus.GaugeValue
		switch metric.Description.Type {
		case counterMetric:
			metricType = prometheus.CounterValue
		}
		ch <- prometheus.MustNewConstMetric(
			prometheus.NewDesc(
				prometheus.BuildFQName(string(metric.Description.Namespace),
					string(metric.Description.Subsystem),
					string(metric.Description.Name)),
				metric.Description.Help,
				labels,
				metric.StaticLabels,
			),
			metricType,
			metric.Value,
			values...)
		return true
	})
}

func (a *Handler) getOrderedLabelValueArrays(labelsWithValue map[string]string) (labels, values []string) {
	labels = make([]string, 0)
	values = make([]string, 0)
	for l, v := range labelsWithValue {
		labels = append(labels, l)
		values = append(values, v)
	}
	return
}

// newOpenStorCollectorV2 describes the collector
// and returns reference of openstorCollector for version 2
// It creates the Prometheus Description which is used
// to define types.Metric and  help string
func (a *Handler) newOpenStorCollectorV2(generator func() []MetricsGenerator) *openstorCollectorV2 {
	return &openstorCollectorV2{
		generator: generator,
		desc:      prometheus.NewDesc("openstor_stats", "Statistics exposed by OpenStor server", nil, nil),
		proto:     a,
	}
}

func (a *Handler) metricsServerHandler() http.Handler {

	registry := prometheus.NewRegistry()

	// Report all other metrics
	err := registry.Register(a.newOpenStorClusterCollector())
	if err != nil {
		a.proto.Logger.CriticalIf(a.proto.Context, err)
	}
	// DefaultGatherers include golang metrics and process metrics.
	gatherers := prometheus.Gatherers{
		registry,
	}
	// Delegate http serving to Prometheus client library, which will call collector.Collect.
	return promhttp.InstrumentMetricHandler(
		registry,
		promhttp.HandlerFor(gatherers,
			promhttp.HandlerOpts{
				ErrorHandling: promhttp.ContinueOnError,
			}),
	)
}

func (a *Handler) metricsNodeHandler() http.Handler {
	registry := prometheus.NewRegistry()

	err := registry.Register(a.newOpenStorCollectorV2(a.GetSingleNodeGenerators))
	if err != nil {
		a.proto.Logger.CriticalIf(a.proto.Context, err)
	}
	err = registry.Register(prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{
		Namespace:    openstorNamespace,
		ReportErrors: true,
	}))
	if err != nil {
		a.proto.Logger.CriticalIf(a.proto.Context, err)
	}
	err = registry.Register(prometheus.NewGoCollector())
	if err != nil {
		a.proto.Logger.CriticalIf(a.proto.Context, err)
	}
	gatherers := prometheus.Gatherers{
		registry,
	}
	// Delegate http serving to Prometheus client library, which will call collector.Collect.
	return promhttp.InstrumentMetricHandler(
		registry,
		promhttp.HandlerFor(gatherers,
			promhttp.HandlerOpts{
				ErrorHandling: promhttp.ContinueOnError,
			}),
	)
}
