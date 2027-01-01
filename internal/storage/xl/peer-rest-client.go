/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package xl

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	stdhttp "net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	health "github.com/openstor/openstor-sdk/v8/pkg/admin/health"
	"github.com/openstor/openstor/internal/healthconvert"

	"github.com/openstor/openstor-sdk/v8/pkg/set"

	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"

	"github.com/dustin/go-humanize"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/rest"
	http "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/event"
	xnet "github.com/openstor/openstor/pkg/net"
	"github.com/tinylib/msgp/msgp"
)

// client to talk to peer Nodes.
type PeerRESTClient struct {
	Host       *xnet.Host
	RestClient *rest.Client
	rt         *Runtime
}

func (client *PeerRESTClient) ctx() context.Context {
	if client != nil && client.rt != nil {
		return client.rt.context()
	}
	return context.Background()
}

func (client *PeerRESTClient) logIf(ctx context.Context, err error) {
	if client != nil && client.rt != nil {
		client.rt.logIf(ctx, err)
	}
}

// Wrapper to restClient.Call to handle network errors, in case of network error the connection is marked disconnected
// permanently. The only way to restore the connection is at the xl-sets layer by xlsets.monitorAndConnectEndpoints()
// after verifying format.json
func (client *PeerRESTClient) call(method string, values url.Values, body io.Reader, length int64) (respBody io.ReadCloser, err error) {
	return client.callWithContext(client.ctx(), method, values, body, length)
}

// Wrapper to restClient.Call to handle network errors, in case of network error the connection is marked disconnected
// permanently. The only way to restore the connection is at the xl-sets layer by xlsets.monitorAndConnectEndpoints()
// after verifying format.json
func (client *PeerRESTClient) callWithContext(ctx context.Context, method string, values url.Values, body io.Reader, length int64) (respBody io.ReadCloser, err error) {
	if values == nil {
		values = make(url.Values)
	}

	respBody, err = client.RestClient.Call(ctx, method, values, body, length)
	if err == nil {
		return respBody, nil
	}

	return nil, err
}

// Stringer provides a canonicalized representation of node.
func (client *PeerRESTClient) String() string {
	return client.Host.String()
}

// IsOnline returns true if the peer client is online.
func (client *PeerRESTClient) IsOnline() bool {
	return client.RestClient.IsOnline()
}

// Close - marks the client as closed.
func (client *PeerRESTClient) Close() error {
	client.RestClient.Close()
	return nil
}

// GetLocks - fetch older locks for a remote node.
func (client *PeerRESTClient) GetLocks() (lockMap map[string][]storagelock.LockRequesterInfo, err error) {
	respBody, err := client.call(PeerRESTMethodGetLocks, nil, nil, -1)
	if err != nil {
		return
	}
	lockMap = map[string][]storagelock.LockRequesterInfo{}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&lockMap)
	return lockMap, err
}

// ServerInfo - fetch server information for a remote node.
func (client *PeerRESTClient) ServerInfo() (info admin.ServerProperties, err error) {
	respBody, err := client.call(PeerRESTMethodServerInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

type networkOverloadedErr struct{}

func (n networkOverloadedErr) Error() string {
	return "network overloaded"
}

type nullReader struct{}

func (r *nullReader) Read(b []byte) (int, error) {
	return len(b), nil
}

func (client *PeerRESTClient) doNetTest(ctx context.Context, dataSize int64, threadCount uint) (info health.NetPerfInfo, err error) {
	var mu sync.Mutex // mutex used to protect these slices in go-routines
	latencies := []float64{}
	throughputs := []float64{}

	buflimiter := make(chan struct{}, threadCount)
	errChan := make(chan error, threadCount)

	var totalTransferred int64

	// ensure enough samples to obtain normal distribution
	maxSamples := int(10 * threadCount)

	innerCtx, cancel := context.WithCancel(ctx)

	slowSamples := int32(0)
	maxSlowSamples := int32(maxSamples / 20)
	slowSample := func() {
		if slowSamples > maxSlowSamples { // 5% of total
			return
		}
		if atomic.AddInt32(&slowSamples, 1) >= maxSlowSamples {
			errChan <- networkOverloadedErr{}
			cancel()
		}
	}

	var wg sync.WaitGroup
	finish := func() {
		<-buflimiter
		wg.Done()
	}

	for i := 0; i < maxSamples; i++ {
		select {
		case <-ctx.Done():
			return info, ctx.Err()
		case err = <-errChan:
		case buflimiter <- struct{}{}:
			wg.Add(1)

			if innerCtx.Err() != nil {
				finish()
				continue
			}

			go func(_ int) {
				start := time.Now()
				before := atomic.LoadInt64(&totalTransferred)

				ctx, cancel := context.WithTimeout(innerCtx, 10*time.Second)
				defer cancel()

				progress := io.LimitReader(&nullReader{}, dataSize)

				// Turn off healthCheckFn for health tests to cater for higher load on the peers.
				clnt := NewPeerRESTClient(client.rt, client.Host)
				clnt.RestClient.HealthCheckFn = nil

				respBody, err := clnt.callWithContext(ctx, PeerRESTMethodNetInfo, nil, progress, dataSize)
				if err != nil {
					if errors.Is(err, context.DeadlineExceeded) {
						slowSample()
						finish()
						return
					}

					errChan <- err
					finish()
					return
				}
				http.DrainBody(respBody)

				finish()
				atomic.AddInt64(&totalTransferred, dataSize)
				after := atomic.LoadInt64(&totalTransferred)
				end := time.Now()

				latency := end.Sub(start).Seconds()

				if latency > maxLatencyForSizeThreads(dataSize, threadCount) {
					slowSample()
				}

				/* Throughput = (total data transferred across all threads / time taken) */
				throughput := float64((after - before)) / latency

				// Protect updating latencies and throughputs slices from
				// multiple go-routines.
				mu.Lock()
				latencies = append(latencies, latency)
				throughputs = append(throughputs, throughput)
				mu.Unlock()
			}(i)
		}
	}
	wg.Wait()

	if err != nil {
		return info, err
	}

	latency, throughput, err := xnet.ComputePerfStats(latencies, throughputs)
	info = health.NetPerfInfo{
		Latency:    healthconvert.JSON[health.Latency](latency),
		Throughput: healthconvert.JSON[health.Throughput](throughput),
	}
	return info, err

}

func maxLatencyForSizeThreads(size int64, threadCount uint) float64 {
	Gbit100 := 12.5 * float64(humanize.GiByte)
	Gbit40 := 5.00 * float64(humanize.GiByte)
	Gbit25 := 3.25 * float64(humanize.GiByte)
	Gbit10 := 1.25 * float64(humanize.GiByte)
	// Gbit1 := 0.25 * float64(humanize.GiByte)

	// Given the current defaults, each combination of size/thread
	// is supposed to fully saturate the intended pipe when all threads are active
	// i.e. if the test is performed in a perfectly controlled environment, i.e. without
	// CPU scheduling latencies and/or network jitters, then all threads working
	// simultaneously should result in each of them completing in 1s
	//
	// In reality, I've assumed a normal distribution of latency with expected mean of 1s and min of 0s
	// Then, 95% of threads should complete within 2 seconds (2 std. deviations from the mean). The 2s comes
	// from fitting the normal curve such that the mean is 1.
	//
	// i.e. we expect that no more than 5% of threads to take longer than 2s to push the data.
	//
	// throughput  |  max latency
	//   100 Gbit  |  2s
	//    40 Gbit  |  2s
	//    25 Gbit  |  2s
	//    10 Gbit  |  2s
	//     1 Gbit  |  inf

	throughput := float64(size * int64(threadCount))
	if throughput >= Gbit100 {
		return 2.0
	} else if throughput >= Gbit40 {
		return 2.0
	} else if throughput >= Gbit25 {
		return 2.0
	} else if throughput >= Gbit10 {
		return 2.0
	}
	return math.MaxFloat64
}

// NetInfo - fetch Net information for a remote node.
func (client *PeerRESTClient) NetInfo(ctx context.Context) (info health.NetPerfInfo, err error) {

	// 100 Gbit ->  256 MiB  *  50 threads
	// 40 Gbit  ->  256 MiB  *  20 threads
	// 25 Gbit  ->  128 MiB  *  25 threads
	// 10 Gbit  ->  128 MiB  *  10 threads
	// 1 Gbit   ->  64  MiB  *  2  threads

	type step struct {
		size    int64
		threads uint
	}
	steps := []step{
		{ // 100 Gbit
			size:    256 * humanize.MiByte,
			threads: 50,
		},
		{ // 40 Gbit
			size:    256 * humanize.MiByte,
			threads: 20,
		},
		{ // 25 Gbit
			size:    128 * humanize.MiByte,
			threads: 25,
		},
		{ // 10 Gbit
			size:    128 * humanize.MiByte,
			threads: 10,
		},
		{ // 1 Gbit
			size:    64 * humanize.MiByte,
			threads: 2,
		},
	}

	for i := range steps {
		size := steps[i].size
		threads := steps[i].threads

		if info, err = client.doNetTest(ctx, size, threads); err != nil {
			if err == (networkOverloadedErr{}) {
				continue
			}

			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				continue
			}
		}
		return info, err
	}
	return info, err
}

// DispatchNetInfo - dispatch other nodes to run Net info.
func (client *PeerRESTClient) DispatchNetInfo(ctx context.Context) (info health.ServerNetHealthInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodDispatchNetInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	waitReader, err := WaitForHTTPResponse(respBody)
	if err != nil {
		return
	}
	err = gob.NewDecoder(waitReader).Decode(&info)
	return
}

// DriveInfo - fetch Drive information for a remote node.
func (client *PeerRESTClient) DriveInfo(ctx context.Context) (info health.ServerDrivesInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodDriveInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

// CPUInfo - fetch CPU information for a remote node.
func (client *PeerRESTClient) CPUInfo(ctx context.Context) (info health.ServerCPUInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodCPUInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

// DiskHwInfo - fetch Disk HW information for a remote node.
func (client *PeerRESTClient) DiskHwInfo(ctx context.Context) (info health.ServerDiskHwInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodDiskHwInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

// OsInfo - fetch OS information for a remote node.
func (client *PeerRESTClient) OsInfo(ctx context.Context) (info health.ServerOsInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodOsInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

// MemInfo - fetch Memory information for a remote node.
func (client *PeerRESTClient) MemInfo(ctx context.Context) (info health.ServerMemInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodMemInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

// ProcInfo - fetch Process information for a remote node.
func (client *PeerRESTClient) ProcInfo(ctx context.Context) (info health.ServerProcInfo, err error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodProcInfo, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&info)
	return info, err
}

// StartProfiling - Issues profiling command on the peer node.
func (client *PeerRESTClient) StartProfiling(profiler string) error {
	values := make(url.Values)
	values.Set(PeerRESTProfiler, profiler)
	respBody, err := client.call(PeerRESTMethodStartProfiling, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// DownloadProfileData - download profiled data from a remote node.
func (client *PeerRESTClient) DownloadProfileData() (data map[string][]byte, err error) {
	respBody, err := client.call(PeerRESTMethodDownloadProfilingData, nil, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	err = gob.NewDecoder(respBody).Decode(&data)
	return data, err
}

// GetBucketStats - load bucket statistics
func (client *PeerRESTClient) GetBucketStats(bucket string) (BucketStats, error) {
	values := make(url.Values)
	values.Set(PeerRESTBucket, bucket)
	respBody, err := client.call(PeerRESTMethodGetBucketStats, values, nil, -1)
	if err != nil {
		return BucketStats{}, err
	}

	var bs BucketStats
	defer http.DrainBody(respBody)
	return bs, msgp.Decode(respBody, &bs)
}

// LoadBucketMetadata - load bucket metadata
func (client *PeerRESTClient) LoadBucketMetadata(bucket string) error {
	return client.LoadBucketMetadataWithContext(client.ctx(), bucket)
}

func (client *PeerRESTClient) LoadBucketMetadataWithContext(ctx context.Context, bucket string) error {
	values := make(url.Values)
	values.Set(PeerRESTBucket, bucket)
	respBody, err := client.callWithContext(ctx, PeerRESTMethodLoadBucketMetadata, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// DeleteBucketMetadata - Delete bucket metadata
func (client *PeerRESTClient) DeleteBucketMetadata(bucket string) error {
	values := make(url.Values)
	values.Set(PeerRESTBucket, bucket)
	respBody, err := client.call(PeerRESTMethodDeleteBucketMetadata, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// CycleServerBloomFilter will cycle the bloom filter to start recording to index y if not already.
// The response will contain a bloom filter starting at index x up to, but not including index y.
// If y is 0, the response will not update y, but return the currently recorded information
// from the current x to y-1.
func (client *PeerRESTClient) CycleServerBloomFilter(ctx context.Context, req types.BloomFilterRequest) (*types.BloomFilterResponse, error) {
	var reader bytes.Buffer
	err := gob.NewEncoder(&reader).Encode(req)
	if err != nil {
		return nil, err
	}
	respBody, err := client.callWithContext(ctx, PeerRESTMethodCycleBloom, nil, &reader, -1)
	if err != nil {
		return nil, err
	}
	var resp types.BloomFilterResponse
	defer http.DrainBody(respBody)
	return &resp, gob.NewDecoder(respBody).Decode(&resp)
}

// DeletePolicy - delete a specific canned policy.
func (client *PeerRESTClient) DeletePolicy(policyName string) (err error) {
	values := make(url.Values)
	values.Set(PeerRESTPolicy, policyName)

	respBody, err := client.call(PeerRESTMethodDeletePolicy, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	return nil
}

// LoadPolicy - reload a specific canned policy.
func (client *PeerRESTClient) LoadPolicy(policyName string) (err error) {
	values := make(url.Values)
	values.Set(PeerRESTPolicy, policyName)

	respBody, err := client.call(PeerRESTMethodLoadPolicy, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	return nil
}

// LoadPolicyMapping - reload a specific policy mapping
func (client *PeerRESTClient) LoadPolicyMapping(userOrGroup string, isGroup bool) error {
	values := make(url.Values)
	values.Set(PeerRESTUserOrGroup, userOrGroup)
	if isGroup {
		values.Set(PeerRESTIsGroup, "")
	}

	respBody, err := client.call(PeerRESTMethodLoadPolicyMapping, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// DeleteUser - delete a specific user.
func (client *PeerRESTClient) DeleteUser(accessKey string) (err error) {
	values := make(url.Values)
	values.Set(PeerRESTUser, accessKey)

	respBody, err := client.call(PeerRESTMethodDeleteUser, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	return nil
}

// DeleteServiceAccount - delete a specific service account.
func (client *PeerRESTClient) DeleteServiceAccount(accessKey string) (err error) {
	values := make(url.Values)
	values.Set(PeerRESTUser, accessKey)

	respBody, err := client.call(PeerRESTMethodDeleteServiceAccount, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	return nil
}

// InvalidateTempWithContext sends one generation-checked temporary credential
// invalidation to a peer.
func (client *PeerRESTClient) InvalidateTempWithContext(ctx context.Context, accessKey, generation string, revision uint64) error {
	values := make(url.Values)
	values.Set(PeerRESTUser, accessKey)
	values.Set(PeerRESTSessionGeneration, generation)
	values.Set(PeerRESTRevision, strconv.FormatUint(revision, 10))
	respBody, err := client.callWithContext(ctx, PeerRESTMethodInvalidateTemp, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// InvalidateParentWithContext sends a parent/root/provider generation mutation
// to a peer.
func invalidateParentValues(parentKind, parentUser, providerID, parentEpoch string, revision uint64) url.Values {
	values := make(url.Values)
	values.Set(PeerRESTParentKind, parentKind)
	values.Set(PeerRESTParentUser, parentUser)
	values.Set(PeerRESTProviderID, providerID)
	values.Set(PeerRESTRevision, strconv.FormatUint(revision, 10))
	if parentEpoch != "" {
		values.Set(PeerRESTParentEpoch, parentEpoch)
	}
	return values
}

// InvalidateParentWithContext sends a parent generation invalidation to a peer.
func (client *PeerRESTClient) InvalidateParentWithContext(ctx context.Context, parentKind, parentUser, providerID, parentEpoch string, revision uint64) error {
	values := invalidateParentValues(parentKind, parentUser, providerID, parentEpoch, revision)
	respBody, err := client.callWithContext(ctx, PeerRESTMethodInvalidateParent, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// LoadUser - reload a specific user.
func (client *PeerRESTClient) LoadUser(accessKey string, temp bool) error {
	return client.LoadUserWithContext(client.ctx(), accessKey, temp)
}

func (client *PeerRESTClient) LoadUserWithContext(ctx context.Context, accessKey string, temp bool) (err error) {
	values := make(url.Values)
	values.Set(PeerRESTUser, accessKey)
	values.Set(PeerRESTUserTemp, strconv.FormatBool(temp))

	respBody, err := client.callWithContext(ctx, PeerRESTMethodLoadUser, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	return nil
}

// LoadServiceAccount - reload a specific service account.
func (client *PeerRESTClient) LoadServiceAccount(accessKey string) (err error) {
	values := make(url.Values)
	values.Set(PeerRESTUser, accessKey)

	respBody, err := client.call(PeerRESTMethodLoadServiceAccount, values, nil, -1)
	if err != nil {
		return
	}
	defer http.DrainBody(respBody)
	return nil
}

// LoadGroup - send load group command to peers.
func (client *PeerRESTClient) LoadGroup(group string) error {
	values := make(url.Values)
	values.Set(PeerRESTGroup, group)
	respBody, err := client.call(PeerRESTMethodLoadGroup, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// SignalService - sends signal to peer nodes.
func (client *PeerRESTClient) SignalService(sig int) error {
	values := make(url.Values)
	values.Set(PeerRESTSignal, strconv.Itoa(sig))
	respBody, err := client.call(PeerRESTMethodSignalService, values, nil, -1)
	if err != nil {
		return err
	}
	defer http.DrainBody(respBody)
	return nil
}

// BackgroundHealStatus implements the exported API.
func (client *PeerRESTClient) BackgroundHealStatus() (admin.BgHealState, error) {
	respBody, err := client.call(PeerRESTMethodBackgroundHealStatus, nil, nil, -1)
	if err != nil {
		return admin.BgHealState{}, err
	}
	defer http.DrainBody(respBody)

	state := admin.BgHealState{}
	err = gob.NewDecoder(respBody).Decode(&state)
	return state, err
}

// GetLocalDiskIDs - get a peer's local disks' IDs.
func (client *PeerRESTClient) GetLocalDiskIDs(ctx context.Context) (diskIDs []string) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodGetLocalDiskIDs, nil, nil, -1)
	if err != nil {
		client.logIf(ctx, err)
		return nil
	}
	defer http.DrainBody(respBody)
	if err = gob.NewDecoder(respBody).Decode(&diskIDs); err != nil {
		client.logIf(ctx, err)
		return nil
	}
	return diskIDs
}

// GetMetacacheListing - get a new or existing metacache.
func (client *PeerRESTClient) GetMetacacheListing(ctx context.Context, o metacache.ListPathOptions) (*metacache.Cache, error) {
	var reader bytes.Buffer
	err := gob.NewEncoder(&reader).Encode(o)
	if err != nil {
		return nil, err
	}
	respBody, err := client.callWithContext(ctx, PeerRESTMethodGetMetacacheListing, nil, &reader, int64(reader.Len()))
	if err != nil {
		client.logIf(ctx, err)
		return nil, err
	}
	var resp metacache.Cache
	defer http.DrainBody(respBody)
	return &resp, msgp.Decode(respBody, &resp)
}

// UpdateMetacacheListing - update an existing metacache.Cache it will unconditionally be updated to the new state.
func (client *PeerRESTClient) UpdateMetacacheListing(ctx context.Context, m metacache.Cache) (metacache.Cache, error) {
	b, err := m.MarshalMsg(nil)
	if err != nil {
		return m, err
	}
	respBody, err := client.callWithContext(ctx, PeerRESTMethodUpdateMetacacheListing, nil, bytes.NewBuffer(b), int64(len(b)))
	if err != nil {
		client.logIf(ctx, err)
		return m, err
	}
	defer http.DrainBody(respBody)
	var resp metacache.Cache
	return resp, msgp.Decode(respBody, &resp)

}

func (client *PeerRESTClient) doTrace(traceCh chan interface{}, doneCh <-chan struct{}, traceOpts admin.ServiceTraceOpts) {
	values := make(url.Values)
	values.Set(PeerRESTTraceErr, strconv.FormatBool(traceOpts.OnlyErrors))
	values.Set(PeerRESTTraceS3, strconv.FormatBool(traceOpts.S3))
	values.Set(PeerRESTTraceStorage, strconv.FormatBool(traceOpts.Storage))
	values.Set(PeerRESTTraceOS, strconv.FormatBool(traceOpts.OS))
	values.Set(PeerRESTTraceInternal, strconv.FormatBool(traceOpts.Internal))
	values.Set(PeerRESTTraceThreshold, traceOpts.Threshold.String())

	// To cancel the REST request in case doneCh gets closed.
	ctx, cancel := context.WithCancel(client.ctx())

	cancelCh := make(chan struct{})
	defer close(cancelCh)
	go func() {
		select {
		case <-doneCh:
		case <-cancelCh:
			// There was an error in the REST request.
		}
		cancel()
	}()

	respBody, err := client.callWithContext(ctx, PeerRESTMethodTrace, values, nil, -1)
	defer http.DrainBody(respBody)

	if err != nil {
		return
	}

	dec := gob.NewDecoder(respBody)
	for {
		var info admin.TraceInfo
		if err = dec.Decode(&info); err != nil {
			return
		}
		if len(info.NodeName) > 0 {
			select {
			case traceCh <- info:
			default:
				// Do not block on slow receivers.
			}
		}
	}
}

func (client *PeerRESTClient) doListen(listenCh chan interface{}, doneCh <-chan struct{}, v url.Values) {
	// To cancel the REST request in case doneCh gets closed.
	ctx, cancel := context.WithCancel(client.ctx())

	cancelCh := make(chan struct{})
	defer close(cancelCh)
	go func() {
		select {
		case <-doneCh:
		case <-cancelCh:
			// There was an error in the REST request.
		}
		cancel()
	}()

	respBody, err := client.callWithContext(ctx, PeerRESTMethodListen, v, nil, -1)
	defer http.DrainBody(respBody)

	if err != nil {
		return
	}

	dec := gob.NewDecoder(respBody)
	for {
		var ev event.Event
		if err := dec.Decode(&ev); err != nil {
			return
		}
		if len(ev.EventVersion) > 0 {
			select {
			case listenCh <- ev:
			default:
				// Do not block on slow receivers.
			}
		}
	}
}

// Listen - listen on peers.
func (client *PeerRESTClient) Listen(listenCh chan interface{}, doneCh <-chan struct{}, v url.Values) {
	go func() {
		for {
			client.doListen(listenCh, doneCh, v)
			select {
			case <-doneCh:
				return
			default:
				// There was error in the REST request, retry after sometime as probably the peer is down.
				time.Sleep(5 * time.Second)
			}
		}
	}()
}

// Trace - send http trace request to peer nodes
func (client *PeerRESTClient) Trace(traceCh chan interface{}, doneCh <-chan struct{}, traceOpts admin.ServiceTraceOpts) {
	go func() {
		for {
			client.doTrace(traceCh, doneCh, traceOpts)
			select {
			case <-doneCh:
				return
			default:
				// There was error in the REST request, retry after sometime as probably the peer is down.
				time.Sleep(5 * time.Second)
			}
		}
	}()
}

// ConsoleLog - sends request to peer nodes to get console logs
func (client *PeerRESTClient) ConsoleLog(logCh chan interface{}, doneCh <-chan struct{}) {
	go func() {
		for {
			// get cancellation context to properly unsubscribe peers
			ctx, cancel := context.WithCancel(client.ctx())
			respBody, err := client.callWithContext(ctx, PeerRESTMethodLog, nil, nil, -1)
			if err != nil {
				// Retry the failed request.
				time.Sleep(5 * time.Second)
			} else {
				dec := gob.NewDecoder(respBody)

				go func() {
					<-doneCh
					cancel()
				}()

				for {
					var log admin.LogInfo
					if err = dec.Decode(&log); err != nil {
						break
					}
					select {
					case logCh <- log:
					default:
					}
				}
			}

			select {
			case <-doneCh:
				cancel()
				http.DrainBody(respBody)
				return
			default:
				// There was error in the REST request, retry.
			}
		}
	}()
}

func endpointServerPoolsHostsSorted(rt *Runtime, l types.EndpointServerPools) []*xnet.Host {
	allSet := set.NewStringSet()
	var local string
	localPort := ""
	if rt != nil && rt.LocalPort != nil {
		localPort = rt.LocalPort()
	}
	for _, ep := range l {
		for _, endpoint := range ep.Endpoints {
			if endpoint.Type() != types.URLEndpointType {
				continue
			}
			peer := endpoint.Host
			if endpoint.IsLocal {
				if _, port, err := net.SplitHostPort(peer); err == nil && port == localPort {
					local = peer
				}
			}
			allSet.Add(peer)
		}
	}
	peers := allSet.ToSlice()
	sort.Strings(peers)
	hosts := make([]*xnet.Host, len(peers))
	for i, hostStr := range peers {
		if hostStr == local {
			continue
		}
		host, err := xnet.ParseHost(hostStr)
		if err != nil {
			if rt != nil {
				rt.logIf(rt.context(), err)
			}
			continue
		}
		hosts[i] = host
	}
	return hosts
}

func clientOrRuntimeLog(rt *Runtime, err error) {
	if rt != nil {
		rt.logIf(rt.context(), err)
	}
}

// NewPeerRestClients creates new peer clients.
// The two slices will point to the same clients,
// but 'all' will contain nil entry for local client.
// The 'all' slice will be in the same order across the cluster.
func NewPeerRestClients(rt *Runtime, endpoints types.EndpointServerPools) (remote, all []*PeerRESTClient) {
	if rt == nil || !rt.isDistErasure() {
		// Only useful in distributed setups
		return nil, nil
	}
	hosts := endpointServerPoolsHostsSorted(rt, endpoints)
	remote = make([]*PeerRESTClient, 0, len(hosts))
	all = make([]*PeerRESTClient, len(hosts))
	for i, host := range hosts {
		if host == nil {
			continue
		}
		all[i] = NewPeerRESTClient(rt, host)
		remote = append(remote, all[i])
	}
	if len(all) != len(remote)+1 {
		clientOrRuntimeLog(rt, fmt.Errorf("WARNING: Expected number of all hosts (%v) to be remote +1 (%v)", len(all), len(remote)))
	}
	return remote, all
}

// NewPeerRESTClient returns a peer rest client.
func NewPeerRESTClient(rt *Runtime, peer *xnet.Host) *PeerRESTClient {
	scheme := "http"
	if rt != nil && rt.IsTLS != nil && rt.IsTLS() {
		scheme = "https"
	}

	serverURL := &url.URL{
		Scheme: scheme,
		Host:   peer.String(),
		Path:   PeerRESTPath,
	}
	var (
		transport stdhttp.RoundTripper
		tokenFn   = func(string) string { return "" }
		log       = (*logger.Runtime)(nil)
		metrics   *rest.Metrics
	)
	if rt != nil {
		transport = rt.InternodeTransport
		if rt.NewAuthToken != nil {
			tokenFn = rt.NewAuthToken
		}
		log = rt.logger()
		metrics = rt.RESTMetrics
	}

	restClient := rest.NewClient(serverURL, transport, tokenFn, log, metrics)
	// Use a separate client to avoid recursive calls.
	healthClient := rest.NewClient(serverURL, transport, tokenFn, log, metrics)
	healthClient.ExpectTimeouts = true

	// Construct a new health function.
	restClient.HealthCheckFn = func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), restClient.HealthCheckTimeout)
		defer cancel()
		respBody, err := healthClient.Call(ctx, PeerRESTMethodHealth, nil, nil, -1)
		xhttp.DrainBody(respBody)
		return !IsNetworkError(err)
	}

	return &PeerRESTClient{Host: peer, RestClient: restClient, rt: rt}
}

// MonitorBandwidth - send http trace request to peer nodes
func (client *PeerRESTClient) MonitorBandwidth(ctx context.Context, buckets []string) (*admin.BandwidthReport, error) {
	values := make(url.Values)
	values.Set(PeerRESTBuckets, strings.Join(buckets, ","))
	respBody, err := client.callWithContext(ctx, PeerRESTMethodGetBandwidth, values, nil, -1)
	if err != nil {
		return nil, err
	}
	defer http.DrainBody(respBody)

	dec := gob.NewDecoder(respBody)
	var bandwidthReport admin.BandwidthReport
	err = dec.Decode(&bandwidthReport)
	return &bandwidthReport, err
}

func (client *PeerRESTClient) GetPeerMetrics(ctx context.Context) (<-chan types.Metric, error) {
	respBody, err := client.callWithContext(ctx, PeerRESTMethodGetPeerMetrics, nil, nil, -1)
	if err != nil {
		return nil, err
	}
	dec := gob.NewDecoder(respBody)
	ch := make(chan types.Metric)
	go func(ch chan<- types.Metric) {
		for {
			var metric types.Metric
			if err := dec.Decode(&metric); err != nil {
				http.DrainBody(respBody)
				close(ch)
				return
			}
			ch <- metric
		}
	}(ch)
	return ch, nil
}
