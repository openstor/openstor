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
 */

package s3api

import (
	"net/http"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/config/api"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/sys"
)

type APIConfig struct {
	mu sync.RWMutex

	requestsDeadline time.Duration
	requestsPool     chan struct{}
	clusterDeadline  time.Duration
	listQuorum       int
	extendListLife   time.Duration
	corsAllowOrigins []string
	// total drives per erasure set across pools.
	totalDriveCount    int
	replicationWorkers int
}

func (t *APIConfig) Init(cfg api.Config, setDriveCounts []int) {
	t.InitWithEndpoints(cfg, setDriveCounts, 1)
}

// InitWithEndpoints applies immutable API configuration. Endpoint host count
// scales the node-local request limit; handler-specific side effects such as
// replication worker resizing remain owned by the runtime that owns the
// handler and bucket subsystems.
func (t *APIConfig) InitWithEndpoints(cfg api.Config, setDriveCounts []int, endpointHosts int) {
	t.mu.Lock()
	defer t.mu.Unlock()

	if endpointHosts < 1 {
		endpointHosts = 1
	}
	t.clusterDeadline = cfg.ClusterDeadline
	t.corsAllowOrigins = cfg.CorsAllowOrigin
	for _, setDriveCount := range setDriveCounts {
		t.totalDriveCount += setDriveCount
	}

	var apiRequestsMaxPerNode int
	if cfg.RequestsMax <= 0 {
		stats, err := sys.GetStats()
		if err != nil {
			// Default to 8 GiB, not critical.
			stats.TotalRAM = 8 << 30
		}
		// max requests per node is calculated as
		// total_ram / ram_per_request
		// ram_per_request is (2MiB+128KiB) * driveCount \
		//    + 2 * 10MiB (default erasure block size v1) + 2 * 1MiB (default erasure block size v2)
		apiRequestsMaxPerNode = int(stats.TotalRAM / uint64(t.totalDriveCount*(types.BlockSizeLarge+types.BlockSizeSmall)+int(types.BlockSizeV1*2+types.BlockSizeV2*2)))
	} else {
		apiRequestsMaxPerNode = cfg.RequestsMax / endpointHosts
	}
	if cap(t.requestsPool) < apiRequestsMaxPerNode {
		// Only replace if needed.
		// Existing requests will use the previous limit,
		// but new requests will use the new limit.
		// There will be a short overlap window,
		// but this shouldn't last long.
		t.requestsPool = make(chan struct{}, apiRequestsMaxPerNode)
	}
	t.requestsDeadline = cfg.RequestsDeadline
	t.listQuorum = cfg.GetListQuorum()
	t.extendListLife = cfg.ExtendListLife
	t.replicationWorkers = cfg.ReplicationWorkers
}

func (t *APIConfig) GetListQuorum() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.listQuorum
}

func (t *APIConfig) GetExtendListLife() time.Duration {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.extendListLife
}

func (t *APIConfig) GetCorsAllowOrigins() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()

	corsAllowOrigins := make([]string, len(t.corsAllowOrigins))
	copy(corsAllowOrigins, t.corsAllowOrigins)
	return corsAllowOrigins
}

func (t *APIConfig) GetClusterDeadline() time.Duration {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.clusterDeadline == 0 {
		return 10 * time.Second
	}

	return t.clusterDeadline
}

func (t *APIConfig) GetRequestsPool() (chan struct{}, time.Duration) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if t.requestsPool == nil {
		return nil, time.Duration(0)
	}

	return t.requestsPool, t.requestsDeadline
}

// maxClients throttles the S3 API calls
//
//nolint:unused
func (s3 *Handler) maxClients(f http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		pool, deadline := s3.APIConfig.GetRequestsPool()
		if pool == nil {
			f.ServeHTTP(w, r)
			return
		}

		s3.HTTPStats.addRequestsInQueue(1)

		deadlineTimer := time.NewTimer(deadline)
		defer deadlineTimer.Stop()

		select {
		case pool <- struct{}{}:
			defer func() { <-pool }()
			s3.HTTPStats.addRequestsInQueue(-1)
			f.ServeHTTP(w, r)
		case <-deadlineTimer.C:
			// Send a http timeout message
			s3.writeErrorResponse(r.Context(), w,
				s3.errorCodes().ToAPIErr(ErrOperationMaxedOut),
				r.URL)
			s3.HTTPStats.addRequestsInQueue(-1)
			return
		case <-r.Context().Done():
			s3.HTTPStats.addRequestsInQueue(-1)
			return
		}
	}
}

func (t *APIConfig) GetReplicationWorkers() int {
	t.mu.RLock()
	defer t.mu.RUnlock()

	return t.replicationWorkers
}
