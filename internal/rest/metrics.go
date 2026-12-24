/*
 * MinIO Cloud Storage, (C) 2018-2020 MinIO, Inc.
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
 */

package rest

import "sync/atomic"

// Metrics tracks failed REST calls caused by networking errors for one runtime.
type Metrics struct {
	networkErrs atomic.Uint64
}

// NewMetrics creates an empty REST client metrics registry.
func NewMetrics() *Metrics {
	return &Metrics{}
}

// NetworkErrs returns the number of failed RPC requests due to network errors.
func (m *Metrics) NetworkErrs() uint64 {
	return m.networkErrs.Load()
}

// ResetNetworkErrs resets the failed RPC request counter.
func (m *Metrics) ResetNetworkErrs() {
	m.networkErrs.Store(0)
}

// LoadAndResetNetworkErrs atomically returns and resets the failed RPC counter.
func (m *Metrics) LoadAndResetNetworkErrs() uint64 {
	return m.networkErrs.Swap(0)
}

func (m *Metrics) incNetworkErr() {
	m.networkErrs.Add(1)
}
