/*
 * MinIO Cloud Storage, (C) 2017-2019 MinIO, Inc.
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

package types

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"sort"
)

// EndpointType - enum for endpoint type.
type EndpointType int

const (
	PathEndpointType EndpointType = iota + 1
	URLEndpointType
)

// ProxyEndpoint - endpoint used for proxy redirects.
type ProxyEndpoint struct {
	Endpoint
	Transport http.RoundTripper
}

// Endpoint - any type of endpoint.
type Endpoint struct {
	*url.URL
	IsLocal bool
}

func (endpoint Endpoint) String() string {
	if endpoint.Host == "" {
		return endpoint.Path
	}
	return endpoint.URL.String()
}

// Type - returns type of endpoint.
func (endpoint Endpoint) Type() EndpointType {
	if endpoint.Host == "" {
		return PathEndpointType
	}
	return URLEndpointType
}

// HTTPS - returns true if secure for URLEndpointType.
func (endpoint Endpoint) HTTPS() bool {
	return endpoint.Scheme == "https"
}

// PoolEndpoints represent endpoints in a given pool along with its setCount
// and setDriveCount.
type PoolEndpoints struct {
	SetCount     int
	DrivesPerSet int
	Endpoints    Endpoints
}

// EndpointServerPools - list of list of endpoints.
type EndpointServerPools []PoolEndpoints

// GetLocalPoolIdx returns the pool which endpoint belongs to locally.
func (l EndpointServerPools) GetLocalPoolIdx(ep Endpoint) int {
	for i, zep := range l {
		for _, cep := range zep.Endpoints {
			if cep.IsLocal && ep.IsLocal && reflect.DeepEqual(cep, ep) {
				return i
			}
		}
	}
	return -1
}

// Add adds pool endpoints.
func (l *EndpointServerPools) Add(zeps PoolEndpoints) error {
	existSet := make(map[string]struct{})
	for _, zep := range *l {
		for _, ep := range zep.Endpoints {
			existSet[ep.String()] = struct{}{}
		}
	}
	for _, ep := range zeps.Endpoints {
		if _, ok := existSet[ep.String()]; ok {
			return fmt.Errorf("duplicate endpoints found")
		}
	}
	*l = append(*l, zeps)
	return nil
}

// Localhost returns the local hostname from list of endpoints.
func (l EndpointServerPools) Localhost() string {
	for _, ep := range l {
		for _, endpoint := range ep.Endpoints {
			if endpoint.IsLocal {
				u := &url.URL{Scheme: endpoint.Scheme, Host: endpoint.Host}
				return u.String()
			}
		}
	}
	return ""
}

// FirstLocal returns true if the first endpoint is local.
func (l EndpointServerPools) FirstLocal() bool {
	return l[0].Endpoints[0].IsLocal
}

// HTTPS returns true if secure for URLEndpointType.
func (l EndpointServerPools) HTTPS() bool {
	return l[0].Endpoints.HTTPS()
}

// NEndpoints returns all nodes count.
func (l EndpointServerPools) NEndpoints() (count int) {
	for _, ep := range l {
		count += len(ep.Endpoints)
	}
	return count
}

// Hostnames returns list of unique hostnames.
func (l EndpointServerPools) Hostnames() []string {
	found := make(map[string]struct{})
	for _, ep := range l {
		for _, endpoint := range ep.Endpoints {
			found[endpoint.Hostname()] = struct{}{}
		}
	}
	out := make([]string, 0, len(found))
	for host := range found {
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

// Endpoints - list of same type of endpoint.
type Endpoints []Endpoint

// HTTPS returns true if secure for URLEndpointType.
func (endpoints Endpoints) HTTPS() bool {
	return endpoints[0].HTTPS()
}

// GetString returns endpoint string of i-th endpoint.
func (endpoints Endpoints) GetString(i int) string {
	if i < 0 || i >= len(endpoints) {
		return ""
	}
	return endpoints[i].String()
}

// GetAllStrings returns all endpoint strings.
func (endpoints Endpoints) GetAllStrings() (all []string) {
	for _, e := range endpoints {
		all = append(all, e.String())
	}
	return
}
