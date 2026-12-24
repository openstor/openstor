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
	"io"
	"net/http"
	"net/url"
	"strconv"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/rest"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/dsync"
)

// LockRESTClient is authenticable lock REST client
type LockRESTClient struct {
	restClient *rest.Client
	u          *url.URL
}

func toLockError(err error) error {
	if err == nil {
		return nil
	}

	switch err.Error() {
	case errLockConflict.Error():
		return errLockConflict
	case errLockNotFound.Error():
		return errLockNotFound
	}
	return err
}

// String stringer *dsync.NetLocker* interface compatible method.
func (client *LockRESTClient) String() string {
	return client.u.String()
}

// Wrapper to restClient.Call to handle network errors, in case of network error the connection is marked disconnected
// permanently. The only way to restore the connection is at the xl-sets layer by xlsets.monitorAndConnectEndpoints()
// after verifying format.json
func (client *LockRESTClient) callWithContext(ctx context.Context, method string, values url.Values, body io.Reader, length int64) (respBody io.ReadCloser, err error) {
	if values == nil {
		values = make(url.Values)
	}

	respBody, err = client.restClient.Call(ctx, method, values, body, length)
	if err == nil {
		return respBody, nil
	}

	return nil, toLockError(err)
}

// IsOnline - returns whether REST client failed to connect or not.
func (client *LockRESTClient) IsOnline() bool {
	return client.restClient.IsOnline()
}

// Not a local locker
func (client *LockRESTClient) IsLocal() bool {
	return false
}

// Close - marks the client as closed.
func (client *LockRESTClient) Close() error {
	client.restClient.Close()
	return nil
}

// restCall makes a call to the lock REST server.
func (client *LockRESTClient) restCall(ctx context.Context, call string, args dsync.LockArgs) (reply bool, err error) {
	values := url.Values{}
	values.Set(LockRESTUID, args.UID)
	values.Set(LockRESTOwner, args.Owner)
	values.Set(LockRESTSource, args.Source)
	values.Set(LockRESTQuorum, strconv.Itoa(args.Quorum))
	var buffer bytes.Buffer
	for _, resource := range args.Resources {
		buffer.WriteString(resource)
		buffer.WriteString("\n")
	}
	respBody, err := client.callWithContext(ctx, call, values, &buffer, -1)
	defer xhttp.DrainBody(respBody)
	switch err {
	case nil:
		return true, nil
	case errLockConflict, errLockNotFound:
		return false, nil
	default:
		return false, err
	}
}

// RLock calls read lock REST API.
func (client *LockRESTClient) RLock(ctx context.Context, args dsync.LockArgs) (reply bool, err error) {
	return client.restCall(ctx, LockRESTMethodRLock, args)
}

// Lock calls lock REST API.
func (client *LockRESTClient) Lock(ctx context.Context, args dsync.LockArgs) (reply bool, err error) {
	return client.restCall(ctx, LockRESTMethodLock, args)
}

// RUnlock calls read unlock REST API.
func (client *LockRESTClient) RUnlock(args dsync.LockArgs) (reply bool, err error) {
	return client.restCall(context.Background(), LockRESTMethodRUnlock, args)
}

// RUnlock calls read unlock REST API.
func (client *LockRESTClient) Refresh(ctx context.Context, args dsync.LockArgs) (reply bool, err error) {
	return client.restCall(ctx, LockRESTMethodRefresh, args)
}

// Unlock calls write unlock RPC.
func (client *LockRESTClient) Unlock(args dsync.LockArgs) (reply bool, err error) {
	return client.restCall(context.Background(), LockRESTMethodUnlock, args)
}

// ForceUnlock calls force unlock handler to forcibly unlock an active lock.
func (client *LockRESTClient) ForceUnlock(ctx context.Context, args dsync.LockArgs) (reply bool, err error) {
	return client.restCall(ctx, LockRESTMethodForceUnlock, args)
}

func NewLockAPI(rt *Runtime, endpoint types.Endpoint) dsync.NetLocker {
	if endpoint.IsLocal {
		if rt != nil {
			return rt.LocalLockServer
		}
		return nil
	}
	return NewLockRESTClient(rt, endpoint)
}

// NewLockRESTClient returns a lock rest client for a remote endpoint.
func NewLockRESTClient(rt *Runtime, endpoint types.Endpoint) *LockRESTClient {
	serverURL := &url.URL{
		Scheme: endpoint.Scheme,
		Host:   endpoint.Host,
		Path:   types.PathJoin(LockRESTPrefix, LockRESTVersion),
	}
	var (
		transport http.RoundTripper
		tokenFn   = func(string) string { return "" }
		logger    = (*logger.Runtime)(nil)
		metrics   *rest.Metrics
	)
	if rt != nil {
		transport = rt.InternodeTransport
		if rt.NewAuthToken != nil {
			tokenFn = rt.NewAuthToken
		}
		logger = rt.logger()
		metrics = rt.RESTMetrics
	}
	restClient := rest.NewClient(serverURL, transport, tokenFn, logger, metrics)
	restClient.ExpectTimeouts = true
	// Use a separate client to avoid recursive calls.
	healthClient := rest.NewClient(serverURL, transport, tokenFn, logger, metrics)
	healthClient.ExpectTimeouts = true
	restClient.HealthCheckFn = func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), restClient.HealthCheckTimeout)
		defer cancel()
		respBody, err := healthClient.Call(ctx, LockRESTMethodHealth, nil, nil, -1)
		xhttp.DrainBody(respBody)
		return !IsNetworkError(err)
	}

	return &LockRESTClient{u: &url.URL{
		Scheme: endpoint.Scheme,
		Host:   endpoint.Host,
	}, restClient: restClient}
}
