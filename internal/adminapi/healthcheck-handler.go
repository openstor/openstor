/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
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
	"net/http"
	"strconv"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

const unavailable = "offline"

// ClusterCheckHandler returns if the server is ready for requests.
func (a *Handler) ClusterCheckHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ClusterCheckHandler")

	if a.proto.ShouldProxy() {
		w.Header().Set(xhttp.OpenStorServerStatus, unavailable)
		a.proto.WriteResponse(w, http.StatusServiceUnavailable, nil, s3api.MimeNone)
		return
	}

	objLayer := a.proto.NewObjectLayerFn()

	ctx, cancel := context.WithTimeout(ctx, a.proto.ClusterDeadline())
	defer cancel()

	opts := types.HealthOptions{Maintenance: r.URL.Query().Get("maintenance") == "true"}
	result := objLayer.Health(ctx, opts)
	if result.WriteQuorum > 0 {
		w.Header().Set(xhttp.OpenStorWriteQuorum, strconv.Itoa(result.WriteQuorum))
	}
	if !result.Healthy {
		// return how many drives are being healed if any
		if result.HealingDrives > 0 {
			w.Header().Set(xhttp.OpenStorHealingDrives, strconv.Itoa(result.HealingDrives))
		}
		// As a maintenance call we are purposefully asked to be taken
		// down, this is for orchestrators to know if we can safely
		// take this server down, return appropriate error.
		if opts.Maintenance {
			a.proto.WriteResponse(w, http.StatusPreconditionFailed, nil, s3api.MimeNone)
		} else {
			a.proto.WriteResponse(w, http.StatusServiceUnavailable, nil, s3api.MimeNone)
		}
		return
	}
	a.proto.WriteResponse(w, http.StatusOK, nil, s3api.MimeNone)
}

// ClusterReadCheckHandler returns if the server is ready for requests.
func (a *Handler) ClusterReadCheckHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ClusterReadCheckHandler")

	if a.proto.ShouldProxy() {
		w.Header().Set(xhttp.OpenStorServerStatus, unavailable)
		a.proto.WriteResponse(w, http.StatusServiceUnavailable, nil, s3api.MimeNone)
		return
	}

	objLayer := a.proto.NewObjectLayerFn()

	ctx, cancel := context.WithTimeout(ctx, a.proto.ClusterDeadline())
	defer cancel()

	result := objLayer.ReadHealth(ctx)
	if !result {
		a.proto.WriteResponse(w, http.StatusServiceUnavailable, nil, s3api.MimeNone)
		return
	}
	a.proto.WriteResponse(w, http.StatusOK, nil, s3api.MimeNone)
}

// ReadinessCheckHandler Checks if the process is up. Always returns success.
func (a *Handler) ReadinessCheckHandler(w http.ResponseWriter, _ *http.Request) {
	if a.proto.ShouldProxy() {
		// Service not initialized yet
		w.Header().Set(xhttp.OpenStorServerStatus, unavailable)
	}

	a.proto.WriteResponse(w, http.StatusOK, nil, s3api.MimeNone)
}

// LivenessCheckHandler - Checks if the process is up. Always returns success.
func (a *Handler) LivenessCheckHandler(w http.ResponseWriter, _ *http.Request) {
	if a.proto.ShouldProxy() {
		// Service not initialized yet
		w.Header().Set(xhttp.OpenStorServerStatus, unavailable)
	}
	a.proto.WriteResponse(w, http.StatusOK, nil, s3api.MimeNone)
}
