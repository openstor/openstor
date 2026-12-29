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
 */

package adminapi

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/openstor/openstor/internal/s3api"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/types"
)

const (
	bucketQuotaConfigFile = "quota.json"
	bucketTargetsFile     = "bucket-targets.json"
)

// PutBucketQuotaConfigHandler - PUT Bucket quota configuration.
// ----------
// Places a quota configuration on the specified bucket. The quota
// specified in the quota configuration will be applied by default
// to enforce total quota for the specified bucket.
func (a *Handler) PutBucketQuotaConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "PutBucketQuotaConfig")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminReq(ctx, w, r, iampolicy.SetBucketQuotaAdminAction)
	if objectAPI == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	bucket := a.proto.PathClean(a.proto.URLVar(r, "bucket"))

	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	data, err := io.ReadAll(r.Body)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	if _, err = a.proto.ParseBucketQuota(bucket, data); err != nil {
		a.proto.WriteErrorResponse(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	if err = a.proto.Bucket.Metadata.Update(bucket, bucketQuotaConfigFile, data); err != nil {
		a.proto.WriteErrorResponse(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	a.proto.WriteSuccessResponseHeadersOnly(w)
}

// GetBucketQuotaConfigHandler - gets bucket quota configuration
func (a *Handler) GetBucketQuotaConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "GetBucketQuotaConfig")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.GetBucketQuotaAdminAction)
	if objectAPI == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	bucket := a.proto.PathClean(a.proto.URLVar(r, "bucket"))

	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	config, err := a.proto.Bucket.Metadata.GetQuotaConfig(bucket)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	configData, err := json.Marshal(config)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Write success response.
	a.proto.WriteSuccessResponseJSON(w, configData)
}

// SetRemoteTargetHandler - sets a remote target for bucket
func (a *Handler) SetRemoteTargetHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SetBucketTarget")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	bucket := a.proto.PathClean(a.proto.URLVar(r, "bucket"))
	update := r.URL.Query().Get("update") == "true"

	if !a.proto.Capabilities.IsErasure {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}

	// Get current object layer instance.
	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.SetBucketTargetAction)
	if objectAPI == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	cred, _, _, s3Err := a.proto.ValidateAdminSignature(ctx, r, "")
	if s3Err != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3Err), r.URL)
		return
	}
	password := cred.SecretKey

	reqBytes, err := admin.DecryptData(password, io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}
	var target admin.BucketTarget
	if err = json.Unmarshal(reqBytes, &target); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}
	sameTarget, _ := a.XLBridge.IsLocalHost(target.URL().Hostname(), target.URL().Port(), a.proto.Config.ServerPort)
	if sameTarget && bucket == target.TargetBucket {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrBucketRemoteIdenticalToSource), r.URL)
		return
	}

	target.SourceBucket = bucket
	if update && target.Arn == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrAdminConfigBadJSON, err), r.URL)
		return
	}

	if err = a.proto.Bucket.Targets.SetTarget(ctx, bucket, &target, update); err != nil {
		switch err.(type) {
		case types.BucketRemoteConnectionErr:
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorWithErr(s3api.ErrReplicationRemoteConnectionError, err), r.URL)
		default:
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		}
		return
	}

	data, err := json.Marshal(target.Arn)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	// Write success response.
	a.proto.WriteSuccessResponseJSON(w, data)
}

// ListRemoteTargetsHandler - lists remote target(s) for a bucket or gets a target
// for a particular ARN type
func (a *Handler) ListRemoteTargetsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ListBucketTargets")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	bucket := a.proto.PathClean(a.proto.URLVar(r, "bucket"))
	arnType := a.proto.URLVar(r, "type")
	if !a.proto.Capabilities.IsErasure {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	// Get current object layer instance.
	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.GetBucketTargetAction)
	if objectAPI == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}
	if bucket != "" {
		// Check if bucket exists.
		if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
			return
		}
		// Advertise only after authentication and bucket validation. A newly
		// created bucket may have no target configuration yet.
		if a.proto.LifecycleTransitionSupported(objectAPI) {
			w.Header().Set("X-OpenStor-Lifecycle-Transition", "v1")
		}
		if _, err := a.proto.Bucket.Metadata.GetBucketTargetsConfig(bucket); err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
	}
	targets := a.proto.Bucket.Targets.ListTargets(ctx, bucket, arnType)
	data, err := json.Marshal(targets)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
	// Write success response.
	a.proto.WriteSuccessResponseJSON(w, data)
}

// RemoveRemoteTargetHandler - removes a remote target for bucket with specified ARN
func (a *Handler) RemoveRemoteTargetHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "RemoveBucketTarget")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))
	bucket := a.proto.PathClean(a.proto.URLVar(r, "bucket"))
	arn := a.proto.URLVar(r, "arn")

	if !a.proto.Capabilities.IsErasure {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrNotImplemented), r.URL)
		return
	}
	// Get current object layer instance.
	objectAPI, _ := a.validateAdminUsersReq(ctx, w, r, iampolicy.SetBucketTargetAction)
	if objectAPI == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	if err := a.proto.Bucket.Targets.RemoveTarget(ctx, bucket, arn); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.ToAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	a.proto.WriteSuccessNoContent(w)
}
