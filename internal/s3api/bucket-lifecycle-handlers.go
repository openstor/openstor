/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package s3api

import (
	"encoding/xml"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"io"
	"net/http"

	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/policy"
)

const (
	// Lifecycle configuration file.
	bucketLifecycleConfig = "lifecycle.xml"
)

// PutBucketLifecycleHandler - This HTTP handler stores given bucket lifecycle configuration as per
// https://docs.aws.amazon.com/AmazonS3/latest/dev/object-lifecycle-mgmt.html
func (api *Handler) PutBucketLifecycleHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketLifecycle")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	// PutBucketLifecycle always needs a Content-Md5
	if _, ok := r.Header[xhttp.ContentMD5]; !ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentMD5), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketLifecycleAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if !api.prepareConditionalBucketConfiguration(ctx, w, r, bucketLifecycleConfig) {
		return
	}
	bucketLifecycle, err := lifecycle.ParseLifecycleConfig(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Validate the received bucket policy document
	if err = bucketLifecycle.Validate(); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Validate the transition storage ARNs
	targetLock := bucketpkg.LifecycleTargetLock(objAPI, bucket)
	ctx, err = targetLock.GetLock(ctx, api.Config.OperationTimeout)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	defer targetLock.Unlock()
	if err = api.validateLifecycleTransition(ctx, bucket, bucketLifecycle); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	configData, err := xml.Marshal(bucketLifecycle)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if !api.updateBucketConfiguration(ctx, w, r, bucket, bucketLifecycleConfig, configData) {
		return
	}

	// Success.
	api.writeSuccessResponseHeadersOnly(w)
}

// GetBucketLifecycleHandler - This HTTP handler returns bucket policy configuration.
func (api *Handler) GetBucketLifecycleHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketLifecycle")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketLifecycleAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if api.writeFreshBucketConfiguration(ctx, w, r, bucket, bucketLifecycleConfig) {
		return
	}

	config, err := api.Bucket.Metadata.GetLifecycleConfig(bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	configData, err := xml.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write lifecycle configuration to client.
	api.writeSuccessResponseXML(w, configData)
}

// DeleteBucketLifecycleHandler - This HTTP handler removes bucket lifecycle configuration.
func (api *Handler) DeleteBucketLifecycleHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteBucketLifecycle")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketLifecycleAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if !api.prepareConditionalBucketConfiguration(ctx, w, r, bucketLifecycleConfig) {
		return
	}
	targetLock := bucketpkg.LifecycleTargetLock(objAPI, bucket)
	ctx, err := targetLock.GetLock(ctx, api.Config.OperationTimeout)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	defer targetLock.Unlock()
	if !api.updateBucketConfiguration(ctx, w, r, bucket, bucketLifecycleConfig, nil) {
		return
	}

	// Success.
	api.writeSuccessNoContent(w)
}
