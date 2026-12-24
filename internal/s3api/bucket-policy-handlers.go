/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017, 2018 MinIO, Inc.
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
	"encoding/json"
	"io"
	"net/http"

	humanize "github.com/dustin/go-humanize"
	"github.com/openstor/openstor/pkg/bucket/policy"
)

const (
	// As per AWS S3 specification, 20KiB policy JSON data is allowed.
	MaxBucketPolicySize = 20 * humanize.KiByte

	// Policy configuration file.
	bucketPolicyConfig = "policy.json"
)

// PutBucketPolicyHandler - This HTTP handler stores given bucket policy configuration as per
// https://docs.aws.amazon.com/AmazonS3/latest/dev/access-policy-language-overview.html
func (api *Handler) PutBucketPolicyHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketPolicy")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Error out if Content-Length is missing.
	// PutBucketPolicy always needs Content-Length.
	if r.ContentLength <= 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	// Error out if Content-Length is beyond allowed size.
	if r.ContentLength > MaxBucketPolicySize {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrPolicyTooLarge), r.URL)
		return
	}
	if !api.prepareConditionalBucketConfiguration(ctx, w, r, bucketPolicyConfig) {
		return
	}

	bucketPolicy, err := policy.ParseConfig(io.LimitReader(r.Body, r.ContentLength), bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Version in policy must not be empty
	if bucketPolicy.Version == "" {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPolicy), r.URL)
		return
	}

	configData, err := json.Marshal(bucketPolicy)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if !api.updateBucketConfiguration(ctx, w, r, bucket, bucketPolicyConfig, configData) {
		return
	}

	// Success.
	api.writeSuccessNoContent(w)
}

// DeleteBucketPolicyHandler - This HTTP handler removes bucket policy configuration.
func (api *Handler) DeleteBucketPolicyHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteBucketPolicy")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.DeleteBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if !api.prepareConditionalBucketConfiguration(ctx, w, r, bucketPolicyConfig) {
		return
	}
	if !api.updateBucketConfiguration(ctx, w, r, bucket, bucketPolicyConfig, nil) {
		return
	}

	// Success.
	api.writeSuccessNoContent(w)
}

// GetBucketPolicyHandler - This HTTP handler returns bucket policy configuration.
func (api *Handler) GetBucketPolicyHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketPolicy")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketPolicyAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if api.writeFreshBucketConfiguration(ctx, w, r, bucket, bucketPolicyConfig) {
		return
	}

	// Read bucket access policy.
	config, err := api.Bucket.Policy.Get(bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	configData, err := json.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write to client.
	api.writeSuccessResponseJSON(w, configData)
}
