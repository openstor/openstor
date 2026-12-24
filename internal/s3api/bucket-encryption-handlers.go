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

package s3api

import (
	"encoding/xml"
	"io"
	"net/http"

	"github.com/openstor/openstor/pkg/bucket/policy"
)

const (
	// Bucket Encryption configuration file name.
	bucketSSEConfig = "bucket-encryption.xml"
)

// PutBucketEncryptionHandler - Stores given bucket encryption configuration
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketEncryption.html
func (api *Handler) PutBucketEncryptionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketEncryption")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if !objAPI.IsEncryptionSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketEncryptionAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	encData, err := io.ReadAll(io.LimitReader(r.Body, maxBucketSSEConfigSize))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedXML), r.URL)
		return
	}
	encConfig, sseErr := api.parseBucketSSEConfigGate(encData)
	if sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}

	// Return error if KMS is not initialized
	if api.Crypto.KMS == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrKMSNotConfigured), r.URL)
		return
	}

	configData, err := xml.Marshal(encConfig)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Store the bucket encryption configuration in the object layer
	if err = api.Bucket.Metadata.Update(bucket, bucketSSEConfig, configData); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	api.writeSuccessResponseHeadersOnly(w)
}

// GetBucketEncryptionHandler - Returns bucket policy configuration
// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketEncryption.html
func (api *Handler) GetBucketEncryptionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketEncryption")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketEncryptionAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists
	var err error
	if _, err = objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	config, err := api.Bucket.Metadata.GetSSEConfig(bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	configData, err := xml.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write bucket encryption configuration to client
	api.writeSuccessResponseXML(w, configData)
}

// DeleteBucketEncryptionHandler - Removes bucket encryption configuration
func (api *Handler) DeleteBucketEncryptionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteBucketEncryption")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketEncryptionAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists
	var err error
	if _, err = objAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Delete bucket encryption config from object layer
	if err = api.Bucket.Metadata.Update(bucket, bucketSSEConfig, nil); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	api.writeSuccessNoContent(w)
}
