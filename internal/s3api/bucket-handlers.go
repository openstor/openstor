/*
 * MinIO Cloud Storage, (C) 2015-2020 MinIO, Inc.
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
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	authz "github.com/openstor/openstor/internal/iamauthz"
	notifypkg "github.com/openstor/openstor/internal/notify"

	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
)

const (
	objectLockConfig        = "object-lock.xml"
	bucketTaggingConfig     = "tagging.xml"
	bucketReplicationConfig = "replication.xml"
)

// GetBucketLocationHandler - GET Bucket location.
// -------------------------
// This operation returns bucket location.
func (api *Handler) GetBucketLocationHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketLocation")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketLocationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	getBucketInfo := objectAPI.GetBucketInfo

	if _, err := getBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Generate response.
	encodedSuccessResponse := api.encodeResponse(LocationResponse{})
	// Get current region.
	region := api.Config.ServerRegion
	if region != globalOpenStorDefaultRegion {
		encodedSuccessResponse = api.encodeResponse(LocationResponse{
			Location: region,
		})
	}

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

// ListMultipartUploadsHandler - GET Bucket (List Multipart uploads)
// -------------------------
// This operation lists in-progress multipart uploads. An in-progress
// multipart upload is a multipart upload that has been initiated,
// using the Initiate Multipart Upload request, but has not yet been
// completed or aborted. This operation returns at most 1,000 multipart
// uploads in the response.
func (api *Handler) ListMultipartUploadsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "ListMultipartUploads")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.ListBucketMultipartUploadsAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	prefix, keyMarker, uploadIDMarker, delimiter, maxUploads, encodingType, errCode := api.getBucketMultipartResources(r.URL.Query())
	if errCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(errCode), r.URL)
		return
	}

	if maxUploads < 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMaxUploads), r.URL)
		return
	}

	if keyMarker != "" {
		// Marker not common with prefix is not implemented.
		if !types.HasPrefix(keyMarker, prefix) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
	}

	listMultipartsInfo, err := objectAPI.ListMultipartUploads(ctx, bucket, prefix, keyMarker, uploadIDMarker, delimiter, maxUploads)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	// generate response
	response := api.generateListMultipartUploadsResponse(bucket, listMultipartsInfo, encodingType)
	encodedSuccessResponse := api.encodeResponse(response)

	// write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

// ListBucketsHandler - GET Service.
// -----------
// This implementation of the GET operation returns a list of all buckets
// owned by the authenticated sender of the request.
func (api *Handler) ListBucketsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "ListBuckets")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	listBuckets := objectAPI.ListBuckets

	cred, owner, s3Error := api.checkRequestAuthTypeCredential(ctx, r, policy.ListAllMyBucketsAction, "", "")
	if s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	query := r.URL.Query()
	maxBuckets := int64(10000)
	if query.Has("max-buckets") {
		parsed, parseErr := strconv.ParseInt(query.Get("max-buckets"), 10, 64)
		if parseErr != nil || parsed < 1 || parsed > 10000 {
			api.writeErrorResponse(ctx, w, invalidS3Argument("max-buckets must be an integer between 1 and 10000"), r.URL)
			return
		}
		maxBuckets = parsed
	}
	prefixValue := query.Get("prefix")
	var prefix *string
	if query.Has("prefix") {
		prefix = &prefixValue
	}
	after := ""
	if token := query.Get("continuation-token"); token != "" {
		if len(token) > 1024 {
			api.writeErrorResponse(ctx, w, invalidS3Argument("continuation-token must not exceed 1024 bytes"), r.URL)
			return
		}
		decoded, decodeErr := base64.URLEncoding.DecodeString(token)
		if decodeErr != nil {
			api.writeErrorResponse(ctx, w, invalidS3Argument("continuation-token is invalid"), r.URL)
			return
		}
		after = string(decoded)
	}
	if query.Has("bucket-region") && query.Get("bucket-region") != api.Config.ServerRegion {
		api.writeErrorResponse(ctx, w, invalidS3Argument("bucket-region must match the configured OpenStor region"), r.URL)
		return
	}

	bucketsInfo, err := listBuckets(ctx)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if s3Error == ErrAccessDenied {
		// Set prefix value for "s3:prefix" policy conditionals.
		r.Header.Set("prefix", "")

		// Set delimiter value for "s3:delimiter" policy conditionals.
		r.Header.Set("delimiter", types.SlashSeparator)

		// err will be nil here as we already called this function
		// earlier in this request.
		claims, _ := api.getClaimsFromToken(api.getSessionToken(r))
		n := 0
		// Use the following trick to filter in place
		// https://github.com/golang/go/wiki/SliceTricks#filter-in-place
		for _, bucketInfo := range bucketsInfo {
			if api.IAM.IsAllowed(authz.Args{
				AccountName:     cred.AccessKey,
				Groups:          cred.Groups,
				Action:          iampolicy.ListBucketAction,
				BucketName:      bucketInfo.Name,
				ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims),
				IsOwner:         owner,
				ObjectName:      "",
				Claims:          claims,
			}) {
				bucketsInfo[n] = bucketInfo
				n++
			}
		}
		bucketsInfo = bucketsInfo[:n]
		// No buckets can be filtered return access denied error.
		if len(bucketsInfo) == 0 {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	}

	sort.Slice(bucketsInfo, func(i, j int) bool { return bucketsInfo[i].Name < bucketsInfo[j].Name })
	page := make([]types.BucketInfo, 0, min(int64(len(bucketsInfo)), maxBuckets))
	nextToken := ""
	for _, bucketInfo := range bucketsInfo {
		if !strings.HasPrefix(bucketInfo.Name, prefixValue) || after != "" && bucketInfo.Name <= after {
			continue
		}
		if int64(len(page)) == maxBuckets {
			nextToken = base64.URLEncoding.EncodeToString([]byte(page[len(page)-1].Name))
			break
		}
		page = append(page, bucketInfo)
	}

	// Generate response.
	response := api.generateListBucketsResponse(page, prefix, nextToken)
	encodedSuccessResponse := api.encodeResponse(response)

	// Write response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

// PutBucketHandler - PUT Bucket
// ----------
// This implementation of the PUT operation creates a new bucket for authenticated request
func (api *Handler) PutBucketHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucket")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	objectLockEnabled := false
	if vs, found := r.Header[http.CanonicalHeaderKey("x-amz-bucket-object-lock-enabled")]; found {
		v := strings.ToLower(strings.Join(vs, ""))
		if v != "true" && v != "false" {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
		objectLockEnabled = v == "true"
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.CreateBucketAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Parse incoming location constraint.
	location, s3Error := api.parseLocationConstraint(r)
	if s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Validate if location sent by the client is valid, reject
	// requests which do not follow valid region requirements.
	if !api.isValidLocation(location) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRegion), r.URL)
		return
	}

	opts := types.BucketOptions{
		Location:    location,
		LockEnabled: objectLockEnabled,
	}

	// Proceed to creating a bucket.
	err := objectAPI.MakeBucketWithLocation(ctx, bucket, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Load updated bucket metadata into memory.
	api.Notify.LoadBucketMetadata(api.Context, bucket)

	// Make sure to add Location information here only for bucket
	if cp := api.pathClean(r.URL.Path); cp != "" {
		w.Header().Set(xhttp.Location, cp) // Clean any trailing slashes.
	}

	api.writeSuccessResponseHeadersOnly(w)

	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.BucketCreated,
		BucketName:   bucket,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

func (api *Handler) validatePostObjectSize(fileSize int64, lengthRange contentLengthRange) APIErrorCode {
	if lengthRange.Valid && fileSize < lengthRange.Min {
		return ErrEntityTooSmall
	}
	if api.isMaxObjectSize(fileSize) || lengthRange.Valid && fileSize > lengthRange.Max {
		return ErrEntityTooLarge
	}
	return ErrNone
}

// PostPolicyBucketHandler - POST policy
// ----------
// This implementation of the POST operation handles object creation with a specified
// signature policy in multipart/form-data
// GetBucketPolicyStatusHandler -  Retrieves the policy status
// for an OpenStor bucket, indicating whether the bucket is public.
func (api *Handler) GetBucketPolicyStatusHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketPolicyStatus")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrServerNotInitialized))
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketPolicyStatusAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(s3Error))
		return
	}

	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Check if anonymous (non-owner) has access to list objects.
	readable := api.Bucket.Policy.IsAllowed(policy.Args{
		Action:          policy.ListBucketAction,
		BucketName:      bucket,
		ConditionValues: api.getConditionValues(r, "", "", nil),
		IsOwner:         false,
	})

	// Check if anonymous (non-owner) has access to upload objects.
	writable := api.Bucket.Policy.IsAllowed(policy.Args{
		Action:          policy.PutObjectAction,
		BucketName:      bucket,
		ConditionValues: api.getConditionValues(r, "", "", nil),
		IsOwner:         false,
	})

	encodedSuccessResponse := api.encodeResponse(PolicyStatus{
		IsPublic: func() string {
			// Silly to have special 'boolean' values yes
			// but complying with silly implementation
			// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketPolicyStatus.html
			if readable && writable {
				return "TRUE"
			}
			return "FALSE"
		}(),
	})

	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

// HeadBucketHandler - HEAD Bucket
// ----------
// This operation is useful to determine if a bucket exists.
// The operation returns a 200 OK if the bucket exists and you
// have permission to access it. Otherwise, the operation might
// return responses such as 404 Not Found and 403 Forbidden.
func (api *Handler) HeadBucketHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "HeadBucket")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrServerNotInitialized))
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.ListBucketAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(s3Error))
		return
	}

	getBucketInfo := objectAPI.GetBucketInfo

	if _, err := getBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
		return
	}

	api.writeSuccessResponseHeadersOnly(w)
}

// DeleteBucketHandler - Delete bucket
func (api *Handler) DeleteBucketHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteBucket")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Verify if the caller has sufficient permissions.
	if s3Error := api.checkRequestAuthType(ctx, r, policy.DeleteBucketAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	forceDelete := false
	if value := r.Header.Get(xhttp.OpenStorForceDelete); value != "" {
		var err error
		forceDelete, err = strconv.ParseBool(value)
		if err != nil {
			apiErr := api.errorCodes().ToAPIErr(ErrInvalidRequest)
			apiErr.Description = err.Error()
			api.writeErrorResponse(ctx, w, apiErr, r.URL)
			return
		}

		// if force delete header is set, we need to evaluate the policy anyways
		// regardless of it being true or not.
		if s3Error := api.checkRequestAuthType(ctx, r, policy.ForceDeleteBucketAction, bucket, ""); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}

		if forceDelete {
			if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); rcfg.LockEnabled {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMethodNotAllowed), r.URL)
				return
			}
		}
	}

	deleteBucket := objectAPI.DeleteBucket

	// Attempt to delete bucket.
	if err := deleteBucket(ctx, bucket, forceDelete); err != nil {
		if _, ok := err.(types.BucketNotEmpty); ok && (api.Bucket.Versioning.Enabled(bucket) || api.Bucket.Versioning.Suspended(bucket)) {
			apiErr := api.toAPIError(ctx, err)
			apiErr.Description = "The bucket you tried to delete is not empty. You must delete all versions in the bucket."
			api.writeErrorResponse(ctx, w, apiErr, r.URL)
		} else {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		}
		return
	}

	api.Notify.DeleteBucketMetadata(ctx, bucket)

	// Write success response.
	api.writeSuccessNoContent(w)

	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.BucketRemoved,
		BucketName:   bucket,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// PutBucketObjectLockConfigHandler - PUT Bucket object lock configuration.
// ----------
// Places an Object Lock configuration on the specified bucket. The rule
// specified in the Object Lock configuration will be applied by default
// to every new object placed in the specified bucket.
func (api *Handler) PutBucketObjectLockConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketObjectLockConfig")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if !api.Capabilities.IsErasure {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketObjectLockConfigurationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	config, err := objectlock.ParseObjectLockConfig(r.Body)
	if err != nil {
		code := ErrMalformedXML
		if errors.Is(err, objectlock.ErrInvalidEventHold) {
			code = ErrInvalidRequest
		}
		apiErr := api.errorCodes().ToAPIErr(code)
		apiErr.Description = err.Error()
		api.writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}

	configData, err := xml.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Deny object locking configuration settings on existing buckets without object lock enabled.
	if _, err = api.Bucket.Metadata.GetObjectLockConfig(bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if err = api.Bucket.Metadata.Update(bucket, objectLockConfig, configData); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseHeadersOnly(w)
}

// GetBucketObjectLockConfigHandler - GET Bucket object lock configuration.
// ----------
// Gets the Object Lock configuration for a bucket. The rule specified in
// the Object Lock configuration will be applied by default to every new
// object placed in the specified bucket.
func (api *Handler) GetBucketObjectLockConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketObjectLockConfig")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// check if user has permissions to perform this operation
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketObjectLockConfigurationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	config, err := api.Bucket.Metadata.GetObjectLockConfig(bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	configData, err := xml.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseXML(w, configData)
}

// PutBucketTaggingHandler - PUT Bucket tagging.
// ----------
func (api *Handler) PutBucketTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketTagging")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketTaggingAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	tags, err := tags.ParseBucketXML(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		apiErr := api.errorCodes().ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		api.writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}

	configData, err := xml.Marshal(tags)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if err = api.Bucket.Metadata.Update(bucket, bucketTaggingConfig, configData); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseHeadersOnly(w)
}

// GetBucketTaggingHandler - GET Bucket tagging.
// ----------
func (api *Handler) GetBucketTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketTagging")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// check if user has permissions to perform this operation
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetBucketTaggingAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	config, err := api.Bucket.Metadata.GetTaggingConfig(bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	configData, err := xml.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseXML(w, configData)
}

// DeleteBucketTaggingHandler - DELETE Bucket tagging.
// ----------
func (api *Handler) DeleteBucketTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteBucketTagging")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutBucketTaggingAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	if err := api.Bucket.Metadata.Update(bucket, bucketTaggingConfig, nil); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseHeadersOnly(w)
}

// PutBucketReplicationConfigHandler - PUT Bucket replication configuration.
// ----------
// Add a replication configuration on the specified bucket as specified in https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketReplication.html
func (api *Handler) PutBucketReplicationConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutBucketReplicationConfig")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if !api.Capabilities.IsErasure {
		api.writeErrorResponseJSON(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}
	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutReplicationConfigurationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if versioned := api.Bucket.Versioning.Enabled(bucket); !versioned {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrReplicationNeedsVersioningError), r.URL)
		return
	}
	replicationConfig, err := replication.ParseConfig(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		apiErr := api.errorCodes().ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		api.writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}
	sameTarget, err := api.validateReplicationDestination(ctx, bucket, replicationConfig)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	// Validate the received bucket replication config
	if err = replicationConfig.Validate(bucket, sameTarget); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	configData, err := xml.Marshal(replicationConfig)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if err = api.Bucket.Metadata.Update(bucket, bucketReplicationConfig, configData); err != nil {
		if errors.Is(err, bucketpkg.ErrBucketConfigInvalidState) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrReplicationNeedsVersioningError), r.URL)
			return
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseHeadersOnly(w)
}

// GetBucketReplicationConfigHandler - GET Bucket replication configuration.
// ----------
// Gets the replication configuration for a bucket.
func (api *Handler) GetBucketReplicationConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketReplicationConfig")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// check if user has permissions to perform this operation
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetReplicationConfigurationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	config, err := api.Bucket.Metadata.GetReplicationConfig(ctx, bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	configData, err := xml.Marshal(config)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseXML(w, configData)
}

// DeleteBucketReplicationConfigHandler - DELETE Bucket replication config.
// ----------
func (api *Handler) DeleteBucketReplicationConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteBucketReplicationConfig")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))
	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutReplicationConfigurationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if err := api.Bucket.Metadata.Update(bucket, bucketReplicationConfig, nil); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Write success response.
	api.writeSuccessResponseHeadersOnly(w)
}

// GetBucketReplicationMetricsHandler - GET Bucket replication metrics.
// ----------
// Gets the replication metrics for a bucket.
func (api *Handler) GetBucketReplicationMetricsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetBucketReplicationMetrics")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// check if user has permissions to perform this operation
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetReplicationConfigurationAction, bucket, ""); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Check if bucket exists.
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	bucketStats := api.Notify.GetClusterBucketStats(r.Context(), bucket)
	bucketReplStats := BucketReplicationStats{}
	// sum up metrics from each node in the cluster
	for _, bucketStat := range bucketStats {
		bucketReplStats.FailedCount += bucketStat.ReplicationStats.FailedCount
		bucketReplStats.FailedSize += bucketStat.ReplicationStats.FailedSize
		bucketReplStats.PendingCount += bucketStat.ReplicationStats.PendingCount
		bucketReplStats.PendingSize += bucketStat.ReplicationStats.PendingSize
		bucketReplStats.ReplicaSize += bucketStat.ReplicationStats.ReplicaSize
		bucketReplStats.ReplicatedSize += bucketStat.ReplicationStats.ReplicatedSize
	}
	// add initial usage from the time of cluster up
	usageStat := api.Bucket.ReplicationStats.GetInitialUsage(bucket)
	bucketReplStats.FailedCount += usageStat.FailedCount
	bucketReplStats.FailedSize += usageStat.FailedSize
	bucketReplStats.PendingCount += usageStat.PendingCount
	bucketReplStats.PendingSize += usageStat.PendingSize
	bucketReplStats.ReplicaSize += usageStat.ReplicaSize
	bucketReplStats.ReplicatedSize += usageStat.ReplicatedSize

	if err := json.NewEncoder(w).Encode(&bucketReplStats); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	w.(http.Flusher).Flush()
}
