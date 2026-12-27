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
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"io"
	"math"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/hash"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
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
			if api.IAM.IsAllowed(iampolicy.Args{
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

// DeleteMultipleObjectsHandler - deletes multiple objects.
func (api *Handler) DeleteMultipleObjectsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteMultipleObjects")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Content-Length is required and should be non-zero
	// http://docs.aws.amazon.com/AmazonS3/latest/API/multiobjectdeleteapi.html
	if r.ContentLength <= 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	// Authenticate signed requests and validate session claims before request
	// integrity or XML processing. Per-item authorization remains later because
	// each entry selects its own version and ETag conditions.
	if api.getRequestAuthType(r) != authTypeAnonymous {
		if _, _, _, s3Error := api.validateSignature(api.getRequestAuthType(r), r); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	}

	// The max. XML contains 100000 object names (each at most 1024 bytes long) + XML overhead
	const maxBodySize = 2 * 100000 * 1024
	body, integrityError := api.readRequestChecksumBody(ctx, r, maxBodySize)
	if integrityError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(integrityError), r.URL)
		return
	}

	// Unmarshal list of keys to be deleted only after body integrity succeeds.
	deleteObjects := &DeleteObjectsRequest{}
	if err := api.xmlDecoder(bytes.NewReader(body), deleteObjects, int64(len(body))); err != nil {
		api.Logger.LogIf(ctx, err, logger.Application)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Convert object name delete objects if it has `/` in the beginning.
	for i := range deleteObjects.Objects {
		deleteObjects.Objects[i].ObjectName = api.trimLeadingSlash(deleteObjects.Objects[i].ObjectName)
	}

	// Populate ReqInfo.AccessKey before GetBucketInfo while preserving the
	// existing per-item authorization behavior.
	api.checkRequestAuthType(ctx, r, policy.DeleteObjectAction, bucket, "")

	// Before proceeding validate if bucket exists.
	_, err := objectAPI.GetBucketInfo(ctx, bucket)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	deleteObjectsFn := objectAPI.DeleteObjects
	if len(deleteObjects.Objects) == 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedXML), r.URL)
		return
	}

	uniqueObjects, _, hasConditional, validationCode := api.validateDeleteObjectsConditions(deleteObjects.Objects)
	if validationCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(validationCode), r.URL)
		return
	}
	if hasConditional {
		if !api.conditionalDeleteSupported() {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
		replicationConfig, configErr := api.getReplicationConfig(ctx, bucket)
		if configErr != nil {
			if _, absent := configErr.(types.BucketReplicationConfigNotFound); !absent {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, configErr), r.URL)
				return
			}
		}
		if replicationConfig != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
	}

	versioned := api.Bucket.Versioning.Enabled(bucket)
	versionSuspended := api.Bucket.Versioning.Suspended(bucket)
	getObjectInfoFn := objectAPI.GetObjectInfo
	var (
		hasLockEnabled, hasLifecycleConfig, replicateSync bool
		goi                                               types.ObjectInfo
		gerr                                              error
	)
	replicateDeletes := api.hasReplicationRules(ctx, bucket, deleteObjects.Objects)
	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); rcfg.LockEnabled {
		hasLockEnabled = true
	}
	if _, err := api.Bucket.Metadata.GetLifecycleConfig(bucket); err == nil {
		hasLifecycleConfig = true
	}
	preErrors := make([]DeleteError, len(uniqueObjects))
	// Finish every entry's authoritative authorization before storage mutation.
	// Any denial suppresses the backend delete for the entire batch.
	authorizationFailed := false
	for u := range uniqueObjects {
		entry := &uniqueObjects[u]
		object := entry.object
		policyRequest := ""
		if entry.condition != nil {
			policyRequest = entry.policyIfMatch
		}
		apiErrCode := api.checkDeleteObjectItemAuthType(ctx, r, bucket, object.ObjectName, object.VersionID, policyRequest, "")
		var tagLookupErr error
		if apiErrCode == ErrAccessDenied && entry.condition != nil {
			current, lookupErr := getObjectInfoFn(ctx, bucket, object.ObjectName, types.ObjectOptions{
				Versioned: versioned, VersionSuspended: versionSuspended,
			})
			objectTags := ""
			if lookupErr == nil && !current.DeleteMarker {
				objectTags = current.UserTags
			}
			retryCode := api.checkDeleteObjectItemAuthType(ctx, r, bucket, object.ObjectName, object.VersionID, policyRequest, objectTags)
			if retryCode == ErrNone {
				apiErrCode = ErrNone
				if lookupErr != nil && !types.IsErrObjectNotFound(types.ToObjectErr(lookupErr, bucket, object.ObjectName)) {
					tagLookupErr = lookupErr
				}
			} else {
				apiErrCode = retryCode
			}
		}
		if apiErrCode != ErrNone {
			if apiErrCode == ErrSignatureDoesNotMatch || apiErrCode == ErrInvalidAccessKeyID {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(apiErrCode), r.URL)
				return
			}
			authorizationFailed = true
			apiErr := api.errorCodes().ToAPIErr(apiErrCode)
			preErrors[u] = DeleteError{
				Code:      apiErr.Code,
				Message:   apiErr.Description,
				Key:       object.ObjectName,
				VersionID: object.VersionID,
			}
			continue
		}
		if tagLookupErr != nil {
			apiErr := api.toAPIError(ctx, tagLookupErr)
			preErrors[u] = DeleteError{
				Code:      apiErr.Code,
				Message:   apiErr.Description,
				Key:       object.ObjectName,
				VersionID: object.VersionID,
			}
			continue
		}
		if object.VersionID != "" && object.VersionID != types.NullVersionID {
			if _, err := uuid.Parse(object.VersionID); err != nil {
				api.Logger.LogIf(ctx, fmt.Errorf("invalid version-id specified %w", err))
				apiErr := api.errorCodes().ToAPIErr(ErrNoSuchVersion)
				preErrors[u] = DeleteError{
					Code:      apiErr.Code,
					Message:   apiErr.Description,
					Key:       object.ObjectName,
					VersionID: object.VersionID,
				}
				continue
			}
		}

		goi, gerr = types.ObjectInfo{}, error(nil)
		if replicateDeletes || hasLockEnabled || hasLifecycleConfig || entry.condition != nil {
			goi, gerr = getObjectInfoFn(ctx, bucket, object.ObjectName, types.ObjectOptions{
				VersionID:        object.VersionID,
				Versioned:        versioned,
				VersionSuspended: versionSuspended,
			})
		}
		if hasLifecycleConfig && gerr == nil {
			object.PurgeTransitioned = goi.TransitionStatus
		}
		if replicateDeletes {
			replicate, repsync := api.checkReplicateDelete(ctx, bucket, types.ObjectToDelete{
				ObjectName: object.ObjectName,
				VersionID:  object.VersionID,
			}, goi, gerr)
			replicateSync = repsync
			if replicate {
				policyRequest := withDeleteObjectConditions(r, object.VersionID, "")
				if apiErrCode := api.checkRequestAuthType(ctx, policyRequest, policy.ReplicateDeleteAction, bucket, object.ObjectName); apiErrCode != ErrNone {
					if apiErrCode == ErrSignatureDoesNotMatch || apiErrCode == ErrInvalidAccessKeyID {
						api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(apiErrCode), r.URL)
						return
					}
					authorizationFailed = true
					apiErr := api.errorCodes().ToAPIErr(apiErrCode)
					preErrors[u] = DeleteError{
						Code:      apiErr.Code,
						Message:   apiErr.Description,
						Key:       object.ObjectName,
						VersionID: object.VersionID,
					}
					continue
				}
				if object.VersionID != "" {
					object.VersionPurgeStatus = types.Pending
				} else {
					object.DeleteMarkerReplicationStatus = string(replication.Pending)
				}
			}
		}
		if hasLockEnabled {
			enforce := object.VersionID != ""
			if !enforce && object.VersionID == "" && !versioned && !goi.DeleteMarker {
				enforce = true
			}
			if enforce {
				if apiErrCode := api.enforceRetentionBypassForDelete(ctx, r, bucket, object, goi, gerr); apiErrCode != ErrNone {
					if apiErrCode == ErrAccessDenied {
						authorizationFailed = true
					}
					apiErr := api.errorCodes().ToAPIErr(apiErrCode)
					preErrors[u] = DeleteError{
						Code:      apiErr.Code,
						Message:   apiErr.Description,
						Key:       object.ObjectName,
						VersionID: object.VersionID,
					}
					continue
				}
			}
		}
		if entry.condition != nil {
			condition := entry.condition
			objectName := object.ObjectName
			objectVersionID := object.VersionID
			policyValue := entry.policyIfMatch
			condition.Authorize = func(current types.ObjectInfo) error {
				objectTags := ""
				if !current.DeleteMarker {
					objectTags = current.UserTags
				}
				if api.authorizeDeleteObjectItemCondition(ctx, r, bucket, objectName, objectVersionID, policyValue, condition.Any, objectTags) != ErrNone {
					return errAuthentication
				}
				return nil
			}
			object.ObjectIfMatchCondition = condition
		}
		entry.object = object
	}

	deleteList := make([]types.ObjectToDelete, 0, len(uniqueObjects))
	backendIndexes := make([]int, len(uniqueObjects))
	backendUniqueIndexes := make([]int, 0, len(uniqueObjects))
	for u := range uniqueObjects {
		backendIndexes[u] = -1
		if preErrors[u].Code != "" {
			continue
		}
		backendIndexes[u] = len(deleteList)
		backendUniqueIndexes = append(backendUniqueIndexes, u)
		deleteList = append(deleteList, uniqueObjects[u].object)
	}
	var backendObjects []types.DeletedObject
	var backendErrors []error
	if !authorizationFailed && len(deleteList) != 0 {
		deleteOpts := types.ObjectOptions{
			Versioned:        versioned,
			VersionSuspended: versionSuspended,
		}
		if hasLockEnabled {
			deleteOpts.MutationPrecondition = api.objectLockDeletePrecondition(r, bucket)
		}
		backendObjects, backendErrors = deleteObjectsFn(ctx, bucket, deleteList, deleteOpts)
	}

	type deleteOutcome struct {
		deleted types.DeletedObject
		success bool
	}
	outcomes := make([]deleteOutcome, len(uniqueObjects))
	uniqueErrors := make([]DeleteError, len(uniqueObjects))
	copy(uniqueErrors, preErrors)
	backendAuthorizationFailed := false
	for backendIndex, err := range backendErrors {
		if err == nil || backendIndex >= len(backendUniqueIndexes) {
			continue
		}
		u := backendUniqueIndexes[backendIndex]
		if errors.Is(err, types.ErrConditionalAuthorizationAborted) {
			backendAuthorizationFailed = true
			continue
		}
		conditional := uniqueObjects[u].condition != nil
		if !conditional && (types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err)) {
			continue
		}
		if errors.Is(err, errAuthentication) {
			backendAuthorizationFailed = true
		}
		apiErr := api.toAPIError(ctx, err)
		uniqueErrors[u] = DeleteError{
			Code:      apiErr.Code,
			Message:   apiErr.Description,
			Key:       uniqueObjects[u].object.ObjectName,
			VersionID: uniqueObjects[u].object.VersionID,
		}
	}
	for u := range uniqueObjects {
		if uniqueErrors[u].Code != "" || authorizationFailed || backendAuthorizationFailed {
			continue
		}
		backendIndex := backendIndexes[u]
		if backendIndex < 0 || backendIndex >= len(backendErrors) {
			continue
		}
		err := backendErrors[backendIndex]
		conditional := uniqueObjects[u].condition != nil
		if err == nil || (!conditional && (types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err))) {
			deleted := backendObjects[backendIndex]
			if deleted.ObjectName == "" {
				deleted.ObjectName = uniqueObjects[u].object.ObjectName
			}
			if deleted.VersionID == "" && uniqueObjects[u].object.VersionID != "" {
				deleted.VersionID = uniqueObjects[u].object.VersionID
			}
			if replicateDeletes {
				deleted.DeleteMarkerReplicationStatus = uniqueObjects[u].object.DeleteMarkerReplicationStatus
				deleted.VersionPurgeStatus = uniqueObjects[u].object.VersionPurgeStatus
			}
			outcomes[u] = deleteOutcome{deleted: deleted, success: true}
			continue
		}
		apiErr := api.toAPIError(ctx, err)
		uniqueErrors[u] = DeleteError{
			Code:      apiErr.Code,
			Message:   apiErr.Description,
			Key:       uniqueObjects[u].object.ObjectName,
			VersionID: uniqueObjects[u].object.VersionID,
		}
	}

	deletedByOriginal := make([]*types.DeletedObject, len(deleteObjects.Objects))
	errorsByOriginal := make([]DeleteError, len(deleteObjects.Objects))
	for u := range uniqueObjects {
		for _, originalIndex := range uniqueObjects[u].originalIndexes {
			if outcomes[u].success {
				deleted := outcomes[u].deleted
				deletedByOriginal[originalIndex] = &deleted
			} else if uniqueErrors[u].Code != "" {
				errorsByOriginal[originalIndex] = uniqueErrors[u]
			}
		}
	}
	deletedObjects := make([]types.DeletedObject, 0, len(deleteObjects.Objects))
	for _, deleted := range deletedByOriginal {
		if deleted != nil && deleted.ObjectName != "" {
			deletedObjects = append(deletedObjects, *deleted)
		}
	}
	deleteErrors := make([]DeleteError, 0, len(deleteObjects.Objects))
	for _, deleteError := range errorsByOriginal {
		if deleteError.Code != "" {
			deleteErrors = append(deleteErrors, deleteError)
		}
	}

	// Generate response
	response := api.generateMultiDeleteResponse(deleteObjects.Quiet, deletedObjects, deleteErrors)
	encodedSuccessResponse := api.encodeResponse(response)

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
	for u := range uniqueObjects {
		if !outcomes[u].success {
			continue
		}
		dobj := outcomes[u].deleted
		if replicateDeletes {
			if dobj.DeleteMarkerReplicationStatus == string(replication.Pending) || dobj.VersionPurgeStatus == types.Pending {
				dv := types.DeletedObjectVersionInfo{
					DeletedObject: dobj,
					Bucket:        bucket,
				}
				api.scheduleReplicationDelete(ctx, dv, objectAPI, replicateSync)
			}
		}

		eventName := event.ObjectRemovedDelete
		objInfo := types.ObjectInfo{
			Name:         dobj.ObjectName,
			VersionID:    dobj.VersionID,
			DeleteMarker: dobj.DeleteMarker,
		}
		if objInfo.DeleteMarker {
			objInfo.VersionID = dobj.DeleteMarkerVersionID
			eventName = event.ObjectRemovedDeleteMarkerCreated
		}

		api.sendEvent(notifypkg.EventArgs{
			EventName:    eventName,
			BucketName:   bucket,
			Object:       objInfo,
			ReqParams:    api.extractReqParams(r),
			RespElements: api.extractRespElements(w),
			UserAgent:    r.UserAgent(),
			Host:         handlers.GetSourceIP(r),
		})
	}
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
func (api *Handler) PostPolicyBucketHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PostPolicyBucket")
	if sseErr := api.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if _, ok := crypto.IsRequested(r.Header); !objectAPI.IsEncryptionSupported() && ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")

	// Require Content-Length to be set in the request
	size := r.ContentLength
	if size < 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	resource, err := api.getResource(r.URL.Path, r.Host, api.Config.DomainNames)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}

	// Make sure that the URL does not contain object name.
	if bucket != path.Clean(resource[1:]) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMethodNotAllowed), r.URL)
		return
	}

	// Here the parameter is the size of the form data that should
	// be loaded in memory, the remaining being put in temporary files.
	reader, err := r.MultipartReader()
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return
	}

	// Read multipart data and save in memory and in the disk if needed
	form, err := reader.ReadForm(maxFormMemory)
	if err != nil {
		api.Logger.LogIf(ctx, err, logger.Application)
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return
	}

	// Remove all tmp files created during multipart upload
	defer form.RemoveAll()

	// Extract all form fields
	fileBody, fileName, fileSize, formValues, err := api.extractPostPolicyFormValues(ctx, form)
	if err != nil {
		api.Logger.LogIf(ctx, err, logger.Application)
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return
	}

	if sseErr := api.rejectUnsupportedSSEForm(http.Header(formValues)); sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}

	// Check if file is provided, error out otherwise.
	if fileBody == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrPOSTFileRequired), r.URL)
		return
	}

	// Close multipart file
	defer fileBody.Close()

	formValues.Set("Bucket", bucket)
	if fileName != "" && strings.Contains(formValues.Get("Key"), "${filename}") {
		// S3 feature to replace ${filename} found in Key form field
		// by the filename attribute passed in multipart
		formValues.Set("Key", strings.Replace(formValues.Get("Key"), "${filename}", fileName, -1))
	}
	object := api.trimLeadingSlash(formValues.Get("Key"))
	for _, key := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockRetainUntilDate,
		xhttp.AmzObjectLockLegalHold,
		objectlock.AmzObjectLockEventHold,
		objectlock.AmzObjectLockEventHoldDurationDays,
		objectlock.AmzObjectLockEventHoldDurationYears,
	} {
		if values, ok := formValues[http.CanonicalHeaderKey(key)]; ok {
			r.Header[http.CanonicalHeaderKey(key)] = append([]string(nil), values...)
		}
	}
	r = api.withObjectLockDefaultConditions(r, bucket)

	successRedirect := formValues.Get("success_action_redirect")
	successStatus := formValues.Get("success_action_status")
	var redirectURL *url.URL
	if successRedirect != "" {
		redirectURL, err = url.Parse(successRedirect)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
			return
		}
	}

	// Verify policy signature.
	cred, errCode := api.doesPolicySignatureMatch(formValues)
	if errCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(errCode), r.URL)
		return
	}

	// Once signature is validated, check if the user has
	// explicit permissions for the user.
	var claims map[string]interface{}
	{
		token := formValues.Get(xhttp.AmzSecurityToken)
		if token != "" && cred.AccessKey == "" {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNoAccessKey), r.URL)
			return
		}

		if cred.IsServiceAccount() && token == "" {
			token = cred.SessionToken
		}

		if subtle.ConstantTimeCompare([]byte(token), []byte(cred.SessionToken)) != 1 {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidToken), r.URL)
			return
		}

		// Extract claims if any.
		claims, err = api.getClaimsFromToken(token)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		if !api.IAM.IsAllowed(iampolicy.Args{
			AccountName:     cred.AccessKey,
			Action:          iampolicy.PutObjectAction,
			ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims),
			BucketName:      bucket,
			ObjectName:      object,
			IsOwner:         api.ActiveCred.AccessKey == cred.AccessKey,
			Claims:          claims,
		}) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
			return
		}
	}
	owner := api.ActiveCred.AccessKey == cred.AccessKey

	policyBytes, err := base64.StdEncoding.DecodeString(formValues.Get("Policy"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return
	}

	lengthRange := contentLengthRange{}
	// Handle policy if it is set.
	if len(policyBytes) > 0 {
		postPolicyForm, err := api.parsePostPolicyForm(bytes.NewReader(policyBytes))
		if err != nil {
			errAPI := api.errorCodes().ToAPIErr(ErrPostPolicyConditionInvalidFormat)
			errAPI.Description = fmt.Sprintf("%s '(%s)'", errAPI.Description, err)
			api.writeErrorResponse(ctx, w, errAPI, r.URL)
			return
		}

		// Make sure formValues adhere to policy restrictions.
		if err = api.checkPostPolicy(formValues, postPolicyForm); err != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErrWithErr(ErrAccessDenied, err), r.URL)
			return
		}

		lengthRange = postPolicyForm.Conditions.ContentLengthRange
	}

	// POST always enforces the decoded single-request limit and bucket quota,
	// even when its signed policy has no content-length-range condition.
	if sizeErr := api.validatePostObjectSize(fileSize, lengthRange); sizeErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sizeErr), r.URL)
		return
	}
	if err := api.enforceBucketQuota(ctx, bucket, fileSize); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Extract metadata to be saved from received Form.
	metadata := make(map[string]string)
	err = api.extractMetadataFromMime(ctx, textproto.MIMEHeader(formValues), metadata)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if containsReplicaReplicationStatus(r.Header.Get(xhttp.AmzBucketReplicationStatus)) ||
		containsReplicaReplicationStatus(replicationStatusFromMetadata(metadata)) {
		if !api.IAM.IsAllowed(iampolicy.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.ReplicateObjectAction,
			ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims),
			BucketName:      bucket,
			ObjectName:      object,
			IsOwner:         owner,
			Claims:          claims,
		}) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
			return
		}
	}

	retentionPermErr, holdPermErr := ErrNone, ErrNone
	now, nowErr := objectlock.UTCNowNTP()
	if nowErr != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
		return
	}
	if objectlock.IsObjectLockRetentionRequested(r.Header) {
		request, parseErr := objectlock.ParseObjectLockRequestHeadersAt(r.Header, now)
		if parseErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, parseErr), r.URL)
			return
		}
		if _, transErr := objectlock.TransitionRetention(map[string]string{}, &request, now); transErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, transErr), r.URL)
			return
		}
		retDate := request.RetainUntilDate.Time
		days := 0
		if !retDate.IsZero() {
			days = int(math.Ceil(math.Abs(retDate.Sub(now).Hours()) / 24))
		}
		retentionPermErr = api.isPutRetentionAllowed(bucket, object, days, retDate, request.Mode, "", false, r, cred, owner, claims)
	} else if !objectlock.IsObjectLockLegalHoldRequested(r.Header) {
		if retentionCfg, cfgErr := api.Bucket.ObjectLock.Get(bucket); cfgErr == nil && retentionCfg.LockEnabled && (retentionCfg.EventHold != nil || retentionCfg.Validity > 0) {
			retMode := retentionCfg.Mode
			retDate := time.Time{}
			if retentionCfg.EventHold != nil {
				if days, totalErr := retentionCfg.EventHold.TotalDays(); totalErr == nil {
					retDate = now.Add(time.Duration(days) * 24 * time.Hour)
				}
				if retentionCfg.Validity > 0 {
					fixedDate := now.Add(retentionCfg.Validity)
					if fixedDate.After(retDate) {
						retDate = fixedDate
					}
				}
			} else {
				retDate = now.Add(retentionCfg.Validity)
			}
			days := 0
			if !retDate.IsZero() {
				days = int(math.Ceil(math.Abs(retDate.Sub(now).Hours()) / 24))
			}
			retentionPermErr = api.isPutRetentionAllowed(bucket, object, days, retDate, retMode, "", false, r, cred, owner, claims)
		}
	}
	if objectlock.IsObjectLockLegalHoldRequested(r.Header) && !api.IAM.IsAllowed(iampolicy.Args{
		AccountName: cred.AccessKey, Groups: cred.Groups, Action: iampolicy.PutObjectLegalHoldAction,
		ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims), BucketName: bucket,
		ObjectName: object, IsOwner: owner, Claims: claims,
	}) {
		holdPermErr = ErrAccessDenied
	}
	lockResult, lockErr := api.resolvePutObjectLock(ctx, r, bucket, object, objectAPI.GetObjectInfo, retentionPermErr, holdPermErr, false)
	if lockErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(lockErr), r.URL)
		return
	}
	applyLockResultMetadata(metadata, lockResult)

	checksumRequest := postObjectChecksumRequest(r, formValues)
	checksumStream, checksumReader, checksumErr := newObjectChecksumStream(checksumRequest, fileBody)
	if checksumErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumErr), r.URL)
		return
	}

	hashReader, err := hash.NewReader(checksumReader, fileSize, "", "", fileSize)
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	rawReader := hashReader
	pReader := types.NewPutObjReader(rawReader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata
	var objectEncryptionKey crypto.ObjectKey

	// Check if bucket encryption is enabled
	if _, err = api.Bucket.SSEConfig.Get(bucket); err == nil {
		// This request header needs to be set prior to setting ObjectOptions
		if !crypto.SSEC.IsRequested(r.Header) {
			r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		}
	}

	var opts types.ObjectOptions
	opts, err = api.putOpts(ctx, r, bucket, object, metadata)
	if err != nil {
		api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
		return
	}
	if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, bucket, object, &opts, objectAPI.GetObjectInfo); overwriteErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
		return
	}
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsRequested(formValues); ok && !types.HasSuffix(object, types.SlashSeparator) { // handle SSE requests
			if crypto.SSECopy.IsRequested(r.Header) {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
				return
			}
			var reader io.Reader
			var key []byte
			if crypto.SSEC.IsRequested(formValues) {
				key, err = api.ParseSSECustomerHeader(formValues)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return
				}
			}
			reader, objectEncryptionKey, err = api.newEncryptReader(hashReader, key, bucket, object, metadata, crypto.S3.IsRequested(formValues))
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
			info := types.ObjectInfo{Size: fileSize}
			// do not try to verify encrypted content
			hashReader, err = hash.NewReader(reader, crypto.EncryptedSize(info), "", "", fileSize)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
			pReader, err = crypto.WithEncryption(pReader, hashReader, &objectEncryptionKey)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}
	}

	objInfo, err := objectAPI.PutObject(ctx, bucket, object, pReader, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// We must not use the http.Header().Set method here because some (broken)
	// clients expect the ETag header key to be literally "ETag" - not "Etag" (case-sensitive).
	// Therefore, we have to set the ETag directly as map entry.
	w.Header()[xhttp.ETag] = []string{`"` + objInfo.ETag + `"`}

	// Set the relevant version ID as part of the response header.
	if objInfo.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}

	checksumStream.setResponseHeaders(w)
	w.Header().Set(xhttp.Location, api.getObjectLocation(r, api.Config.DomainNames, bucket, object))

	// Notify object created event.
	defer api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedPost,
		BucketName:   objInfo.Bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})

	if successRedirect != "" {
		// Replace raw query params..
		redirectURL.RawQuery = api.getRedirectPostRawQuery(objInfo)
		api.writeRedirectSeeOther(w, redirectURL.String())
		return
	}

	// Decide what http response to send depending on success_action_status parameter
	switch successStatus {
	case "201":
		resp := api.encodeResponse(PostResponse{
			Bucket:   objInfo.Bucket,
			Key:      objInfo.Name,
			ETag:     `"` + objInfo.ETag + `"`,
			Location: w.Header().Get(xhttp.Location),
		})
		api.writeResponse(w, http.StatusCreated, resp, MimeXML)
	case "200":
		api.writeSuccessResponseHeadersOnly(w)
	default:
		api.writeSuccessNoContent(w)
	}
}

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
