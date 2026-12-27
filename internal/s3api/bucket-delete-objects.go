// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/openstor/openstor/internal/logger"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
)

type deleteObjectsRequest struct {
	bucket             string
	objects            *DeleteObjectsRequest
	uniqueObjects      []deleteObjectUniqueEntry
	versioned          bool
	versionSuspended   bool
	replicateDeletes   bool
	hasLockEnabled     bool
	hasLifecycleConfig bool
}

type deleteObjectsPlan struct {
	uniqueObjects        []deleteObjectUniqueEntry
	preErrors            []DeleteError
	backendIndexes       []int
	backendUniqueIndexes []int
	deleteList           []types.ObjectToDelete
	authorizationFailed  bool
	replicateSync        bool
}

type deleteObjectOutcome struct {
	deleted types.DeletedObject
	success bool
}

type deleteObjectsResult struct {
	outcomes                   []deleteObjectOutcome
	uniqueErrors               []DeleteError
	backendAuthorizationFailed bool
}

func (api *Handler) DeleteMultipleObjectsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteMultipleObjects")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	req, ok := api.decodeDeleteObjectsRequest(ctx, w, r, objectAPI)
	if !ok {
		return
	}
	plan, ok := api.prepareDeleteObjectsBatch(ctx, w, r, req, objectAPI)
	if !ok {
		return
	}
	result := api.executeDeleteObjectsBatch(ctx, r, req, plan, objectAPI)
	api.writeDeleteObjectsResult(ctx, w, r, req, plan, result, objectAPI)
}

func (api *Handler) decodeDeleteObjectsRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*deleteObjectsRequest, bool) {
	bucket := api.urlVar(r, "bucket")
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return nil, false
	}
	if r.ContentLength <= 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return nil, false
	}
	if api.getRequestAuthType(r) != authTypeAnonymous {
		if _, _, _, s3Error := api.validateSignature(api.getRequestAuthType(r), r); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return nil, false
		}
	}
	const maxBodySize = 2 * 100000 * 1024
	body, integrityError := api.readRequestChecksumBody(ctx, r, maxBodySize)
	if integrityError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(integrityError), r.URL)
		return nil, false
	}
	deleteObjects := &DeleteObjectsRequest{}
	if err := api.xmlDecoder(bytes.NewReader(body), deleteObjects, int64(len(body))); err != nil {
		api.Logger.LogIf(ctx, err, logger.Application)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	for i := range deleteObjects.Objects {
		deleteObjects.Objects[i].ObjectName = api.trimLeadingSlash(deleteObjects.Objects[i].ObjectName)
	}
	api.checkRequestAuthType(ctx, r, policy.DeleteObjectAction, bucket, "")
	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	if len(deleteObjects.Objects) == 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedXML), r.URL)
		return nil, false
	}
	uniqueObjects, _, hasConditional, validationCode := api.validateDeleteObjectsConditions(deleteObjects.Objects)
	if validationCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(validationCode), r.URL)
		return nil, false
	}
	if hasConditional {
		if !api.conditionalDeleteSupported() {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return nil, false
		}
		replicationConfig, configErr := api.getReplicationConfig(ctx, bucket)
		if configErr != nil {
			if _, absent := configErr.(types.BucketReplicationConfigNotFound); !absent {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, configErr), r.URL)
				return nil, false
			}
		}
		if replicationConfig != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return nil, false
		}
	}
	request := &deleteObjectsRequest{
		bucket: bucket, objects: deleteObjects, uniqueObjects: uniqueObjects,
		versioned:        api.Bucket.Versioning.Enabled(bucket),
		versionSuspended: api.Bucket.Versioning.Suspended(bucket),
		replicateDeletes: api.hasReplicationRules(ctx, bucket, deleteObjects.Objects),
	}
	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); rcfg.LockEnabled {
		request.hasLockEnabled = true
	}
	if _, err := api.Bucket.Metadata.GetLifecycleConfig(bucket); err == nil {
		request.hasLifecycleConfig = true
	}
	return request, true
}

func (api *Handler) prepareDeleteObjectsBatch(ctx context.Context, w http.ResponseWriter, r *http.Request, req *deleteObjectsRequest, objectAPI types.ObjectLayer) (*deleteObjectsPlan, bool) {
	bucket := req.bucket
	uniqueObjects := req.uniqueObjects
	getObjectInfoFn := objectAPI.GetObjectInfo
	preErrors := make([]DeleteError, len(uniqueObjects))
	authorizationFailed := false
	replicateSync := false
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
				Versioned: req.versioned, VersionSuspended: req.versionSuspended,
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
				return nil, false
			}
			authorizationFailed = true
			apiErr := api.errorCodes().ToAPIErr(apiErrCode)
			preErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: object.ObjectName, VersionID: object.VersionID}
			continue
		}
		if tagLookupErr != nil {
			apiErr := api.toAPIError(ctx, tagLookupErr)
			preErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: object.ObjectName, VersionID: object.VersionID}
			continue
		}
		if object.VersionID != "" && object.VersionID != types.NullVersionID {
			if _, err := uuid.Parse(object.VersionID); err != nil {
				api.Logger.LogIf(ctx, fmt.Errorf("invalid version-id specified %w", err))
				apiErr := api.errorCodes().ToAPIErr(ErrNoSuchVersion)
				preErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: object.ObjectName, VersionID: object.VersionID}
				continue
			}
		}
		var goi types.ObjectInfo
		var gerr error
		if req.replicateDeletes || req.hasLockEnabled || req.hasLifecycleConfig || entry.condition != nil {
			goi, gerr = getObjectInfoFn(ctx, bucket, object.ObjectName, types.ObjectOptions{
				VersionID: object.VersionID, Versioned: req.versioned, VersionSuspended: req.versionSuspended,
			})
		}
		if req.hasLifecycleConfig && gerr == nil {
			object.PurgeTransitioned = goi.TransitionStatus
		}
		if req.replicateDeletes {
			replicate, repsync := api.checkReplicateDelete(ctx, bucket, types.ObjectToDelete{ObjectName: object.ObjectName, VersionID: object.VersionID}, goi, gerr)
			replicateSync = repsync
			if replicate {
				policyRequest := withDeleteObjectConditions(r, object.VersionID, "")
				if apiErrCode := api.checkRequestAuthType(ctx, policyRequest, policy.ReplicateDeleteAction, bucket, object.ObjectName); apiErrCode != ErrNone {
					if apiErrCode == ErrSignatureDoesNotMatch || apiErrCode == ErrInvalidAccessKeyID {
						api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(apiErrCode), r.URL)
						return nil, false
					}
					authorizationFailed = true
					apiErr := api.errorCodes().ToAPIErr(apiErrCode)
					preErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: object.ObjectName, VersionID: object.VersionID}
					continue
				}
				if object.VersionID != "" {
					object.VersionPurgeStatus = types.Pending
				} else {
					object.DeleteMarkerReplicationStatus = string(replication.Pending)
				}
			}
		}
		if req.hasLockEnabled {
			enforce := object.VersionID != ""
			if !enforce && object.VersionID == "" && !req.versioned && !goi.DeleteMarker {
				enforce = true
			}
			if enforce {
				if apiErrCode := api.enforceRetentionBypassForDelete(ctx, r, bucket, object, goi, gerr); apiErrCode != ErrNone {
					if apiErrCode == ErrAccessDenied {
						authorizationFailed = true
					}
					apiErr := api.errorCodes().ToAPIErr(apiErrCode)
					preErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: object.ObjectName, VersionID: object.VersionID}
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
	plan := &deleteObjectsPlan{
		uniqueObjects: uniqueObjects, preErrors: preErrors,
		backendIndexes:       make([]int, len(uniqueObjects)),
		backendUniqueIndexes: make([]int, 0, len(uniqueObjects)),
		deleteList:           make([]types.ObjectToDelete, 0, len(uniqueObjects)),
		authorizationFailed:  authorizationFailed, replicateSync: replicateSync,
	}
	for u := range uniqueObjects {
		plan.backendIndexes[u] = -1
		if preErrors[u].Code != "" {
			continue
		}
		plan.backendIndexes[u] = len(plan.deleteList)
		plan.backendUniqueIndexes = append(plan.backendUniqueIndexes, u)
		plan.deleteList = append(plan.deleteList, uniqueObjects[u].object)
	}
	return plan, true
}

func (api *Handler) executeDeleteObjectsBatch(ctx context.Context, r *http.Request, req *deleteObjectsRequest, plan *deleteObjectsPlan, objectAPI types.ObjectLayer) *deleteObjectsResult {
	var backendObjects []types.DeletedObject
	var backendErrors []error
	if !plan.authorizationFailed && len(plan.deleteList) != 0 {
		deleteOpts := types.ObjectOptions{Versioned: req.versioned, VersionSuspended: req.versionSuspended}
		if req.hasLockEnabled {
			deleteOpts.MutationPrecondition = api.objectLockDeletePrecondition(r, req.bucket)
		}
		backendObjects, backendErrors = objectAPI.DeleteObjects(ctx, req.bucket, plan.deleteList, deleteOpts)
	}
	outcomes := make([]deleteObjectOutcome, len(plan.uniqueObjects))
	uniqueErrors := make([]DeleteError, len(plan.uniqueObjects))
	copy(uniqueErrors, plan.preErrors)
	backendAuthorizationFailed := false
	for backendIndex, err := range backendErrors {
		if err == nil || backendIndex >= len(plan.backendUniqueIndexes) {
			continue
		}
		u := plan.backendUniqueIndexes[backendIndex]
		if errors.Is(err, types.ErrConditionalAuthorizationAborted) {
			backendAuthorizationFailed = true
			continue
		}
		conditional := plan.uniqueObjects[u].condition != nil
		if !conditional && (types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err)) {
			continue
		}
		if errors.Is(err, errAuthentication) {
			backendAuthorizationFailed = true
		}
		apiErr := api.toAPIError(ctx, err)
		uniqueErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: plan.uniqueObjects[u].object.ObjectName, VersionID: plan.uniqueObjects[u].object.VersionID}
	}
	for u := range plan.uniqueObjects {
		if uniqueErrors[u].Code != "" || plan.authorizationFailed || backendAuthorizationFailed {
			continue
		}
		backendIndex := plan.backendIndexes[u]
		if backendIndex < 0 || backendIndex >= len(backendErrors) {
			continue
		}
		err := backendErrors[backendIndex]
		conditional := plan.uniqueObjects[u].condition != nil
		if err == nil || (!conditional && (types.IsErrObjectNotFound(err) || types.IsErrVersionNotFound(err))) {
			deleted := backendObjects[backendIndex]
			if deleted.ObjectName == "" {
				deleted.ObjectName = plan.uniqueObjects[u].object.ObjectName
			}
			if deleted.VersionID == "" && plan.uniqueObjects[u].object.VersionID != "" {
				deleted.VersionID = plan.uniqueObjects[u].object.VersionID
			}
			if req.replicateDeletes {
				deleted.DeleteMarkerReplicationStatus = plan.uniqueObjects[u].object.DeleteMarkerReplicationStatus
				deleted.VersionPurgeStatus = plan.uniqueObjects[u].object.VersionPurgeStatus
			}
			outcomes[u] = deleteObjectOutcome{deleted: deleted, success: true}
			continue
		}
		apiErr := api.toAPIError(ctx, err)
		uniqueErrors[u] = DeleteError{Code: apiErr.Code, Message: apiErr.Description, Key: plan.uniqueObjects[u].object.ObjectName, VersionID: plan.uniqueObjects[u].object.VersionID}
	}
	return &deleteObjectsResult{outcomes: outcomes, uniqueErrors: uniqueErrors, backendAuthorizationFailed: backendAuthorizationFailed}
}

func (api *Handler) writeDeleteObjectsResult(ctx context.Context, w http.ResponseWriter, r *http.Request, req *deleteObjectsRequest, plan *deleteObjectsPlan, result *deleteObjectsResult, objectAPI types.ObjectLayer) {
	uniqueObjects := plan.uniqueObjects
	outcomes := result.outcomes
	uniqueErrors := result.uniqueErrors
	deletedByOriginal := make([]*types.DeletedObject, len(req.objects.Objects))
	errorsByOriginal := make([]DeleteError, len(req.objects.Objects))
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
	deletedObjects := make([]types.DeletedObject, 0, len(req.objects.Objects))
	for _, deleted := range deletedByOriginal {
		if deleted != nil && deleted.ObjectName != "" {
			deletedObjects = append(deletedObjects, *deleted)
		}
	}
	deleteErrors := make([]DeleteError, 0, len(req.objects.Objects))
	for _, deleteError := range errorsByOriginal {
		if deleteError.Code != "" {
			deleteErrors = append(deleteErrors, deleteError)
		}
	}
	response := api.generateMultiDeleteResponse(req.objects.Quiet, deletedObjects, deleteErrors)
	encodedSuccessResponse := api.encodeResponse(response)
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
	for u := range uniqueObjects {
		if !outcomes[u].success {
			continue
		}
		dobj := outcomes[u].deleted
		if req.replicateDeletes {
			if dobj.DeleteMarkerReplicationStatus == string(replication.Pending) || dobj.VersionPurgeStatus == types.Pending {
				dv := types.DeletedObjectVersionInfo{DeletedObject: dobj, Bucket: req.bucket}
				api.scheduleReplicationDelete(ctx, dv, objectAPI, plan.replicateSync)
			}
		}
		eventName := event.ObjectRemovedDelete
		objInfo := types.ObjectInfo{Name: dobj.ObjectName, VersionID: dobj.VersionID, DeleteMarker: dobj.DeleteMarker}
		if objInfo.DeleteMarker {
			objInfo.VersionID = dobj.DeleteMarkerVersionID
			eventName = event.ObjectRemovedDeleteMarkerCreated
		}
		api.sendEvent(notifypkg.EventArgs{
			EventName: eventName, BucketName: req.bucket, Object: objInfo,
			ReqParams: api.extractReqParams(r), RespElements: api.extractRespElements(w),
			UserAgent: r.UserAgent(), Host: handlers.GetSourceIP(r),
		})
	}
}
