// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/xml"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/crypto"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type whiteSpaceWriter struct {
	http.ResponseWriter
	http.Flusher
	written bool
}

func (w *whiteSpaceWriter) WriteHeader(statusCode int) {
	if !w.written {
		w.ResponseWriter.WriteHeader(statusCode)
	}
}

func (s3 *Handler) sendWhiteSpace(w *whiteSpaceWriter) <-chan bool {
	doneCh := make(chan bool)
	go func() {
		ticker := time.NewTicker(time.Second * 10)
		headerWritten := false
		for {
			select {
			case <-ticker.C:
				if !headerWritten {
					_, _ = w.ResponseWriter.Write([]byte(xml.Header))
					headerWritten = true
				}
				_, _ = w.ResponseWriter.Write([]byte(" "))
				w.written = true
				w.Flush()
			case doneCh <- headerWritten:
				ticker.Stop()
				return
			}
		}
	}()
	return doneCh
}

type completeMultipartUploadRequest struct {
	bucket   string
	object   string
	uploadID string
	parts    []types.CompletePart
	opts     types.ObjectOptions
}

// CompleteMultipartUploadHandler completes a multipart upload.
func (s3 *Handler) CompleteMultipartUploadHandler(w http.ResponseWriter, r *http.Request) {
	ctx := s3.newContext(r, w, "CompleteMultipartUpload")
	if sseErr := s3.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}
	defer s3.Logger.AuditLog(ctx, w, r, s3.mustGetClaimsFromToken(r))

	bucket := s3.urlVar(r, "bucket")
	object, err := s3.unescapePath(s3.urlVar(r, "object"))
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	objectAPI := s3.ObjectAPI()
	if objectAPI == nil {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	replicationState, ok := s3.authorizeCompleteMultipartUpload(ctx, w, r, objectAPI, bucket, object)
	if !ok {
		return
	}
	uploadID, parts, ok := s3.parseCompleteMultipartUpload(ctx, w, r)
	if !ok {
		return
	}
	req, ok := s3.prepareCompleteMultipartUpload(ctx, w, r, objectAPI, bucket, object, uploadID, parts, replicationState)
	if !ok {
		return
	}
	s3.executeCompleteMultipartUpload(ctx, w, r, objectAPI, req)
}

func (s3 *Handler) authorizeCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, bucket, object string) (replicationSourceState, bool) {
	if len(r.Header.Values(xhttp.IfMatch)) != 0 {
		if s3Error := s3.isReqAuthenticated(ctx, r, s3.Config.ServerRegion, serviceS3); s3Error != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
			return replicationSourceState{}, false
		}
		if s3Error := s3.authorizeObjectIfMatchBeforeWrite(ctx, r, bucket, object, objectAPI.GetObjectInfo); s3Error != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
			return replicationSourceState{}, false
		}
	} else {
		if s3Error := s3.checkRequestAuthType(ctx, r, policy.PutObjectAction, bucket, object); s3Error != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
			return replicationSourceState{}, false
		}
	}
	if authErr := s3.enforceReplicationMutationIAM(ctx, r, bucket, object); authErr != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, authErr), r.URL)
		return replicationSourceState{}, false
	}
	replicationState, stateCode := s3.parseReplicationSourceState(r)
	if stateCode != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(stateCode), r.URL)
		return replicationSourceState{}, false
	}
	return replicationState, true
}

func (s3 *Handler) parseCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request) (string, []types.CompletePart, bool) {
	if r.ContentLength <= 0 {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return "", nil, false
	}
	uploadID, _, _, _, s3Error := s3.getObjectResources(r.URL.Query())
	if s3Error != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
		return "", nil, false
	}
	complMultipartUpload := &types.CompleteMultipartUpload{}
	if err := s3.xmlDecoder(r.Body, complMultipartUpload, r.ContentLength); err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return "", nil, false
	}
	if len(complMultipartUpload.Parts) == 0 {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrMalformedXML), r.URL)
		return "", nil, false
	}
	if len(complMultipartUpload.Parts) > types.MaxPartID {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidMaxParts), r.URL)
		return "", nil, false
	}
	if !sort.IsSorted(types.CompletedParts(complMultipartUpload.Parts)) {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidPartOrder), r.URL)
		return "", nil, false
	}
	return uploadID, complMultipartUpload.Parts, true
}

func (s3 *Handler) prepareCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, bucket, object, uploadID string, requested []types.CompletePart, replicationState replicationSourceState) (completeMultipartUploadRequest, bool) {
	if objectlock.IsObjectLockRequested(r.Header) || objectlock.IsObjectLockGovernanceBypassSet(r.Header) {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	if _, _, _, s3Err := s3.checkPutObjectLockAllowed(ctx, r, bucket, object, objectAPI.GetObjectInfo, ErrNone, ErrNone); s3Err != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Err), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	mi, err := objectAPI.GetMultipartInfo(ctx, bucket, object, uploadID, types.ObjectOptions{})
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	var objectEncryptionKey []byte
	var isEncrypted, ssec bool
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsEncrypted(mi.UserDefined); ok {
			var key []byte
			isEncrypted = true
			ssec = crypto.SSEC.IsEncrypted(mi.UserDefined)
			if crypto.S3.IsEncrypted(mi.UserDefined) {
				objectEncryptionKey, err = s3.decryptObjectInfo(key, bucket, object, mi.UserDefined)
				if err != nil {
					s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
					return completeMultipartUploadRequest{}, false
				}
			}
		}
	}
	listPartsInfo, err := objectAPI.ListObjectParts(ctx, bucket, object, uploadID, 0, types.MaxPartID, types.ObjectOptions{})
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	partsMap := make(map[string]types.PartInfo, len(listPartsInfo.Parts))
	for _, part := range listPartsInfo.Parts {
		partsMap[strconv.Itoa(part.PartNumber)] = part
	}
	var logicalSize int64
	for _, requestedPart := range requested {
		stored, ok := partsMap[strconv.Itoa(requestedPart.PartNumber)]
		if !ok {
			continue
		}
		partSize := stored.ActualSize
		if partSize < 0 || partSize > types.MaxMultipartObjectSize-logicalSize {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
			return completeMultipartUploadRequest{}, false
		}
		logicalSize += partSize
	}
	if err := s3.enforceBucketQuota(ctx, bucket, logicalSize); err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	completeParts := make([]types.CompletePart, 0, len(requested))
	for _, part := range requested {
		part.ETag = types.CanonicalizeETag(part.ETag)
		if bkPartInfo, ok := partsMap[strconv.Itoa(part.PartNumber)]; ok {
			bkETag := bkPartInfo.ETag
			if isEncrypted {
				bkETag = crypto.TryDecryptETag(objectEncryptionKey, bkPartInfo.ETag, ssec)
			}
			if bkETag != part.ETag {
				s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidPart), r.URL)
				return completeMultipartUploadRequest{}, false
			}
			if isEncrypted {
				part.ETag = bkPartInfo.ETag
			}
		}
		completeParts = append(completeParts, part)
	}
	if checksumCode := validateMultipartCompletion(r, bucket, object, uploadID, mi, completeParts, logicalSize); checksumCode != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(checksumCode), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	completeOpts := types.ObjectOptions{
		Versioned:        s3.Bucket.Versioning.Enabled(bucket),
		VersionSuspended: s3.Bucket.Versioning.Suspended(bucket),
	}
	completeMeta := make(map[string]string, 6)
	if etag := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceETag)); etag != "" {
		completeMeta["etag"] = etag
	}
	if replicationState.Present {
		if code := validateReplicationStateVersion(replicationState, mi.VersionID); code != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(code), r.URL)
			return completeMultipartUploadRequest{}, false
		}
		if replicationState.HasChecksum {
			state, err := checksum.DecodePartState(mi.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || state.Algorithm != replicationState.ChecksumAlgorithm || state.Type != replicationState.ChecksumType {
				s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
				return completeMultipartUploadRequest{}, false
			}
		}
		if !replicationState.SourceMTimeZero() {
			completeOpts.MTime = replicationState.SourceMTime
		}
		if replicationState.HasEventHold || replicationState.HasUploadIdentity {
			if code := s3.applyReplicationSourceStateMetadata(ctx, bucket, object, completeMeta, replicationState, mi.VersionID); code != ErrNone {
				s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(code), r.URL)
				return completeMultipartUploadRequest{}, false
			}
		}
	}
	if len(completeMeta) != 0 {
		completeOpts.UserDefined = completeMeta
	}
	if conditionalError := s3.setObjectWriteConditions(ctx, r, bucket, object, &completeOpts); conditionalError != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(conditionalError), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	if overwriteErr := s3.enforceObjectOverwriteProtection(ctx, r, bucket, object, &completeOpts, objectAPI.GetObjectInfo); overwriteErr != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(overwriteErr), r.URL)
		return completeMultipartUploadRequest{}, false
	}
	return completeMultipartUploadRequest{bucket: bucket, object: object, uploadID: uploadID, parts: completeParts, opts: completeOpts}, true
}

func (s3 *Handler) writeCompleteMultipartError(ctx context.Context, w http.ResponseWriter, headerWritten bool, err APIError, reqURL *url.URL) {
	if !headerWritten {
		s3.writeErrorResponse(ctx, w, err, reqURL)
		return
	}
	switch err.Code {
	case "SlowDown", "XOpenStorServerNotInitialized", "XOpenStorReadQuorum", "XOpenStorWriteQuorum":
		w.Header().Set(xhttp.RetryAfter, "120")
	}
	errorResponse := s3.getAPIErrorResponse(ctx, err, reqURL.Path, w.Header().Get(xhttp.AmzRequestID), s3.Config.DeploymentID)
	_ = xml.NewEncoder(w).Encode(errorResponse)
	s3.setCommonHeaders(w)
	w.Header().Set(xhttp.ContentType, string(MimeXML))
	w.(http.Flusher).Flush()
}

func (s3 *Handler) executeCompleteMultipartUpload(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req completeMultipartUploadRequest) {
	s3.setEventStreamHeaders(w)
	keepAliveWriter := &whiteSpaceWriter{ResponseWriter: w, Flusher: w.(http.Flusher)}
	w = keepAliveWriter
	completeDoneCh := s3.sendWhiteSpace(keepAliveWriter)
	objInfo, err := objectAPI.CompleteMultipartUpload(ctx, req.bucket, req.object, req.uploadID, req.parts, req.opts)
	headerWritten := <-completeDoneCh
	if err != nil {
		s3.writeCompleteMultipartError(ctx, w, headerWritten, s3.toAPIError(ctx, err), r.URL)
		return
	}
	location := s3.getObjectLocation(r, s3.Config.DomainNames, req.bucket, req.object)
	response, err := s3.generateCompleteMultipartUploadResponse(req.bucket, req.object, location, objInfo.ETag)
	if err != nil {
		s3.writeCompleteMultipartError(ctx, w, headerWritten, s3.errorCodes().ToAPIErr(ErrInternalError), r.URL)
		return
	}
	if err = setCompleteMultipartChecksumResponse(&response, objInfo.UserDefined); err != nil {
		s3.writeCompleteMultipartError(ctx, w, headerWritten, s3.toAPIError(ctx, err), r.URL)
		return
	}
	var encodedSuccessResponse []byte
	if !headerWritten {
		encodedSuccessResponse = s3.encodeResponse(response)
	} else {
		if err = xml.NewEncoder(w).Encode(response); err != nil {
			s3.writeCompleteMultipartError(ctx, w, headerWritten, s3.toAPIError(ctx, err), r.URL)
			return
		}
	}
	if err = s3.setPutObjHeaders(w, objInfo, false); err != nil {
		s3.writeCompleteMultipartError(ctx, w, headerWritten, s3.errorCodes().ToAPIErr(ErrInternalError), r.URL)
		return
	}
	if replicate, sync := s3.mustReplicate(ctx, r, req.bucket, req.object, objInfo.UserDefined, objInfo.ReplicationStatus.String()); replicate {
		s3.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
	}
	s3.writeSuccessResponseXML(w, encodedSuccessResponse)
	s3.sendEvent(notifypkg.EventArgs{
		EventName: event.ObjectCreatedCompleteMultipartUpload, BucketName: req.bucket, Object: objInfo,
		ReqParams: s3.extractReqParams(r), RespElements: s3.extractRespElements(w),
		UserAgent: r.UserAgent(), Host: handlers.GetSourceIP(r),
	})
}
