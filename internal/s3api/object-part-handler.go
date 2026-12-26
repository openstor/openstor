// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/ioutil"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const amzMultipartUploadStatus = "x-amz-multipart-upload-status"

func getPartChecksumEnabled(header http.Header) bool {
	values := checksumHeaderValues(header, "x-amz-checksum-mode")
	return len(values) == 1 && strings.EqualFold(values[0], "ENABLED")
}

func getPartHeaderObjectInfo(objInfo types.ObjectInfo) types.ObjectInfo {
	raw := copyMetadataValue(objInfo.UserDefined, types.ReservedMetadataPrefix+"actual-size")
	if raw == "" {
		return objInfo
	}
	logicalSize, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || logicalSize < 0 {
		return objInfo
	}
	headerInfo := objInfo
	headerInfo.Size = logicalSize
	headerInfo.UserDefined = make(map[string]string)
	for key, value := range objInfo.UserDefined {
		if strings.HasPrefix(strings.ToLower(key), types.ReservedMetadataPrefixLower) {
			continue
		}
		headerInfo.UserDefined[key] = value
	}
	return headerInfo
}

func getGetPartChecksumHeaders(objInfo types.ObjectInfo, partNumber int) (map[string]string, error) {
	raw := copyMetadataValue(objInfo.UserDefined, checksum.PartStateMetadataKey)
	if raw == "" {
		return nil, nil
	}
	state, err := checksum.DecodePartState(raw)
	if err != nil {
		return nil, err
	}
	part, ok := multipart.SelectPartChecksum(state, partNumber)
	if !ok {
		return nil, nil
	}
	return map[string]string{
		state.Algorithm.Header(): base64.StdEncoding.EncodeToString(part.Digest),
		amzChecksumType:          state.Type.String(),
		amzChecksumAlgorithm:     state.Algorithm.String(),
	}, nil
}

// GetPartHandler streams a single part of an in-progress or completed
// multipart upload using the persisted upload identity.
func (s3 *Handler) GetPartHandler(w http.ResponseWriter, r *http.Request) {
	ctx := s3.newContext(r, w, "GetPart")
	if sseErr := s3.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}
	defer s3.Logger.AuditLog(ctx, w, r, s3.mustGetClaimsFromToken(r))

	objectAPI := s3.ObjectAPI()
	if objectAPI == nil {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if crypto.SSEC.IsRequested(r.Header) || crypto.SSECopy.IsRequested(r.Header) {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}

	bucket := s3.urlVar(r, "bucket")
	object, err := s3.unescapePath(s3.urlVar(r, "object"))
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	query := r.URL.Query()
	if _, present := query["part"]; !present {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	partValue, parseErr := strconv.ParseInt(query.Get(xhttp.PartNumber), 10, 64)
	uploadID := query.Get(xhttp.UploadID)
	if parseErr != nil || partValue < 1 || partValue > types.MaxPartID || uploadID == "" {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	partNumber := int(partValue)

	var rs *types.HTTPRangeSpec
	if rangeHeader := r.Header.Get(xhttp.Range); rangeHeader != "" {
		rs, err = types.ParseRequestRangeSpec(rangeHeader)
		if err == types.ErrInvalidRange {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRange), r.URL)
			return
		}
		if err != nil {
			s3.Logger.LogIf(ctx, err, logger.Application)
			rs = nil
		}
	}

	opts, err := s3.getOpts(ctx, r, bucket, object)
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	opts.PartNumber = 0

	// Validate signature/session before storage resolution. Object-action
	// denial is finalized once the upload identity selects its version.
	if s3Error := s3.checkRequestAuthType(ctx, s3.withObjectTags(r, ""), policy.GetObjectAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	var resolvedIdentity checksum.UploadIdentity
	identityResolved := false
	authorizationChecked := false
	opts.AuthorizeReadFn = func(oi types.ObjectInfo) bool {
		authorizationChecked = true
		encoded := copyMetadataValue(oi.UserDefined, checksum.UploadIdentityMetadataKey)
		identity, decodeErr := checksum.DecodeUploadIdentity(encoded)
		if decodeErr != nil {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
			return true
		}
		resolvedIdentity = identity
		identityResolved = true
		versionedUpload := identity.VersionID != ""
		if s3Error := s3.checkGetPartAuthType(ctx, r, bucket, object, identity.VersionID, versionedUpload, !identity.Completed, oi.UserTags, nil); s3Error != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
			return true
		}
		return false
	}
	opts.CheckPrecondFn = func(oi types.ObjectInfo) bool {
		if !authorizationChecked && opts.AuthorizeReadFn != nil && opts.AuthorizeReadFn(oi) {
			return true
		}
		if objectAPI.IsEncryptionSupported() {
			if _, err := s3.DecryptObjectInfo(&oi, r); err != nil {
				s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
				return true
			}
		}
		return s3.checkPreconditions(ctx, w, r, oi, opts)
	}

	gr, err := objectAPI.GetObjectPart(ctx, bucket, object, uploadID, partNumber, rs, opts)
	if err != nil {
		if gr != nil {
			_ = gr.Close()
		}
		if types.IsErrPreconditionFailed(err) {
			return
		}
		if authorizationChecked {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		var invalidVersion types.InvalidVersionID
		var invalidArg types.InvalidArgument
		if errors.As(err, &invalidVersion) || errors.As(err, &invalidArg) {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		if authCode := s3.checkGetPartAuthType(ctx, r, bucket, object, "", false, false, "", err); authCode != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(authCode), r.URL)
			return
		}
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	defer gr.Close()

	objInfo := gr.ObjInfo
	if !identityResolved {
		encoded := copyMetadataValue(objInfo.UserDefined, checksum.UploadIdentityMetadataKey)
		identity, decodeErr := checksum.DecodeUploadIdentity(encoded)
		if decodeErr != nil {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInternalError), r.URL)
			return
		}
		resolvedIdentity = identity
	}
	status := "IN_PROGRESS"
	if resolvedIdentity.Completed {
		status = "COMPLETED"
	}

	if resolvedIdentity.Completed {
		if lc, err := s3.Bucket.Lifecycle.Get(bucket); err == nil {
			var action lifecycle.Action
			if s3.EvalActionFromLifecycle != nil {
				action = s3.EvalActionFromLifecycle(ctx, *lc, objInfo, false)
			} else {
				action = lc.ComputeAction(lifecycle.ObjectOpts{
					Name:             objInfo.Name,
					UserTags:         objInfo.UserTags,
					VersionID:        objInfo.VersionID,
					ModTime:          objInfo.ModTime,
					IsLatest:         objInfo.IsLatest,
					DeleteMarker:     objInfo.DeleteMarker,
					SuccessorModTime: objInfo.SuccessorModTime,
				})
			}
			if action == lifecycle.DeleteAction || action == lifecycle.DeleteVersionAction {
				s3.Bucket.Expiry.QueueExpiryTask(objInfo, action == lifecycle.DeleteVersionAction)
				s3.writeErrorResponseHeadersOnly(w, s3.errorCodes().ToAPIErr(ErrNoSuchKey))
				return
			}
		}
	}

	// Filter Object Lock metadata unless separate retention/legal-hold
	// permissions authorize exposing it, matching GetObject.
	getRetPerms := s3.checkRequestAuthType(ctx, r, policy.GetObjectRetentionAction, bucket, object)
	legalHoldPerms := s3.checkRequestAuthType(ctx, r, policy.GetObjectLegalHoldAction, bucket, object)
	objInfo.UserDefined = objectlock.FilterObjectLockMetadata(objInfo.UserDefined, getRetPerms != ErrNone, legalHoldPerms != ErrNone)

	if objectAPI.IsEncryptionSupported() {
		if kind, encrypted := crypto.IsEncrypted(objInfo.UserDefined); encrypted {
			switch kind {
			case crypto.SSEC:
				s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
				return
			case crypto.S3:
				key, decryptErr := s3.decryptObjectInfo(nil, bucket, object, objInfo.UserDefined)
				if decryptErr != nil {
					s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, decryptErr), r.URL)
					return
				}
				objInfo.ETag = crypto.TryDecryptETag(key, objInfo.ETag, false)
				w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			}
		}
	}

	var checksumHeaders map[string]string
	if getPartChecksumEnabled(r.Header) {
		if checksumHeaders, err = getGetPartChecksumHeaders(objInfo, partNumber); err != nil {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
	}
	if err = s3.setObjectHeaders(w, getPartHeaderObjectInfo(objInfo), rs, opts); err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	for name, value := range checksumHeaders {
		w.Header().Set(name, value)
	}
	if objInfo.StorageClass != "" {
		w.Header().Set(xhttp.AmzStorageClass, objInfo.StorageClass)
	} else {
		w.Header().Set(xhttp.AmzStorageClass, globalOpenStorDefaultStorageClass)
	}
	w.Header().Set(amzMultipartUploadStatus, status)
	s3.setHeadGetRespHeaders(w, r.URL.Query())

	httpWriter := ioutil.WriteOnClose(w)
	statusWritten := false
	if rs != nil {
		w.WriteHeader(http.StatusPartialContent)
		statusWritten = true
	}
	if _, err = io.Copy(httpWriter, gr); err != nil {
		if !httpWriter.HasWritten() && !statusWritten {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		s3.Logger.LogIf(ctx, err)
		return
	}
	if err = httpWriter.Close(); err != nil {
		if !httpWriter.HasWritten() && !statusWritten {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		s3.Logger.LogIf(ctx, err)
		return
	}
}
