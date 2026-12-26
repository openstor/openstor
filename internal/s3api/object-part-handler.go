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

const (
	amzMultipartUploadStatus      = "x-amz-multipart-upload-status"
	getPartPreflightMaxNoProgress = 64
)

type getPartHeaderCapture struct {
	header http.Header
}

func newGetPartHeaderCapture() *getPartHeaderCapture {
	return &getPartHeaderCapture{header: make(http.Header)}
}

func (c *getPartHeaderCapture) Header() http.Header       { return c.header }
func (c *getPartHeaderCapture) Write([]byte) (int, error) { return 0, nil }
func (c *getPartHeaderCapture) WriteHeader(int)           {}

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

func getGetPartChecksumHeaders(objInfo types.ObjectInfo, partNumber int, completed bool) (map[string]string, error) {
	state, hasState, err := validateGetPartChecksumState(objInfo, completed)
	if err != nil || !hasState {
		return nil, err
	}
	part, ok := multipart.SelectPartChecksum(state, partNumber)
	if !ok {
		return nil, nil
	}
	if raw := copyMetadataValue(objInfo.UserDefined, types.ReservedMetadataPrefix+"actual-size"); raw != "" {
		if actualSize, parseErr := strconv.ParseInt(raw, 10, 64); parseErr == nil && part.Size != actualSize {
			return nil, errObjectAttributesChecksumMismatch
		}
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
	checksumMode, checksumModeValid := parseChecksumMode(r.Header)
	if !checksumModeValid {
		s3.writeErrorResponse(ctx, w, invalidChecksumModeError(), r.URL)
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
		if errors.As(err, &invalidVersion) {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		if authCode := s3.checkUnknownGetPartAuthType(ctx, r, bucket, object); authCode != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(authCode), r.URL)
			return
		}
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	defer gr.Close()
	readDone := make(chan struct{})
	defer close(readDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = gr.Close()
		case <-readDone:
		}
	}()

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
	s3.applyObjectLockReadHeaders(&objInfo, getRetPerms == ErrNone)

	headers := newGetPartHeaderCapture()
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
				headers.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			}
		}
	}

	var checksumHeaders map[string]string
	if checksumMode {
		if checksumHeaders, err = getGetPartChecksumHeaders(objInfo, partNumber, resolvedIdentity.Completed); err != nil {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
	}
	if err = s3.setObjectHeaders(headers, getPartHeaderObjectInfo(objInfo), rs, opts); err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	for name, value := range checksumHeaders {
		headers.Header().Set(name, value)
	}
	if objInfo.StorageClass != "" {
		headers.Header().Set(xhttp.AmzStorageClass, objInfo.StorageClass)
	} else {
		headers.Header().Set(xhttp.AmzStorageClass, globalOpenStorDefaultStorageClass)
	}
	headers.Header().Set(amzMultipartUploadStatus, status)
	s3.setHeadGetRespHeaders(headers, r.URL.Query())

	// Preflight the initial chunk before committing success headers or status.
	// A corrupt first read then still produces a clean error XML response, and
	// ranged reads do not commit 206 before the reader has produced data.
	initialBuffer := make([]byte, 32*1024)
	var (
		pending    []byte
		readErr    error
		noProgress int
	)
	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, ctxErr), r.URL)
			return
		}
		n, nextErr := gr.Read(initialBuffer)
		if n > 0 {
			if nextErr != nil && nextErr != io.EOF {
				s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, nextErr), r.URL)
				return
			}
			pending = initialBuffer[:n]
			readErr = nextErr
			break
		}
		if nextErr != nil {
			if nextErr == io.EOF {
				readErr = io.EOF
				break
			}
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, nextErr), r.URL)
			return
		}
		noProgress++
		if noProgress >= getPartPreflightMaxNoProgress {
			s3.Logger.LogIf(ctx, io.ErrNoProgress)
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, io.ErrNoProgress), r.URL)
			return
		}
	}
	for name, values := range headers.Header() {
		w.Header()[name] = append([]string(nil), values...)
	}
	responseStatus := http.StatusOK
	if rs != nil {
		responseStatus = http.StatusPartialContent
	}
	w.WriteHeader(responseStatus)

	httpWriter := ioutil.WriteOnClose(w)
	if len(pending) > 0 {
		if _, err = httpWriter.Write(pending); err != nil {
			s3.Logger.LogIf(ctx, err)
			return
		}
	}
	if readErr != nil && readErr != io.EOF {
		s3.Logger.LogIf(ctx, readErr)
		return
	}
	if readErr != io.EOF {
		if _, err = io.Copy(httpWriter, gr); err != nil {
			s3.Logger.LogIf(ctx, err)
			return
		}
	}
	if err = httpWriter.Close(); err != nil {
		s3.Logger.LogIf(ctx, err)
		return
	}
}
