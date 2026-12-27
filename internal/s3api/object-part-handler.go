// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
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
	raw := types.MetadataValueFold(objInfo.UserDefined, types.ReservedMetadataPrefix+"actual-size")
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
	if raw := types.MetadataValueFold(objInfo.UserDefined, types.ReservedMetadataPrefix+"actual-size"); raw != "" {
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
	req, ok := s3.parseGetPartRequest(ctx, w, r)
	if !ok {
		return
	}
	state := &getPartState{}
	s3.installGetPartCallbacks(ctx, w, r, objectAPI, &req, state)
	gr, err := objectAPI.GetObjectPart(ctx, req.bucket, req.object, req.uploadID, req.partNumber, req.rangeSpec, req.opts)
	if err != nil {
		if gr != nil {
			_ = gr.Close()
		}
		if types.IsErrPreconditionFailed(err) {
			return
		}
		if state.authorizationChecked {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		var invalidVersion types.InvalidVersionID
		if errors.As(err, &invalidVersion) {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		if authCode := s3.checkUnknownGetPartAuthType(ctx, r, req.bucket, req.object); authCode != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(authCode), r.URL)
			return
		}
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	defer gr.Close()
	headers, ok := s3.buildGetPartResponseHeaders(ctx, w, r, objectAPI, req, state, gr.ObjInfo)
	if !ok {
		return
	}
	s3.streamGetPart(ctx, w, r, gr, headers, req.rangeSpec)
}

type getPartRequest struct {
	bucket       string
	object       string
	uploadID     string
	partNumber   int
	rangeSpec    *types.HTTPRangeSpec
	opts         types.ObjectOptions
	checksumMode bool
}

type getPartState struct {
	identity             checksum.UploadIdentity
	identityResolved     bool
	authorizationChecked bool
}

func (s3 *Handler) parseGetPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) (getPartRequest, bool) {
	bucket := s3.urlVar(r, "bucket")
	object, err := s3.unescapePath(s3.urlVar(r, "object"))
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return getPartRequest{}, false
	}
	query := r.URL.Query()
	if _, present := query["part"]; !present {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return getPartRequest{}, false
	}
	partValue, parseErr := strconv.ParseInt(query.Get(xhttp.PartNumber), 10, 64)
	uploadID := query.Get(xhttp.UploadID)
	if parseErr != nil || partValue < 1 || partValue > types.MaxPartID || uploadID == "" {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return getPartRequest{}, false
	}
	var rs *types.HTTPRangeSpec
	if rangeHeader := r.Header.Get(xhttp.Range); rangeHeader != "" {
		rs, err = types.ParseRequestRangeSpec(rangeHeader)
		if err == types.ErrInvalidRange {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRange), r.URL)
			return getPartRequest{}, false
		}
		if err != nil {
			s3.Logger.LogIf(ctx, err, logger.Application)
			rs = nil
		}
	}
	opts, err := s3.getOpts(ctx, r, bucket, object)
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return getPartRequest{}, false
	}
	opts.PartNumber = 0
	if s3Error := s3.checkRequestAuthType(ctx, s3.withObjectTags(r, ""), policy.GetObjectAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
		return getPartRequest{}, false
	}
	checksumMode, checksumModeValid := parseChecksumMode(r.Header)
	if !checksumModeValid {
		s3.writeErrorResponse(ctx, w, invalidChecksumModeError(), r.URL)
		return getPartRequest{}, false
	}
	return getPartRequest{bucket: bucket, object: object, uploadID: uploadID, partNumber: int(partValue), rangeSpec: rs, opts: opts, checksumMode: checksumMode}, true
}

func (s3 *Handler) installGetPartCallbacks(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req *getPartRequest, state *getPartState) {
	req.opts.AuthorizeReadFn = func(oi types.ObjectInfo) bool {
		state.authorizationChecked = true
		encoded := types.MetadataValueFold(oi.UserDefined, checksum.UploadIdentityMetadataKey)
		identity, decodeErr := checksum.DecodeUploadIdentity(encoded)
		if decodeErr != nil {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
			return true
		}
		state.identity = identity
		state.identityResolved = true
		versionedUpload := identity.VersionID != ""
		if s3Error := s3.checkGetPartAuthType(ctx, r, req.bucket, req.object, identity.VersionID, versionedUpload, !identity.Completed, oi.UserTags, nil); s3Error != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(s3Error), r.URL)
			return true
		}
		return false
	}
	req.opts.CheckPrecondFn = func(oi types.ObjectInfo) bool {
		if !state.authorizationChecked && req.opts.AuthorizeReadFn != nil && req.opts.AuthorizeReadFn(oi) {
			return true
		}
		if objectAPI.IsEncryptionSupported() {
			if _, err := s3.DecryptObjectInfo(&oi, r); err != nil {
				s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
				return true
			}
		}
		return s3.checkPreconditions(ctx, w, r, oi, req.opts)
	}
}

func (s3 *Handler) buildGetPartResponseHeaders(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req getPartRequest, state *getPartState, objInfo types.ObjectInfo) (http.Header, bool) {
	if !state.identityResolved {
		encoded := types.MetadataValueFold(objInfo.UserDefined, checksum.UploadIdentityMetadataKey)
		identity, decodeErr := checksum.DecodeUploadIdentity(encoded)
		if decodeErr != nil {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInternalError), r.URL)
			return nil, false
		}
		state.identity = identity
	}
	status := "IN_PROGRESS"
	if state.identity.Completed {
		status = "COMPLETED"
	}
	if state.identity.Completed {
		if lc, err := s3.Bucket.Lifecycle.Get(req.bucket); err == nil {
			var action lifecycle.Action
			if s3.EvalActionFromLifecycle != nil {
				action = s3.EvalActionFromLifecycle(ctx, *lc, objInfo, false)
			} else {
				action = lc.ComputeAction(lifecycle.ObjectOpts{
					Name: objInfo.Name, UserTags: objInfo.UserTags, VersionID: objInfo.VersionID,
					ModTime: objInfo.ModTime, IsLatest: objInfo.IsLatest, DeleteMarker: objInfo.DeleteMarker,
					SuccessorModTime: objInfo.SuccessorModTime,
				})
			}
			if action == lifecycle.DeleteAction || action == lifecycle.DeleteVersionAction {
				s3.Bucket.Expiry.QueueExpiryTask(objInfo, action == lifecycle.DeleteVersionAction)
				s3.writeErrorResponseHeadersOnly(w, s3.errorCodes().ToAPIErr(ErrNoSuchKey))
				return nil, false
			}
		}
	}
	getRetPerms := s3.checkRequestAuthType(ctx, r, policy.GetObjectRetentionAction, req.bucket, req.object)
	legalHoldPerms := s3.checkRequestAuthType(ctx, r, policy.GetObjectLegalHoldAction, req.bucket, req.object)
	s3.applyObjectLockReadHeaders(&objInfo, getRetPerms == ErrNone, legalHoldPerms == ErrNone)
	headers := newGetPartHeaderCapture()
	if objectAPI.IsEncryptionSupported() {
		if kind, encrypted := crypto.IsEncrypted(objInfo.UserDefined); encrypted {
			switch kind {
			case crypto.SSEC:
				s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
				return nil, false
			case crypto.S3:
				key, decryptErr := s3.decryptObjectInfo(nil, req.bucket, req.object, objInfo.UserDefined)
				if decryptErr != nil {
					s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, decryptErr), r.URL)
					return nil, false
				}
				objInfo.ETag = crypto.TryDecryptETag(key, objInfo.ETag, false)
				headers.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			}
		}
	}
	var checksumHeaders map[string]string
	if req.checksumMode {
		var err error
		if checksumHeaders, err = getGetPartChecksumHeaders(objInfo, req.partNumber, state.identity.Completed); err != nil {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return nil, false
		}
	}
	if err := s3.setObjectHeaders(headers, getPartHeaderObjectInfo(objInfo), req.rangeSpec, req.opts); err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return nil, false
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
	return headers.Header(), true
}

func (s3 *Handler) streamGetPart(ctx context.Context, w http.ResponseWriter, r *http.Request, gr *types.GetObjectReader, headers http.Header, rs *types.HTTPRangeSpec) {
	readDone := make(chan struct{})
	defer close(readDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = gr.Close()
		case <-readDone:
		}
	}()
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
	for name, values := range headers {
		w.Header()[name] = append([]string(nil), values...)
	}
	responseStatus := http.StatusOK
	if rs != nil {
		responseStatus = http.StatusPartialContent
	}
	w.WriteHeader(responseStatus)
	httpWriter := ioutil.WriteOnClose(w)
	if len(pending) > 0 {
		if _, err := httpWriter.Write(pending); err != nil {
			s3.Logger.LogIf(ctx, err)
			return
		}
	}
	if readErr != nil && readErr != io.EOF {
		s3.Logger.LogIf(ctx, readErr)
		return
	}
	if readErr != io.EOF {
		if _, err := io.Copy(httpWriter, gr); err != nil {
			s3.Logger.LogIf(ctx, err)
			return
		}
	}
	if err := httpWriter.Close(); err != nil {
		s3.Logger.LogIf(ctx, err)
		return
	}
}
