// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"io"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/openstor/openstor-kits/sio"
	"github.com/openstor/openstor-sdk/v8/pkg/encrypt"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/etag"
	"github.com/openstor/openstor/pkg/fips"
	"github.com/openstor/openstor/pkg/hash"
)

type copyObjectPartRequest struct {
	sourceBucket       string
	sourceObject       string
	destinationBucket  string
	destinationObject  string
	query              uploadPartQuery
	sourceOptions      types.ObjectOptions
	destinationOptions types.ObjectOptions
	getOptions         types.ObjectOptions
	rangeSpec          *types.HTTPRangeSpec
	rangeError         error
}

type copyObjectPartSource struct {
	reader      *types.GetObjectReader
	info        types.ObjectInfo
	startOffset int64
	length      int64
}

type copyObjectPartPrepared struct {
	request             copyObjectPartRequest
	sourceInfo          types.ObjectInfo
	destinationOptions  types.ObjectOptions
	checksumStream      *objectChecksumStream
	objectEncryptionKey crypto.ObjectKey
	startOffset         int64
	length              int64
	compressor          io.Closer
	encrypted           bool
}

// CopyObjectPartHandler uploads a part by copying data from an existing object as data source.
func (api *Handler) CopyObjectPartHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "CopyObjectPart")
	if sseErr := api.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if s3Err := validateObjectWriteLayer(r, objectAPI); s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}
	destinationBucket, destinationObject, ok := api.authorizeCopyObjectPartDestination(ctx, w, r)
	if !ok {
		return
	}
	req, ok := api.parseCopyObjectPartRequest(ctx, w, r, destinationBucket, destinationObject)
	if !ok {
		return
	}
	source, ok := api.openCopyObjectPartSource(ctx, w, r, objectAPI, req)
	if !ok {
		return
	}
	if source.reader != nil {
		defer source.reader.Close()
	}
	prepared, ok := api.prepareCopyObjectPart(ctx, w, r, objectAPI, req, source)
	if !ok {
		return
	}
	if prepared.compressor != nil {
		defer prepared.compressor.Close()
	}
	api.executeCopyObjectPart(ctx, w, r, objectAPI, prepared)
}

func (api *Handler) authorizeCopyObjectPartDestination(ctx context.Context, w http.ResponseWriter, r *http.Request) (bucket, object string, ok bool) {
	bucket = api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return "", "", false
	}
	if s3Error := api.checkRequestAuthType(ctx, api.withRequestObjectTags(r, ""), policy.PutObjectAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return "", "", false
	}
	return bucket, object, true
}

func (api *Handler) parseCopyObjectPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, destinationBucket, destinationObject string) (copyObjectPartRequest, bool) {
	cpSrcPath, vid := api.getCopySource(r)
	srcBucket, srcObject := types.Path2BucketObject(cpSrcPath)
	if srcObject == "" || srcBucket == "" {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return copyObjectPartRequest{}, false
	}
	if vid != "" && vid != types.NullVersionID {
		if _, err := uuid.Parse(vid); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.VersionNotFound{
				Bucket: srcBucket, Object: srcObject, VersionID: vid,
			}), r.URL)
			return copyObjectPartRequest{}, false
		}
	}
	query, code := parseUploadPartQuery(r.URL.Query())
	if code != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
		return copyObjectPartRequest{}, false
	}
	srcOpts, err := api.copySrcOpts(ctx, r, srcBucket, srcObject)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartRequest{}, false
	}
	srcOpts.VersionID = vid
	getOpts := types.ObjectOptions{VersionID: srcOpts.VersionID}
	if srcOpts.ServerSideEncryption != nil {
		getOpts.ServerSideEncryption = encrypt.SSE(srcOpts.ServerSideEncryption)
	}
	dstOpts, err := api.copyDstOpts(ctx, r, destinationBucket, destinationObject, nil)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartRequest{}, false
	}
	var rs *types.HTTPRangeSpec
	var parseRangeErr error
	if rangeHeader := r.Header.Get(xhttp.AmzCopySourceRange); rangeHeader != "" {
		rs, parseRangeErr = api.parseCopyPartRangeSpec(rangeHeader)
	}
	return copyObjectPartRequest{
		sourceBucket: srcBucket, sourceObject: srcObject,
		destinationBucket: destinationBucket, destinationObject: destinationObject,
		query:         query,
		sourceOptions: srcOpts, destinationOptions: dstOpts, getOptions: getOpts,
		rangeSpec: rs, rangeError: parseRangeErr,
	}, true
}

func (api *Handler) openCopyObjectPartSource(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req copyObjectPartRequest) (copyObjectPartSource, bool) {
	getOpts := req.getOptions
	sourceAuthorizationChecked := false
	getOpts.AuthorizeReadFn = func(o types.ObjectInfo) bool {
		sourceAuthorizationChecked = true
		if s3Error := api.checkCopySourceAuthType(ctx, r, req.sourceBucket, req.sourceObject, req.sourceOptions.VersionID, o.UserTags); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return true
		}
		return false
	}
	checkCopyPartPrecondFn := func(o types.ObjectInfo) bool {
		if !sourceAuthorizationChecked && getOpts.AuthorizeReadFn(o) {
			return true
		}
		if objectAPI.IsEncryptionSupported() {
			if _, err := api.DecryptObjectInfo(&o, r); err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return true
			}
		}
		if api.checkCopyObjectPartPreconditions(ctx, w, r, o) {
			return true
		}
		if req.rangeError != nil {
			api.Logger.LogIf(ctx, req.rangeError)
			api.writeCopyPartErr(ctx, w, req.rangeError, r.URL)
			return true
		}
		return false
	}
	getOpts.CheckPrecondFn = checkCopyPartPrecondFn
	gr, err := objectAPI.GetObjectNInfo(ctx, req.sourceBucket, req.sourceObject, req.rangeSpec, r.Header, types.ReadLock, getOpts)
	if !sourceAuthorizationChecked {
		objectTags := ""
		if gr != nil {
			objectTags = gr.ObjInfo.UserTags
		}
		if s3Error := api.checkCopySourceAuthType(ctx, r, req.sourceBucket, req.sourceObject, req.sourceOptions.VersionID, objectTags); s3Error != ErrNone {
			if gr != nil {
				gr.Close()
			}
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return copyObjectPartSource{}, false
		}
	}
	if err != nil {
		if types.IsErrPreconditionFailed(err) {
			return copyObjectPartSource{}, false
		}
		if api.Bucket.Versioning.Enabled(req.sourceBucket) && gr != nil {
			if gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
				w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
				w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
			}
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartSource{}, false
	}
	success := false
	defer func() {
		if !success && gr != nil {
			_ = gr.Close()
		}
	}()
	srcInfo := gr.ObjInfo
	actualPartSize, err := crypto.GetActualSize(srcInfo)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartSource{}, false
	}
	if partRangeErr := api.checkCopyPartRangeWithSize(req.rangeSpec, actualPartSize); partRangeErr != nil {
		api.writeCopyPartErr(ctx, w, partRangeErr, r.URL)
		return copyObjectPartSource{}, false
	}
	startOffset, length, err := req.rangeSpec.GetOffsetLength(actualPartSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartSource{}, false
	}
	if api.isMaxAllowedPartSize(length) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return copyObjectPartSource{}, false
	}
	if err := api.enforceBucketQuota(ctx, req.destinationBucket, length); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartSource{}, false
	}
	success = true
	return copyObjectPartSource{reader: gr, info: srcInfo, startOffset: startOffset, length: length}, true
}

func (api *Handler) prepareCopyObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req copyObjectPartRequest, source copyObjectPartSource) (copyObjectPartPrepared, bool) {
	length := source.length
	reader := io.Reader(etag.NewReader(source.reader, nil))
	mi, err := objectAPI.GetMultipartInfo(ctx, req.destinationBucket, req.destinationObject, req.query.uploadID, req.destinationOptions)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartPrepared{}, false
	}
	checksumStream, reader, checksumCode := newMultipartChecksumStream(r, reader, mi.UserDefined, req.query.partNumber, source.length)
	if checksumCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
		return copyObjectPartPrepared{}, false
	}
	_, isCompressed := mi.UserDefined[types.ReservedMetadataPrefix+"compression"]
	var compressor io.Closer
	success := false
	defer func() {
		if !success && compressor != nil {
			_ = compressor.Close()
		}
	}()
	if isCompressed {
		s2c := api.newS2CompressReader(reader, source.length)
		compressor = s2c
		reader = etag.Wrap(s2c, reader)
		length = -1
	}
	srcInfo := source.info
	srcInfo.Reader, err = hash.NewReader(reader, length, "", "", source.length)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartPrepared{}, false
	}
	dstOpts, err := api.copyDstOpts(ctx, r, req.destinationBucket, req.destinationObject, mi.UserDefined)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return copyObjectPartPrepared{}, false
	}
	pReader := types.NewPutObjReader(srcInfo.Reader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata
	_, isEncrypted := crypto.IsEncrypted(mi.UserDefined)
	var objectEncryptionKey crypto.ObjectKey
	if objectAPI.IsEncryptionSupported() && isEncrypted {
		if !crypto.SSEC.IsRequested(r.Header) && crypto.SSEC.IsEncrypted(mi.UserDefined) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrSSEMultipartEncrypted), r.URL)
			return copyObjectPartPrepared{}, false
		}
		if crypto.S3.IsEncrypted(mi.UserDefined) && crypto.SSEC.IsRequested(r.Header) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrSSEMultipartEncrypted), r.URL)
			return copyObjectPartPrepared{}, false
		}
		var key []byte
		if crypto.SSEC.IsRequested(r.Header) {
			key, err = api.ParseSSECustomerRequest(r)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return copyObjectPartPrepared{}, false
			}
		}
		key, err = api.decryptObjectInfo(key, req.destinationBucket, req.destinationObject, mi.UserDefined)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return copyObjectPartPrepared{}, false
		}
		copy(objectEncryptionKey[:], key)
		partEncryptionKey := objectEncryptionKey.DerivePartKey(uint32(req.query.partNumber))
		encReader, err := sio.EncryptReader(reader, sio.Config{Key: partEncryptionKey[:], CipherSuites: fips.CipherSuitesDARE()})
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return copyObjectPartPrepared{}, false
		}
		reader = etag.Wrap(encReader, reader)
		wantSize := int64(-1)
		if length >= 0 {
			info := types.ObjectInfo{Size: length}
			wantSize = crypto.EncryptedSize(info)
		}
		srcInfo.Reader, err = hash.NewReader(reader, wantSize, "", "", source.length)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return copyObjectPartPrepared{}, false
		}
		pReader, err = crypto.WithEncryption(pReader, srcInfo.Reader, &objectEncryptionKey)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return copyObjectPartPrepared{}, false
		}
	}
	srcInfo.PutObjReader = pReader
	success = true
	return copyObjectPartPrepared{
		request: req, sourceInfo: srcInfo, destinationOptions: dstOpts,
		checksumStream: checksumStream, objectEncryptionKey: objectEncryptionKey,
		startOffset: source.startOffset, length: length, compressor: compressor, encrypted: isEncrypted,
	}, true
}

func (api *Handler) executeCopyObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, prepared copyObjectPartPrepared) {
	partInfo, err := objectAPI.CopyObjectPart(ctx, prepared.request.sourceBucket, prepared.request.sourceObject,
		prepared.request.destinationBucket, prepared.request.destinationObject, prepared.request.query.uploadID, prepared.request.query.partNumber,
		prepared.startOffset, prepared.length, prepared.sourceInfo, prepared.request.sourceOptions, prepared.destinationOptions)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if prepared.encrypted {
		partInfo.ETag = crypto.TryDecryptETag(prepared.objectEncryptionKey[:], partInfo.ETag, crypto.SSEC.IsRequested(r.Header))
	}
	if partInfo.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, partInfo.VersionID)
	}
	response, err := api.generateCopyObjectPartResponse(partInfo.ETag, partInfo.LastModified)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInternalError), r.URL)
		return
	}
	prepared.checksumStream.setCopyPartResponse(&response)
	encodedSuccessResponse := api.encodeResponse(response)
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}
