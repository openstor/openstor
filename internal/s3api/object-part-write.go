// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstor/openstor-kits/sio"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/etag"
	"github.com/openstor/openstor/pkg/fips"
	"github.com/openstor/openstor/pkg/hash"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

type putObjectPartRequest struct {
	bucket     string
	object     string
	query      uploadPartQuery
	authType   authType
	size       int64
	actualSize int64
	md5hex     string
	sha256hex  string
	reader     io.Reader
}

type putObjectPartPrepared struct {
	request             putObjectPartRequest
	opts                types.ObjectOptions
	uploadInfo          types.MultipartInfo
	reader              *types.PutObjReader
	checksumStream      *objectChecksumStream
	objectEncryptionKey crypto.ObjectKey
	compressor          io.Closer
}

func (api *Handler) PutObjectPartHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectPart")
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
	req, ok := api.parsePutObjectPartRequest(ctx, w, r)
	if !ok {
		return
	}
	if !api.authorizePutObjectPartRequest(ctx, w, r, &req) {
		return
	}
	prepared, ok := api.preparePutObjectPart(ctx, w, r, objectAPI, req)
	if !ok {
		return
	}
	if prepared.compressor != nil {
		defer prepared.compressor.Close()
	}
	api.executePutObjectPart(ctx, w, r, objectAPI, prepared)
}

func (api *Handler) parsePutObjectPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request) (putObjectPartRequest, bool) {
	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return putObjectPartRequest{}, false
	}
	if _, ok := r.Header[xhttp.AmzCopySource]; ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return putObjectPartRequest{}, false
	}
	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidDigest), r.URL)
		return putObjectPartRequest{}, false
	}
	size := r.ContentLength
	authType := api.getRequestAuthType(r)
	if authType == authTypeStreamingSigned {
		if sizeStr, ok := r.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
				return putObjectPartRequest{}, false
			}
			size, err = strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return putObjectPartRequest{}, false
			}
		}
	}
	if size == -1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return putObjectPartRequest{}, false
	}
	if api.isMaxAllowedPartSize(size) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return putObjectPartRequest{}, false
	}
	query, code := parseUploadPartQuery(r.URL.Query())
	if code != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
		return putObjectPartRequest{}, false
	}
	return putObjectPartRequest{
		bucket: bucket, object: object, query: query, authType: authType,
		size: size, actualSize: size, md5hex: clientETag.String(), reader: r.Body,
	}, true
}

func (api *Handler) authorizePutObjectPartRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, req *putObjectPartRequest) bool {
	if s3Error := api.isPutActionAllowed(ctx, req.authType, req.bucket, req.object, r, iampolicy.PutObjectAction); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return false
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, req.bucket, req.object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return false
	}
	if _, stateCode := api.parseReplicationSourceState(r); stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return false
	}
	switch req.authType {
	case authTypeStreamingSigned:
		reader, s3Error := api.newSignV4ChunkedReader(r)
		if s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return false
		}
		req.reader = reader
	case authTypePresigned, authTypeSigned:
		if s3Error := api.reqSignatureV4Verify(r, api.Config.ServerRegion, serviceS3); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return false
		}
		if !api.skipContentSha256Cksum(r) {
			req.sha256hex = api.getContentSha256Cksum(r, serviceS3)
		}
	}
	return true
}

func (api *Handler) preparePutObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, req putObjectPartRequest) (putObjectPartPrepared, bool) {
	if err := api.enforceBucketQuota(ctx, req.bucket, req.size); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return putObjectPartPrepared{}, false
	}
	var opts types.ObjectOptions
	var err error
	if crypto.SSEC.IsRequested(r.Header) {
		opts, err = api.getOpts(ctx, r, req.bucket, req.object)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
	}
	mi, err := objectAPI.GetMultipartInfo(ctx, req.bucket, req.object, req.query.uploadID, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return putObjectPartPrepared{}, false
	}
	size := req.size
	md5hex := req.md5hex
	sha256hex := req.sha256hex
	actualSize := req.actualSize
	checksumStream, reader, s3Error := newMultipartChecksumStream(r, req.reader, mi.UserDefined, req.query.partNumber, actualSize)
	if s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return putObjectPartPrepared{}, false
	}
	var compressor io.Closer
	success := false
	defer func() {
		if !success && compressor != nil {
			_ = compressor.Close()
		}
	}()
	_, isCompressed := mi.UserDefined[types.ReservedMetadataPrefix+"compression"]
	if objectAPI.IsCompressionSupported() && isCompressed {
		actualReader, err := hash.NewReader(reader, size, md5hex, sha256hex, actualSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
		s2c := api.newS2CompressReader(actualReader, actualSize)
		compressor = s2c
		reader = etag.Wrap(s2c, actualReader)
		size = -1
		md5hex = ""
		sha256hex = ""
	}
	hashReader, err := hash.NewReader(reader, size, md5hex, sha256hex, actualSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return putObjectPartPrepared{}, false
	}
	pReader := types.NewPutObjReader(hashReader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata
	_, isEncrypted := crypto.IsEncrypted(mi.UserDefined)
	var objectEncryptionKey crypto.ObjectKey
	if objectAPI.IsEncryptionSupported() && isEncrypted {
		if !crypto.SSEC.IsRequested(r.Header) && crypto.SSEC.IsEncrypted(mi.UserDefined) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrSSEMultipartEncrypted), r.URL)
			return putObjectPartPrepared{}, false
		}
		opts, err = api.putOpts(ctx, r, req.bucket, req.object, mi.UserDefined)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
		var key []byte
		if crypto.SSEC.IsRequested(r.Header) {
			key, err = api.ParseSSECustomerRequest(r)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return putObjectPartPrepared{}, false
			}
		}
		key, err = api.decryptObjectInfo(key, req.bucket, req.object, mi.UserDefined)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
		copy(objectEncryptionKey[:], key)
		partEncryptionKey := objectEncryptionKey.DerivePartKey(uint32(req.query.partNumber))
		in := io.Reader(hashReader)
		if size > encryptBufferThreshold {
			in = bufio.NewReaderSize(hashReader, encryptBufferSize)
		}
		reader, err = sio.EncryptReader(in, sio.Config{Key: partEncryptionKey[:], CipherSuites: fips.CipherSuitesDARE()})
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
		wantSize := int64(-1)
		if size >= 0 {
			info := types.ObjectInfo{Size: size}
			wantSize = crypto.EncryptedSize(info)
		}
		hashReader, err = hash.NewReader(etag.Wrap(reader, hashReader), wantSize, "", "", actualSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
		pReader, err = crypto.WithEncryption(pReader, hashReader, &objectEncryptionKey)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return putObjectPartPrepared{}, false
		}
	}
	success = true
	return putObjectPartPrepared{
		request: req, opts: opts, uploadInfo: mi, reader: pReader,
		checksumStream: checksumStream, objectEncryptionKey: objectEncryptionKey, compressor: compressor,
	}, true
}

func (api *Handler) executePutObjectPart(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer, prepared putObjectPartPrepared) {
	partInfo, err := objectAPI.PutObjectPart(ctx, prepared.request.bucket, prepared.request.object, prepared.request.query.uploadID, prepared.request.query.partNumber, prepared.reader, prepared.opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	etagValue := partInfo.ETag
	switch kind, encrypted := crypto.IsEncrypted(prepared.uploadInfo.UserDefined); {
	case encrypted:
		switch kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			etagValue = crypto.TryDecryptETag(prepared.objectEncryptionKey[:], etagValue, false)
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
			if len(etagValue) >= 32 && strings.Count(etagValue, "-") != 1 {
				etagValue = etagValue[len(etagValue)-32:]
			}
		}
	}
	w.Header()[xhttp.ETag] = []string{"\"" + etagValue + "\""}
	if partInfo.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, partInfo.VersionID)
	}
	prepared.checksumStream.setResponseHeaders(w)
	api.writeSuccessResponseHeadersOnly(w)
}
