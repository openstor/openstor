// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/crypto"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/etag"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/hash"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

type putObjectState struct {
	request             *http.Request
	bucket              string
	object              string
	authType            authType
	clientETag          etag.ETag
	size                int64
	actualSize          int64
	md5hex              string
	sha256hex           string
	metadata            map[string]string
	reader              io.Reader
	hashReader          *hash.Reader
	hashReaderRaw       *hash.Reader
	pReader             *types.PutObjReader
	checksumStream      *objectChecksumStream
	compressor          io.Closer
	opts                types.ObjectOptions
	replicationState    replicationSourceState
	objectEncryptionKey crypto.ObjectKey
}

// PutObjectHandler adds an object to a bucket. The public handler owns the
// request preamble, audit defer, and the compressor lifetime; op-local phases
// preserve the original validation and response order.
func (api *Handler) PutObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObject")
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

	state, ok := api.preparePutObject(ctx, w, r, objectAPI)
	if !ok {
		return
	}
	if !api.authenticatePutObject(ctx, w, state, objectAPI) {
		return
	}
	if !api.buildPutObjectReader(ctx, w, state, objectAPI) {
		return
	}
	if state.compressor != nil {
		defer state.compressor.Close()
	}
	if !api.preparePutObjectOptions(ctx, w, state, objectAPI) {
		return
	}
	if !api.encryptPutObjectReader(ctx, w, state, objectAPI) {
		return
	}
	api.commitPutObject(ctx, w, state, objectAPI)
}

func (api *Handler) preparePutObject(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*putObjectState, bool) {
	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	req := api.withObjectLockDefaultConditions(r, bucket)

	if _, ok := req.Header[xhttp.AmzCopySource]; ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return nil, false
	}

	if sc := req.Header.Get(xhttp.AmzStorageClass); sc != "" && !storageclass.IsValid(sc) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidStorageClass), r.URL)
		return nil, false
	}

	clientETag, err := etag.FromContentMD5(req.Header)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidDigest), r.URL)
		return nil, false
	}

	size := req.ContentLength
	authType := api.getRequestAuthType(req)
	if authType == authTypeStreamingSigned {
		if sizeStr, ok := req.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
				return nil, false
			}
			size, err = strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return nil, false
			}
		}
	}
	if size == -1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return nil, false
	}
	if api.isMaxObjectSize(size) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return nil, false
	}

	metadata, err := api.extractMetadata(ctx, req)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	if authErr := api.enforceReplicationMetadataIAM(ctx, req, bucket, object, metadata); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return nil, false
	}
	if objTags := req.Header.Get(xhttp.AmzObjectTagging); objTags != "" {
		if !objectAPI.IsTaggingSupported() {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return nil, false
		}
		if _, err := tags.ParseObjectTags(objTags); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return nil, false
		}
		metadata[xhttp.AmzObjectTagging] = objTags
	}

	return &putObjectState{
		request:    req,
		bucket:     bucket,
		object:     object,
		authType:   authType,
		clientETag: clientETag,
		size:       size,
		md5hex:     clientETag.String(),
		metadata:   metadata,
		reader:     req.Body,
	}, true
}

func (api *Handler) authenticatePutObject(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	hasIfMatch := len(r.Header.Values(xhttp.IfMatch)) != 0
	if !hasIfMatch {
		if s3Err := api.isPutActionAllowed(ctx, state.authType, state.bucket, state.object, r, iampolicy.PutObjectAction); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return false
		}
	}

	switch state.authType {
	case authTypeStreamingSigned:
		reader, s3Err := api.newSignV4ChunkedReader(r)
		if s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return false
		}
		state.reader = reader
	case authTypePresigned, authTypeSigned:
		if s3Err := api.reqSignatureV4Verify(r, api.Config.ServerRegion, serviceS3); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return false
		}
		if !api.skipContentSha256Cksum(r) {
			state.sha256hex = api.getContentSha256Cksum(r, serviceS3)
		}
	}

	if hasIfMatch {
		if s3Err := api.authorizeObjectIfMatchBeforeWrite(ctx, r, state.bucket, state.object, objectAPI.GetObjectInfo); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return false
		}
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, state.bucket, state.object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return false
	}
	replicationState, stateCode := api.parseReplicationSourceState(r)
	if stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return false
	}
	state.replicationState = replicationState
	return true
}

func (api *Handler) buildPutObjectReader(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	checksumStream, reader, s3Err := newReplicationObjectChecksumStream(r, state.reader, state.replicationState)
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return false
	}
	state.checksumStream = checksumStream
	state.reader = reader

	if err := api.enforceBucketQuota(ctx, state.bucket, state.size); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}

	api.applyBucketDefaultSSE(state.bucket, r.Header)

	state.actualSize = state.size
	success := false
	defer func() {
		if !success && state.compressor != nil {
			_ = state.compressor.Close()
		}
	}()
	if objectAPI.IsCompressionSupported() && api.isCompressible(r.Header, state.object) && state.size > 0 {
		state.metadata[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
		state.metadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(state.size, 10)

		actualReader, err := hash.NewReader(state.reader, state.size, state.md5hex, state.sha256hex, state.actualSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return false
		}
		s2c := api.newS2CompressReader(actualReader, state.actualSize)
		state.compressor = s2c
		state.reader = etag.Wrap(s2c, actualReader)
		state.size = -1
		state.md5hex = ""
		state.sha256hex = ""
	}

	hashReader, err := hash.NewReader(state.reader, state.size, state.md5hex, state.sha256hex, state.actualSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	state.hashReader = hashReader
	state.hashReaderRaw = hashReader
	state.pReader = types.NewPutObjReader(state.hashReaderRaw)
	state.pReader.FinalizeMetadata = state.checksumStream.finalizeMetadata
	success = true
	return true
}

func (api *Handler) preparePutObjectOptions(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	opts, err := api.putOpts(ctx, r, state.bucket, state.object, state.metadata)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	state.opts = opts
	if conditionalError := api.setObjectWriteConditions(ctx, r, state.bucket, state.object, &state.opts); conditionalError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(conditionalError), r.URL)
		return false
	}
	if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, state.bucket, state.object, &state.opts, objectAPI.GetObjectInfo); overwriteErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
		return false
	}
	retPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), state.bucket, state.object, r, iampolicy.PutObjectRetentionAction)
	holdPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), state.bucket, state.object, r, iampolicy.PutObjectLegalHoldAction)
	lockResult, s3Err := api.resolvePutObjectLock(ctx, r, state.bucket, state.object, objectAPI.GetObjectInfo, retPerms, holdPerms, false)
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return false
	}
	applyLockResultMetadata(state.metadata, lockResult)
	if state.replicationState.Present {
		effectiveVersion, versionCode := resolveReplicationDestinationVersion(state.replicationState, state.opts.Versioned, state.opts.VersionSuspended, state.opts.VersionID)
		if versionCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(versionCode), r.URL)
			return false
		}
		state.opts.VersionID = effectiveVersion
		if code := api.applyReplicationSourceStateMetadata(ctx, state.bucket, state.object, state.metadata, state.replicationState, effectiveVersion); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return false
		}
	}
	if ok, _ := api.mustReplicate(ctx, r, state.bucket, state.object, state.metadata, ""); ok {
		state.metadata[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	if r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() {
		if s3Err = api.isPutActionAllowed(ctx, api.getRequestAuthType(r), state.bucket, state.object, r, iampolicy.ReplicateObjectAction); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return false
		}
	}
	return true
}

func (api *Handler) encryptPutObjectReader(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsRequested(r.Header); ok && !types.HasSuffix(state.object, types.SlashSeparator) {
			if crypto.SSECopy.IsRequested(r.Header) {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
				return false
			}
			reader, objectEncryptionKey, err := api.EncryptRequest(state.hashReader, r, state.bucket, state.object, state.metadata)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
			wantSize := int64(-1)
			if state.size >= 0 {
				info := types.ObjectInfo{Size: state.size}
				wantSize = crypto.EncryptedSize(info)
			}
			hashReader, err := hash.NewReader(etag.Wrap(reader, state.hashReader), wantSize, "", "", state.actualSize)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
			pReader, err := crypto.WithEncryption(state.pReader, hashReader, &objectEncryptionKey)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
			state.reader = reader
			state.hashReader = hashReader
			state.pReader = pReader
			state.objectEncryptionKey = objectEncryptionKey
		}
	}
	crypto.RemoveSensitiveEntries(state.metadata)
	return true
}

func (api *Handler) commitPutObject(ctx context.Context, w http.ResponseWriter, state *putObjectState, objectAPI types.ObjectLayer) {
	r := state.request
	objInfo, err := objectAPI.PutObject(ctx, state.bucket, state.object, state.pReader, state.opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	switch kind, encrypted := crypto.IsEncrypted(objInfo.UserDefined); {
	case encrypted:
		switch kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			objInfo.ETag, _ = crypto.DecryptETag(state.objectEncryptionKey, types.ObjectInfo{ETag: objInfo.ETag})
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
			if len(objInfo.ETag) >= 32 && strings.Count(objInfo.ETag, "-") != 1 {
				objInfo.ETag = objInfo.ETag[len(objInfo.ETag)-32:]
			}
		}
	case objInfo.IsCompressed():
		if !strings.HasSuffix(objInfo.ETag, "-1") {
			objInfo.ETag = objInfo.ETag + "-1"
		}
	}
	if replicate, sync := api.mustReplicate(ctx, r, state.bucket, state.object, state.metadata, ""); replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
	}
	api.setPutObjHeaders(w, objInfo, false)
	state.checksumStream.setResponseHeaders(w)

	api.writeSuccessResponseHeadersOnly(w)

	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedPut,
		BucketName:   state.bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}
