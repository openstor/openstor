// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/openstor/openstor-sdk/v8/pkg/encrypt"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/crypto"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/etag"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

type copyObjectState struct {
	request           *http.Request
	sourceAuthBase    *http.Request
	dstBucket         string
	dstObject         string
	srcBucket         string
	srcObject         string
	sourceVersionID   string
	srcOpts           types.ObjectOptions
	dstOpts           types.ObjectOptions
	getOpts           types.ObjectOptions
	replicationState  replicationSourceState
	replaceTags       bool
	requestedTags     string
	dstSc             string
	cpSrcDstSame      bool
	sourceReader      *types.GetObjectReader
	sourceInfo        types.ObjectInfo
	sourceMetadata    map[string]string
	actualSize        int64
	copyChecksumPlan  copyChecksumPlan
	copyFinalizer     *copyChecksumFinalizer
	selfCopyRewrite   bool
	compressor        io.Closer
	objectEncryption  bool
	preserveValidator bool
	compressMetadata  map[string]string
	encMetadata       map[string]string
}

func (s *copyObjectState) effectiveCopyTags(oi types.ObjectInfo) string {
	if s.replaceTags {
		return s.requestedTags
	}
	return oi.UserTags
}

// CopyObjectHandler copies an object while preserving destination/source
// authorization and lock preconditions across explicitly ordered phases.
func (api *Handler) CopyObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "CopyObject")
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
	state, ok := api.prepareCopyObject(ctx, w, r, objectAPI)
	if !ok {
		return
	}
	if !api.openCopyObjectSource(ctx, w, state, objectAPI) {
		return
	}
	if state.sourceReader != nil {
		defer state.sourceReader.Close()
	}
	if !api.buildCopyObjectReader(ctx, w, state, objectAPI) {
		return
	}
	if state.compressor != nil {
		defer state.compressor.Close()
	}
	if !api.finalizeCopyObjectMetadata(ctx, w, state, objectAPI) {
		return
	}
	api.commitCopyObject(ctx, w, state, objectAPI)
}

func (api *Handler) prepareCopyObject(ctx context.Context, w http.ResponseWriter, r *http.Request, objectAPI types.ObjectLayer) (*copyObjectState, bool) {
	dstBucket := api.urlVar(r, "bucket")
	dstObject, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	sourceAuthBase := r
	req := api.withObjectLockDefaultConditions(r, dstBucket)

	if s3Error := api.checkRequestAuthType(ctx, api.withRequestObjectTags(req, ""), policy.PutObjectAction, dstBucket, dstObject); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return nil, false
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, req, dstBucket, dstObject); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return nil, false
	}
	replicationState, stateCode := api.parseReplicationSourceState(req)
	if stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return nil, false
	}
	if replicationState.HasEventHold {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return nil, false
	}

	cpSrcPath, vid := api.getCopySource(req)
	srcBucket, srcObject := types.Path2BucketObject(cpSrcPath)
	if srcObject == "" || srcBucket == "" {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return nil, false
	}
	if vid != "" && vid != types.NullVersionID {
		if _, err := uuid.Parse(vid); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.VersionNotFound{
				Bucket: srcBucket, Object: srcObject, VersionID: vid,
			}), r.URL)
			return nil, false
		}
	}
	if !api.isDirectiveValid(req.Header.Get(xhttp.AmzMetadataDirective)) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMetadataDirective), r.URL)
		return nil, false
	}
	if !api.isDirectiveValid(req.Header.Get(xhttp.AmzTagDirective)) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidTagDirective), r.URL)
		return nil, false
	}
	replaceTags := api.isDirectiveReplace(req.Header.Get(xhttp.AmzTagDirective))
	requestedTags := ""
	if replaceTags {
		parsed, tagErr := tags.ParseObjectTags(req.Header.Get(xhttp.AmzObjectTagging))
		if tagErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, tagErr), r.URL)
			return nil, false
		}
		requestedTags = parsed.String()
	}
	dstSc := req.Header.Get(xhttp.AmzStorageClass)
	if dstSc != "" && !storageclass.IsValid(dstSc) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidStorageClass), r.URL)
		return nil, false
	}
	api.applyBucketDefaultSSE(dstBucket, req.Header)

	srcOpts, err := api.copySrcOpts(ctx, req, srcBucket, srcObject)
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	srcOpts.VersionID = vid
	getOpts := types.ObjectOptions{VersionID: srcOpts.VersionID, Versioned: srcOpts.Versioned}
	getSSE := encrypt.SSE(srcOpts.ServerSideEncryption)
	if getSSE != srcOpts.ServerSideEncryption {
		getOpts.ServerSideEncryption = getSSE
	}
	dstOpts, err := api.copyDstOpts(ctx, req, dstBucket, dstObject, nil)
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return nil, false
	}
	if code := api.setObjectCopyWriteConditions(req, &dstOpts); code != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
		return nil, false
	}
	dstOpts.VersionSuspended = api.Bucket.Versioning.Suspended(dstBucket)
	if replicationState.Present {
		effectiveVersion, versionCode := resolveReplicationDestinationVersion(replicationState, dstOpts.Versioned, dstOpts.VersionSuspended, dstOpts.VersionID)
		if versionCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(versionCode), r.URL)
			return nil, false
		}
		dstOpts.VersionID = effectiveVersion
	}
	if dstOpts.IfMatch != nil {
		if code := api.authorizeCopyObjectIfMatchCurrent(ctx, req, dstBucket, dstObject, objectAPI.GetObjectInfo); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return nil, false
		}
	}
	return &copyObjectState{
		request: req, sourceAuthBase: sourceAuthBase,
		dstBucket: dstBucket, dstObject: dstObject,
		srcBucket: srcBucket, srcObject: srcObject,
		sourceVersionID: vid, srcOpts: srcOpts, dstOpts: dstOpts, getOpts: getOpts,
		replicationState: replicationState, replaceTags: replaceTags, requestedTags: requestedTags,
		dstSc:        dstSc,
		cpSrcDstSame: types.IsStringEqual(types.PathJoin(srcBucket, srcObject), types.PathJoin(dstBucket, dstObject)),
	}, true
}

func (api *Handler) openCopyObjectSource(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	dstBucket, dstObject := state.dstBucket, state.dstObject
	srcBucket, srcObject := state.srcBucket, state.srcObject
	vid := state.sourceVersionID
	cpSrcDstSame := state.cpSrcDstSame
	sourceAuthorizationChecked := false
	authorizeCopyMetadata := func(o types.ObjectInfo) bool {
		sourceAuthorizationChecked = true
		if s3Error := api.checkCopySourceAuthType(ctx, state.sourceAuthBase, srcBucket, srcObject, vid, o.UserTags); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return true
		}
		effectiveTags := state.effectiveCopyTags(o)
		selfCopyRequest := r
		if cpSrcDstSame {
			selfCopyRequest = withSelfCopyEventHoldConditions(r, o.UserDefined)
		}
		if state.dstOpts.IfMatch != nil {
			capturedTags := effectiveTags
			authRequest := selfCopyRequest
			state.dstOpts.IfMatch.Authorize = func(current types.ObjectInfo) error {
				if api.authorizeCopyObjectIfMatch(ctx, authRequest, dstBucket, dstObject, current, capturedTags) != ErrNone {
					return errAuthentication
				}
				return nil
			}
		} else {
			targetRequest := api.withRequestObjectTags(api.withObjectTags(selfCopyRequest, ""), effectiveTags)
			if s3Error := api.checkRequestAuthType(ctx, targetRequest, policy.PutObjectAction, dstBucket, dstObject); s3Error != ErrNone {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
				return true
			}
		}
		if cpSrcDstSame {
			snapshot := o.Clone()
			state.dstOpts.CopySourceExpected = &snapshot
			state.dstOpts.CopySourceVersionID = state.srcOpts.VersionID
		}
		return false
	}
	checkCopyPrecondFn := func(o types.ObjectInfo) bool {
		if !sourceAuthorizationChecked && authorizeCopyMetadata(o) {
			return true
		}
		if objectAPI.IsEncryptionSupported() {
			if _, err := api.DecryptObjectInfo(&o, r); err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return true
			}
		}
		return api.checkCopyObjectPreconditions(ctx, w, r, o)
	}
	getOpts := state.getOpts
	getOpts.AuthorizeReadFn = authorizeCopyMetadata
	getOpts.CheckPrecondFn = checkCopyPrecondFn
	lock := types.NoLock
	if !cpSrcDstSame {
		lock = types.ReadLock
	}
	gr, err := objectAPI.GetObjectNInfo(ctx, srcBucket, srcObject, nil, r.Header, lock, getOpts)
	if !sourceAuthorizationChecked {
		var actual types.ObjectInfo
		if gr != nil {
			actual = gr.ObjInfo
		}
		if authorizeCopyMetadata(actual) {
			if gr != nil {
				gr.Close()
			}
			return false
		}
	}
	if err != nil {
		if types.IsErrPreconditionFailed(err) {
			return false
		}
		if api.Bucket.Versioning.Enabled(srcBucket) && gr != nil {
			if gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
				w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
				w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
			}
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	state.sourceReader = gr
	success := false
	defer func() {
		if !success {
			_ = gr.Close()
			state.sourceReader = nil
		}
	}()
	srcInfo := gr.ObjInfo
	if state.replicationState.Present {
		if state.replicationState.SourceVersionID != "" && srcInfo.VersionID != state.replicationState.SourceVersionID {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return false
		}
		if state.replicationState.HasUploadIdentity && !uploadIdentityMatchesVersion(state.replicationState.UploadIdentity, srcInfo.VersionID) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return false
		}
	}
	state.sourceMetadata = types.CloneMSS(srcInfo.UserDefined)
	actualSize, err := crypto.GetActualSize(srcInfo)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	if api.isMaxObjectSize(actualSize) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return false
	}
	state.actualSize = actualSize
	plan, checksumCode := planCopyChecksum(r, state.sourceMetadata, actualSize, cpSrcDstSame)
	if checksumCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
		return false
	}
	state.copyChecksumPlan = *plan
	state.selfCopyRewrite = cpSrcDstSame && multipart.ResolveSelfCopyStorageRoute(state.srcOpts.VersionID, state.dstOpts.VersionID, state.dstOpts.Versioned, srcInfo.TransitionStatus) == multipart.SelfCopyStorageRewrite
	if state.selfCopyRewrite {
		state.copyChecksumPlan.fullRewrite = true
	}
	if state.copyChecksumPlan.recompute {
		finalizer, code := newCopyChecksumFinalizer(dstBucket, dstObject, state.copyChecksumPlan.algorithm, state.copyChecksumPlan.expectedDigest, actualSize, state.copyChecksumPlan.writePartState, state.copyChecksumPlan.recomputePartSizes)
		if code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return false
		}
		state.copyFinalizer = finalizer
	}
	if cpSrcDstSame {
		srcInfo.MetadataOnly = !state.copyChecksumPlan.fullRewrite
	}
	if state.dstSc != "" {
		srcInfo.MetadataOnly = false
	}
	success = true
	state.sourceInfo = srcInfo
	return true
}

func (api *Handler) buildCopyObjectReader(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	srcInfo := &state.sourceInfo
	cpSrcDstSame := state.cpSrcDstSame
	actualSize := state.actualSize
	reader := io.Reader(state.sourceReader)
	if state.copyFinalizer != nil {
		reader = io.TeeReader(reader, state.copyFinalizer)
	}
	logicalReader := reader
	length := actualSize
	if !cpSrcDstSame {
		if err := api.enforceBucketQuota(ctx, state.dstBucket, actualSize); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return false
		}
	}
	_, objectEncryption := crypto.IsRequested(r.Header)
	objectEncryption = objectEncryption || crypto.IsSourceEncrypted(srcInfo.UserDefined)
	state.objectEncryption = objectEncryption
	isDstCompressed := objectAPI.IsCompressionSupported() &&
		api.isCompressible(r.Header, state.dstObject) &&
		!cpSrcDstSame && !objectEncryption
	success := false
	defer func() {
		if !success && state.compressor != nil {
			_ = state.compressor.Close()
		}
	}()
	var compressMetadata map[string]string
	if isDstCompressed {
		compressMetadata = make(map[string]string, 2)
		compressMetadata[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
		compressMetadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(actualSize, 10)
		s2c := api.newS2CompressReader(reader, actualSize)
		state.compressor = s2c
		reader = etag.Wrap(s2c, reader)
		length = -1
	} else {
		delete(srcInfo.UserDefined, types.ReservedMetadataPrefix+"compression")
		delete(srcInfo.UserDefined, types.ReservedMetadataPrefix+"actual-size")
		reader = logicalReader
	}
	state.compressMetadata = compressMetadata
	var err error
	srcInfo.Reader, err = hash.NewReader(reader, length, "", "", actualSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	pReader := types.NewPutObjReader(srcInfo.Reader)
	if state.copyFinalizer != nil {
		pReader.FinalizeMetadata = state.copyFinalizer.finalize
	}

	encMetadata := make(map[string]string)
	preserveStoredValidator := false
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsEncrypted(srcInfo.UserDefined); !ok && crypto.SSECopy.IsRequested(r.Header) {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
			return false
		}
		if crypto.SSEC.IsEncrypted(srcInfo.UserDefined) && !crypto.SSECopy.IsRequested(r.Header) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidSSECustomerAlgorithm), r.URL)
			return false
		}
		var oldKey, newKey []byte
		var objEncKey crypto.ObjectKey
		sseCopyS3 := crypto.S3.IsEncrypted(srcInfo.UserDefined)
		sseCopyC := crypto.SSEC.IsEncrypted(srcInfo.UserDefined) && crypto.SSECopy.IsRequested(r.Header)
		sseC := crypto.SSEC.IsRequested(r.Header)
		sseS3 := crypto.S3.IsRequested(r.Header)
		isSourceEncrypted := sseCopyC || sseCopyS3
		isTargetEncrypted := sseC || sseS3
		if sseC {
			newKey, err = api.ParseSSECustomerRequest(r)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
		}
		sameSSEC := sseCopyC && sseC
		sameSSES3 := sseCopyS3 && sseS3 && !sseC
		sameEncryption := cpSrcDstSame && (sameSSEC || sameSSES3)
		if sameEncryption && state.dstSc == "" && !state.copyChecksumPlan.fullRewrite {
			for k, v := range srcInfo.UserDefined {
				if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
					encMetadata[k] = v
				}
			}
			if sameSSEC {
				oldKey, err = api.ParseSSECopyCustomerRequest(r.Header, srcInfo.UserDefined)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return false
				}
				if err = api.rotateKey(oldKey, newKey, state.srcBucket, state.srcObject, encMetadata); err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return false
				}
				srcInfo.KeyRotation = true
			}
			srcInfo.MetadataOnly = true
			preserveStoredValidator = true
		} else {
			if cpSrcDstSame && sameSSEC {
				preserveStoredValidator = true
			}
			if isSourceEncrypted || isTargetEncrypted {
				if !srcInfo.KeyRotation {
					srcInfo.MetadataOnly = false
				}
			}
			var targetSize int64
			switch {
			case isDstCompressed:
				targetSize = -1
			case isTargetEncrypted:
				targetSize = crypto.EncryptedSize(types.ObjectInfo{Size: actualSize})
			default:
				targetSize = actualSize
			}
			if isTargetEncrypted {
				var encReader io.Reader
				encReader, objEncKey, err = api.newEncryptReader(srcInfo.Reader, newKey, state.dstBucket, state.dstObject, encMetadata, sseS3)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return false
				}
				reader = etag.Wrap(encReader, srcInfo.Reader)
			}
			if isSourceEncrypted {
				crypto.RemoveInternalEntries(srcInfo.UserDefined)
			}
			srcInfo.Reader, err = hash.NewReader(reader, targetSize, "", "", actualSize)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
			if isTargetEncrypted {
				pReader, err = crypto.WithEncryption(pReader, srcInfo.Reader, &objEncKey)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return false
				}
			}
		}
	}
	state.encMetadata = encMetadata
	state.preserveValidator = preserveStoredValidator
	srcInfo.PutObjReader = pReader
	success = true
	return true
}

func (api *Handler) finalizeCopyObjectMetadata(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) bool {
	r := state.request
	srcInfo := &state.sourceInfo
	dstOpts := &state.dstOpts
	dstBucket, dstObject := state.dstBucket, state.dstObject
	cpSrcDstSame := state.cpSrcDstSame
	var err error
	srcInfo.UserDefined, err = api.getCpObjMetadataFromHeader(ctx, r, srcInfo.UserDefined)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	if !cpSrcDstSame {
		for key := range srcInfo.UserDefined {
			if strings.HasPrefix(strings.ToLower(key), types.ReservedMetadataPrefixLower) {
				delete(srcInfo.UserDefined, key)
			}
		}
	}
	objTags := state.effectiveCopyTags(*srcInfo)
	delete(srcInfo.UserDefined, xhttp.AmzObjectTagging)
	if objTags != "" {
		srcInfo.UserDefined[xhttp.AmzObjectTagging] = objTags
	}
	srcInfo.UserDefined = bucketpkg.FilterReplicationStatusMetadata(srcInfo.UserDefined)
	srcInfo.UserDefined = objectlock.FilterObjectLockMetadata(srcInfo.UserDefined, true, true)
	retPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), dstBucket, dstObject, r, iampolicy.PutObjectRetentionAction)
	holdPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), dstBucket, dstObject, r, iampolicy.PutObjectLegalHoldAction)
	getObjectInfo := objectAPI.GetObjectInfo
	if !cpSrcDstSame {
		if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, dstBucket, dstObject, dstOpts, getObjectInfo); overwriteErr != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
			return false
		}
	} else {
		api.installObjectLockWritePrecondition(r, dstBucket, dstOpts, false)
	}
	lockResult, s3Err := api.resolvePutObjectLock(ctx, r, dstBucket, dstObject, getObjectInfo, retPerms, holdPerms, cpSrcDstSame && selfCopyPreservesRetention(state.sourceMetadata))
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return false
	}
	if cpSrcDstSame {
		if err = api.applySelfCopyLockMetadata(ctx, r, dstBucket, dstObject, srcInfo.UserDefined, state.sourceMetadata, lockResult); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return false
		}
	} else {
		applyLockResultMetadata(srcInfo.UserDefined, lockResult)
		if len(lockResult.Metadata) != 0 {
			dstOpts.DestinationObjectLockMetadata = lockResult.Metadata
		}
	}
	if rs := r.Header.Get(xhttp.AmzBucketReplicationStatus); rs != "" {
		srcInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = rs
	}
	if authErr := api.enforceReplicationMetadataIAM(ctx, r, dstBucket, dstObject, srcInfo.UserDefined); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return false
	}
	if ok, _ := api.mustReplicate(ctx, r, dstBucket, dstObject, srcInfo.UserDefined, srcInfo.ReplicationStatus.String()); ok {
		srcInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	for k, v := range state.compressMetadata {
		srcInfo.UserDefined[k] = v
	}
	for k, v := range state.encMetadata {
		srcInfo.UserDefined[k] = v
	}
	crypto.RemoveSensitiveEntries(srcInfo.UserDefined)
	applyCopyChecksumMetadata(srcInfo.UserDefined, state.sourceMetadata, &state.copyChecksumPlan)
	replicationCopy := hasHeaderPresenceFold(r.Header, xhttp.OpenStorSourceReplicationRequest) &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get(xhttp.AmzBucketReplicationStatus)), replication.Replica.String())
	if replicationCopy {
		if !state.replicationState.HasChecksum {
			deleteMetadataFold(srcInfo.UserDefined, checksum.ChecksumMetadataKey)
			deleteMetadataFold(srcInfo.UserDefined, checksum.PartStateMetadataKey)
			deleteMetadataFold(srcInfo.UserDefined, checksum.LogicalPartStateMetadataKey)
			dstOpts.DeleteMetadataKeys = append(dstOpts.DeleteMetadataKeys,
				checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.LogicalPartStateMetadataKey)
		}
		if !state.replicationState.HasUploadIdentity {
			deleteMetadataFold(srcInfo.UserDefined, checksum.UploadIdentityMetadataKey)
			dstOpts.DeleteMetadataKeys = append(dstOpts.DeleteMetadataKeys, checksum.UploadIdentityMetadataKey)
		}
	}
	if state.replicationState.Present {
		if code := api.applyReplicationSourceStateMetadata(ctx, dstBucket, dstObject, srcInfo.UserDefined, state.replicationState, dstOpts.VersionID); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return false
		}
		if code := applyReplicationChecksumState(srcInfo.UserDefined, state.replicationState, state.actualSize, dstBucket, dstObject); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return false
		}
	}
	if cpSrcDstSame && dstOpts.CopySourceExpected != nil &&
		((!state.objectEncryption && !crypto.IsSourceEncrypted(state.sourceMetadata)) || state.preserveValidator) {
		srcInfo.UserDefined["etag"] = dstOpts.CopySourceExpected.ETag
	}
	if !cpSrcDstSame {
		if err = api.addCrossCopyUploadIdentity(dstBucket, dstObject, dstOpts, srcInfo.UserDefined); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return false
		}
	}
	if state.copyFinalizer != nil && srcInfo.MetadataOnly {
		if _, err = io.Copy(io.Discard, srcInfo.Reader); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return false
		}
		if err = state.copyFinalizer.finalize(srcInfo.UserDefined); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return false
		}
	}
	if state.copyFinalizer != nil {
		pReader := srcInfo.PutObjReader
		pReader.FinalizeMetadata = state.copyFinalizer.finalize
		srcInfo.PutObjReader = pReader
	}
	sameCopyRequiresDirective := srcInfo.MetadataOnly
	if !sameCopyRequiresDirective && cpSrcDstSame && !state.copyChecksumPlan.recompute &&
		state.selfCopyRewrite && state.dstSc == "" && !state.objectEncryption {
		sameCopyRequiresDirective = true
	}
	if !api.isDirectiveReplace(r.Header.Get(xhttp.AmzMetadataDirective)) && !api.isDirectiveReplace(r.Header.Get(xhttp.AmzTagDirective)) &&
		sameCopyRequiresDirective && state.srcOpts.VersionID == "" && !state.objectEncryption {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopyDest), r.URL)
		return false
	}
	return true
}

func (api *Handler) commitCopyObject(ctx context.Context, w http.ResponseWriter, state *copyObjectState, objectAPI types.ObjectLayer) {
	r := state.request
	objInfo, err := objectAPI.CopyObject(ctx, state.srcBucket, state.srcObject, state.dstBucket, state.dstObject, state.sourceInfo, state.srcOpts, state.dstOpts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	objInfo.ETag = crypto.GetDecryptedETag(r.Header, objInfo, false, api.kms())
	response, err := api.generateCopyObjectResponse(objInfo.ETag, objInfo.ModTime)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInternalError), r.URL)
		return
	}
	encodedSuccessResponse := api.encodeResponse(response)
	if replicate, sync := api.mustReplicate(ctx, r, state.dstBucket, state.dstObject, objInfo.UserDefined, objInfo.ReplicationStatus.String()); replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
	}
	if err = api.setPutObjHeaders(w, objInfo, false); err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInternalError), r.URL)
		return
	}
	setCopyChecksumResponseHeaders(w, objInfo.UserDefined)
	if state.srcOpts.VersionID != "" {
		w.Header()[strings.ToLower(xhttp.AmzCopySourceVersionID)] = []string{state.srcOpts.VersionID}
	}
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
	api.sendEvent(notifypkg.EventArgs{
		EventName: event.ObjectCreatedCopy, BucketName: state.dstBucket, Object: objInfo,
		ReqParams: api.extractReqParams(r), RespElements: api.extractRespElements(w),
		UserAgent: r.UserAgent(), Host: handlers.GetSourceIP(r),
	})
}
