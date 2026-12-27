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
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/openstor/openstor-kits/sio"
	"github.com/openstor/openstor-sdk/v8/pkg/encrypt"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/etag"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/fips"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/hash"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
	"github.com/openstor/openstor/pkg/ioutil"
	xnet "github.com/openstor/openstor/pkg/net"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

// supportedHeadGetReqParams - supported request parameters for GET and HEAD presigned request.
var supportedHeadGetReqParams = map[string]string{
	"response-expires":             xhttp.Expires,
	"response-content-type":        xhttp.ContentType,
	"response-cache-control":       xhttp.CacheControl,
	"response-content-encoding":    xhttp.ContentEncoding,
	"response-content-language":    xhttp.ContentLanguage,
	"response-content-disposition": xhttp.ContentDisposition,
}

const (

	// When an upload exceeds encryptBufferThreshold ...
	encryptBufferThreshold = 1 << 20
	// add an input buffer of this size.
	encryptBufferSize = 1 << 20
)

// setHeadGetRespHeaders - set any requested parameters as response headers.
func (s3 *Handler) setHeadGetRespHeaders(w http.ResponseWriter, reqParams url.Values) {
	for k, v := range reqParams {
		if header, ok := supportedHeadGetReqParams[strings.ToLower(k)]; ok {
			w.Header()[header] = v
		}
	}
}

// GetObjectHandler - GET Object
// ----------
// This implementation of the GET operation retrieves object. To use GET,
// you must have READ access to the object.
func (api *Handler) GetObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetObject")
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
	if crypto.S3.IsRequested(r.Header) { // If SSE-S3 present -> AWS fails with undefined error
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrBadRequest), r.URL)
		return
	}
	if _, ok := crypto.IsRequested(r.Header); !objectAPI.IsEncryptionSupported() && ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrBadRequest), r.URL)
		return
	}
	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Validate the signature/identity before storage access. A policy denial
	// may depend on stored tags and is finalized after metadata is available.
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, ""), policy.GetObjectAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	checksumMode, checksumModeValid := parseChecksumMode(r.Header)
	if !checksumModeValid {
		api.writeErrorResponse(ctx, w, invalidChecksumModeError(), r.URL)
		return
	}

	getObjectNInfo := objectAPI.GetObjectNInfo

	// Get request range.
	var rs *types.HTTPRangeSpec
	var rangeErr error
	rangeHeader := r.Header.Get(xhttp.Range)
	if rangeHeader != "" {
		rs, rangeErr = types.ParseRequestRangeSpec(rangeHeader)
		// Handle only errInvalidRange. Ignore other
		// parse error and treat it as regular Get
		// request like Amazon S3.
		if rangeErr == types.ErrInvalidRange {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRange), r.URL)
			return
		}
		if rangeErr != nil {
			api.Logger.LogIf(ctx, rangeErr, logger.Application)
		}
	}

	// Both 'bytes' and 'partNumber' cannot be specified at the same time
	if rs != nil && opts.PartNumber > 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRangePartNumber), r.URL)
		return
	}

	objectAuthorizationChecked := false
	authorizeObject := func(oi types.ObjectInfo, lookupErr error) bool {
		if s3Error := api.checkObjectReadAuthType(ctx, r, bucket, object, oi.UserTags, lookupErr); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return false
		}
		return true
	}
	// Authorize the stored version before decryption errors, conditional
	// responses, or any other object metadata can be returned to the caller.
	opts.AuthorizeReadFn = func(oi types.ObjectInfo) bool {
		objectAuthorizationChecked = true
		return !authorizeObject(oi, nil)
	}
	opts.CheckPrecondFn = func(oi types.ObjectInfo) bool {
		// Keep this guard for object layers that only implement the older
		// precondition callback. Native readers authorize before range setup.
		if !objectAuthorizationChecked && opts.AuthorizeReadFn(oi) {
			return true
		}
		if objectAPI.IsEncryptionSupported() {
			if _, err := api.DecryptObjectInfo(&oi, r); err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return true
			}
		}
		return api.checkPreconditions(ctx, w, r, oi, opts)
	}

	gr, err := getObjectNInfo(ctx, bucket, object, rs, r.Header, types.ReadLock, opts)
	if err != nil {
		// Authorization and precondition callbacks already wrote the response.
		// A replica must not be consulted after that response is finalized.
		if types.IsErrPreconditionFailed(err) {
			if gr != nil {
				gr.Close()
			}
			return
		}
		var (
			reader *types.GetObjectReader
			proxy  bool
		)
		if api.isProxyable(ctx, bucket) {
			// proxy to replication target if active-active replication is in place.
			reader, proxy = api.proxyGetToReplicationTarget(ctx, bucket, object, rs, r.Header, opts)
			if reader != nil && proxy {
				gr = reader
			}
		}
		if reader == nil || !proxy {
			if !objectAuthorizationChecked {
				var oi types.ObjectInfo
				if gr != nil {
					oi = gr.ObjInfo
				}
				if !authorizeObject(oi, err) {
					if gr != nil {
						gr.Close()
					}
					return
				}
			}
			if types.IsErrPreconditionFailed(err) {
				return
			}
			if api.Bucket.Versioning.Enabled(bucket) && gr != nil {
				if !gr.ObjInfo.VersionPurgeStatus.Empty() {
					// Shows the replication status of a permanent delete of a version
					w.Header()[xhttp.OpenStorDeleteReplicationStatus] = []string{string(gr.ObjInfo.VersionPurgeStatus)}
				}
				if !gr.ObjInfo.ReplicationStatus.Empty() && gr.ObjInfo.DeleteMarker {
					w.Header()[xhttp.OpenStorDeleteMarkerReplicationStatus] = []string{string(gr.ObjInfo.ReplicationStatus)}
				}

				// Versioning enabled quite possibly object is deleted might be delete-marker
				// if present set the headers, no idea why AWS S3 sets these headers.
				if gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
					w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
					w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
				}
			}
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}
	// Proxy/cache implementations may return a reader without invoking the
	// local precondition callback. Their selected metadata needs the same gate.
	if !objectAuthorizationChecked && !authorizeObject(gr.ObjInfo, nil) {
		gr.Close()
		return
	}
	defer gr.Close()

	objInfo := gr.ObjInfo

	// Automatically remove the object/version is an expiry lifecycle rule can be applied
	if lc, err := api.Bucket.Lifecycle.Get(bucket); err == nil {
		action := api.EvalActionFromLifecycle(ctx, *lc, objInfo, false)
		if action == lifecycle.DeleteAction || action == lifecycle.DeleteVersionAction {
			api.Bucket.Expiry.QueueExpiryTask(objInfo, action == lifecycle.DeleteVersionAction)
			api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrNoSuchKey))
			return
		}
	}

	// Compute and filter object lock metadata according to permissions.
	replicationMetadataRequest := hasHeaderPresenceFold(r.Header, xhttp.OpenStorSourceReplicationRequest)
	getRetPerms := api.checkRequestAuthType(ctx, r, policy.GetObjectRetentionAction, bucket, object)
	legalHoldPerms := api.checkRequestAuthType(ctx, r, policy.GetObjectLegalHoldAction, bucket, object)
	api.applyObjectLockReadHeaders(&objInfo, getRetPerms == ErrNone || replicationMetadataRequest, legalHoldPerms == ErrNone || replicationMetadataRequest)

	var checksumHeaders map[string]string
	if checksumMode {
		checksumHeaders, err = readObjectChecksumHeaders(objInfo, rs, opts.PartNumber)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}

	// Set encryption response headers
	if objectAPI.IsEncryptionSupported() {
		switch kind, _ := crypto.IsEncrypted(objInfo.UserDefined); kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
		}
	}

	if err = api.setObjectHeaders(w, objInfo, rs, opts); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	for name, value := range checksumHeaders {
		w.Header().Set(name, value)
	}
	if replicationMetadataRequest {
		if code := api.setReplicationMetadataHeaders(w.Header(), objInfo); code != ErrNone {
			api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(code))
			return
		}
	}

	// Set Parts Count Header
	if opts.PartNumber > 0 && len(objInfo.Parts) > 0 {
		api.setPartsCountHeaders(w, objInfo)
	}

	api.setHeadGetRespHeaders(w, r.URL.Query())

	statusCodeWritten := false
	httpWriter := ioutil.WriteOnClose(w)
	if rs != nil || opts.PartNumber > 0 {
		statusCodeWritten = true
		w.WriteHeader(http.StatusPartialContent)
	}

	// Write object content to response body
	if _, err = io.Copy(httpWriter, gr); err != nil {
		if !httpWriter.HasWritten() && !statusCodeWritten {
			// write error response only if no data or headers has been written to client yet
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		if !xnet.IsNetworkOrHostDown(err, true) { // do not need to log disconnected clients
			api.Logger.LogIf(ctx, fmt.Errorf("Unable to write all the data to client %w", err))
		}
		return
	}

	if err = httpWriter.Close(); err != nil {
		if !httpWriter.HasWritten() && !statusCodeWritten { // write error response only if no data or headers has been written to client yet
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		if !xnet.IsNetworkOrHostDown(err, true) { // do not need to log disconnected clients
			api.Logger.LogIf(ctx, fmt.Errorf("Unable to write all the data to client %w", err))
		}
		return
	}

	// Notify object accessed via a GET request.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectAccessedGet,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// HeadObjectHandler - HEAD Object
// -----------
// The HEAD operation retrieves metadata from an object without returning the object itself.
func (api *Handler) HeadObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "HeadObject")
	if sseErr := api.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrServerNotInitialized))
		return
	}
	if crypto.S3.IsRequested(r.Header) { // If SSE-S3 present -> AWS fails with undefined error
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrBadRequest))
		return
	}
	if _, ok := crypto.IsRequested(r.Header); !objectAPI.IsEncryptionSupported() && ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrBadRequest), r.URL)
		return
	}
	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
		return
	}

	// Validate the signature/identity now; stored-tag policy conditions must
	// be finalized after the requested object/version metadata is loaded.
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, ""), policy.GetObjectAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(s3Error))
		return
	}
	checksumMode, checksumModeValid := parseChecksumMode(r.Header)
	if !checksumModeValid {
		api.writeErrorResponseHeadersOnly(w, invalidChecksumModeError())
		return
	}

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		var (
			proxy bool
			perr  error
			oi    types.ObjectInfo
		)
		// proxy HEAD to replication target if active-active replication configured on bucket
		if api.isProxyable(ctx, bucket) {
			oi, proxy, perr = api.proxyHeadToReplicationTarget(ctx, bucket, object, opts)
			if proxy && perr == nil {
				objInfo = oi
			}
		}
		if !proxy || perr != nil {
			if s3Error := api.checkObjectReadAuthType(ctx, r, bucket, object, objInfo.UserTags, err); s3Error != ErrNone {
				api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(s3Error))
				return
			}
			if api.Bucket.Versioning.Enabled(bucket) {
				if !objInfo.VersionPurgeStatus.Empty() {
					// Shows the replication status of a permanent delete of a version
					w.Header()[xhttp.OpenStorDeleteReplicationStatus] = []string{string(objInfo.VersionPurgeStatus)}
				}
				if !objInfo.ReplicationStatus.Empty() && objInfo.DeleteMarker {
					w.Header()[xhttp.OpenStorDeleteMarkerReplicationStatus] = []string{string(objInfo.ReplicationStatus)}
				}
				// Versioning enabled quite possibly object is deleted might be delete-marker
				// if present set the headers, no idea why AWS S3 sets these headers.
				if objInfo.VersionID != "" && objInfo.DeleteMarker {
					w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
					w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(objInfo.DeleteMarker)}
				}
			}
			api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
			return
		}
	}

	// Authorize the exact stored version before lifecycle, decryption,
	// conditional responses, or metadata-bearing errors are evaluated.
	if s3Error := api.checkObjectReadAuthType(ctx, r, bucket, object, objInfo.UserTags, nil); s3Error != ErrNone {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(s3Error))
		return
	}

	// Automatically remove the object/version is an expiry lifecycle rule can be applied
	if lc, err := api.Bucket.Lifecycle.Get(bucket); err == nil {
		action := api.EvalActionFromLifecycle(ctx, *lc, objInfo, false)
		if action == lifecycle.DeleteAction || action == lifecycle.DeleteVersionAction {
			api.Bucket.Expiry.QueueExpiryTask(objInfo, action == lifecycle.DeleteVersionAction)
			api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrNoSuchKey))
			return
		}
	}

	// Compute and filter object lock metadata according to permissions.
	replicationMetadataRequest := hasHeaderPresenceFold(r.Header, xhttp.OpenStorSourceReplicationRequest)
	getRetPerms := api.checkRequestAuthType(ctx, r, policy.GetObjectRetentionAction, bucket, object)
	legalHoldPerms := api.checkRequestAuthType(ctx, r, policy.GetObjectLegalHoldAction, bucket, object)
	api.applyObjectLockReadHeaders(&objInfo, getRetPerms == ErrNone || replicationMetadataRequest, legalHoldPerms == ErrNone || replicationMetadataRequest)

	if objectAPI.IsEncryptionSupported() {
		if _, err = api.DecryptObjectInfo(&objInfo, r); err != nil {
			api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
			return
		}
	}

	// Validate pre-conditions if any.
	if api.checkPreconditions(ctx, w, r, objInfo, opts) {
		return
	}

	// Get request range.
	var rs *types.HTTPRangeSpec
	rangeHeader := r.Header.Get(xhttp.Range)
	if rangeHeader != "" {
		if rs, err = types.ParseRequestRangeSpec(rangeHeader); err != nil {
			// Handle only errInvalidRange. Ignore other
			// parse error and treat it as regular Get
			// request like Amazon S3.
			if err == types.ErrInvalidRange {
				api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrInvalidRange))
				return
			}

			api.Logger.LogIf(ctx, err)
		}
	}

	// Both 'bytes' and 'partNumber' cannot be specified at the same time
	if rs != nil && opts.PartNumber > 0 {
		api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(ErrInvalidRangePartNumber))
		return
	}

	if objectAPI.IsEncryptionSupported() {
		if kind, _ := crypto.IsEncrypted(objInfo.UserDefined); kind == crypto.SSEC {
			// Validate the SSE-C key before checksum-state validation so an
			// invalid key fails closed without revealing stored checksum state.
			if _, err = crypto.SSEC.UnsealObjectKey(r.Header, objInfo.UserDefined, bucket, object); err != nil {
				api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
				return
			}
		}
	}

	var checksumHeaders map[string]string
	if checksumMode {
		checksumHeaders, err = readObjectChecksumHeaders(objInfo, rs, opts.PartNumber)
		if err != nil {
			api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
			return
		}
	}

	// Set encryption response headers
	if objectAPI.IsEncryptionSupported() {
		switch kind, _ := crypto.IsEncrypted(objInfo.UserDefined); kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
		}
	}

	// Set standard object headers.
	if err = api.setObjectHeaders(w, objInfo, rs, opts); err != nil {
		api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
		return
	}
	for name, value := range checksumHeaders {
		w.Header().Set(name, value)
	}
	if replicationMetadataRequest {
		if code := api.setReplicationMetadataHeaders(w.Header(), objInfo); code != ErrNone {
			api.writeErrorResponseHeadersOnly(w, api.errorCodes().ToAPIErr(code))
			return
		}
	}

	// Set Parts Count Header
	if opts.PartNumber > 0 && len(objInfo.Parts) > 0 {
		api.setPartsCountHeaders(w, objInfo)
	}

	// Set any additional requested response headers.
	api.setHeadGetRespHeaders(w, r.URL.Query())

	// Successful response.
	if rs != nil || opts.PartNumber > 0 {
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	// Notify object accessed via a HEAD request.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectAccessedHead,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// Extract metadata relevant for an CopyObject operation based on conditional
// header values specified in X-Amz-Metadata-Directive.
func (s3 *Handler) getCpObjMetadataFromHeader(ctx context.Context, r *http.Request, userMeta map[string]string) (map[string]string, error) {
	// Make a copy of the supplied metadata to avoid
	// to change the original one.
	defaultMeta := make(map[string]string, len(userMeta))
	for k, v := range userMeta {
		defaultMeta[k] = v
	}

	// remove SSE Headers from source info
	crypto.RemoveSSEHeaders(defaultMeta)

	// Storage class is special, it can be replaced regardless of the
	// metadata directive, if set should be preserved and replaced
	// to the destination metadata.
	sc := r.Header.Get(xhttp.AmzStorageClass)
	if sc == "" {
		sc = r.URL.Query().Get(xhttp.AmzStorageClass)
	}

	// if x-amz-metadata-directive says REPLACE then
	// we extract metadata from the input headers.
	if s3.isDirectiveReplace(r.Header.Get(xhttp.AmzMetadataDirective)) {
		emetadata, err := s3.extractMetadata(ctx, r)
		if err != nil {
			return nil, err
		}
		if sc != "" {
			emetadata[xhttp.AmzStorageClass] = sc
		}
		return emetadata, nil
	}

	if sc != "" {
		defaultMeta[xhttp.AmzStorageClass] = sc
	}

	// if x-amz-metadata-directive says COPY then we
	// return the default metadata.
	if s3.isDirectiveCopy(r.Header.Get(xhttp.AmzMetadataDirective)) {
		return defaultMeta, nil
	}

	// Copy is default behavior if not x-amz-metadata-directive is set.
	return defaultMeta, nil
}

// CopyObjectHandler - Copy Object
// ----------
// This implementation of the PUT operation adds an object to a bucket
// while reading the object from another source.
// Notice: The S3 client can send secret keys in headers for encryption related jobs,
// the handler should ensure to remove these keys before sending them to the object layer.
// Currently these keys are:
//   - X-Amz-Server-Side-Encryption-Customer-Key
//   - X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key
func (api *Handler) CopyObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "CopyObject")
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

	if _, ok := crypto.IsRequested(r.Header); ok && !objectAPI.IsEncryptionSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	dstBucket := api.urlVar(r, "bucket")
	dstObject, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	sourceAuthBase := r
	r = api.withObjectLockDefaultConditions(r, dstBucket)

	if s3Error := api.checkRequestAuthType(ctx, api.withRequestObjectTags(r, ""), policy.PutObjectAction, dstBucket, dstObject); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, dstBucket, dstObject); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}
	replicationState, stateCode := api.parseReplicationSourceState(r)
	if stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return
	}
	if replicationState.HasEventHold {
		// Event-hold changes use the dedicated authenticated replication
		// retention update, never ordinary CopyObject inheritance.
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}

	// Read escaped copy source path to check for parameters.
	cpSrcPath, vid := api.getCopySource(r)

	srcBucket, srcObject := types.Path2BucketObject(cpSrcPath)
	// If source object is empty or bucket is empty, reply back invalid copy source.
	if srcObject == "" || srcBucket == "" {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	if vid != "" && vid != types.NullVersionID {
		_, err := uuid.Parse(vid)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.VersionNotFound{
				Bucket:    srcBucket,
				Object:    srcObject,
				VersionID: vid,
			}), r.URL)
			return
		}
	}

	// Check if metadata directive is valid.
	if !api.isDirectiveValid(r.Header.Get(xhttp.AmzMetadataDirective)) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMetadataDirective), r.URL)
		return
	}

	// check if tag directive is valid
	if !api.isDirectiveValid(r.Header.Get(xhttp.AmzTagDirective)) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidTagDirective), r.URL)
		return
	}

	// COPY/default uses the selected source tag set; REPLACE uses the parsed
	// request tag set. Authorization and persistence must use the same set.
	replaceTags := api.isDirectiveReplace(r.Header.Get(xhttp.AmzTagDirective))
	requestedCopyTags := ""
	if replaceTags {
		parsed, tagErr := tags.ParseObjectTags(r.Header.Get(xhttp.AmzObjectTagging))
		if tagErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, tagErr), r.URL)
			return
		}
		requestedCopyTags = parsed.String()
	}
	effectiveCopyTags := func(oi types.ObjectInfo) string {
		if replaceTags {
			return requestedCopyTags
		}
		return oi.UserTags
	}

	// Validate storage class metadata if present
	dstSc := r.Header.Get(xhttp.AmzStorageClass)
	if dstSc != "" && !storageclass.IsValid(dstSc) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidStorageClass), r.URL)
		return
	}

	// Check if bucket encryption is enabled
	_, err = api.Bucket.SSEConfig.Get(dstBucket)
	// This request header needs to be set prior to setting ObjectOptions
	if err == nil && !crypto.SSEC.IsRequested(r.Header) {
		r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	}

	var srcOpts, dstOpts types.ObjectOptions
	srcOpts, err = api.copySrcOpts(ctx, r, srcBucket, srcObject)
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	srcOpts.VersionID = vid

	// convert copy src encryption options for GET calls
	var getOpts = types.ObjectOptions{VersionID: srcOpts.VersionID, Versioned: srcOpts.Versioned}
	getSSE := encrypt.SSE(srcOpts.ServerSideEncryption)
	if getSSE != srcOpts.ServerSideEncryption {
		getOpts.ServerSideEncryption = getSSE
	}

	dstOpts, err = api.copyDstOpts(ctx, r, dstBucket, dstObject, nil)
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if code := api.setObjectCopyWriteConditions(r, &dstOpts); code != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
		return
	}
	dstOpts.VersionSuspended = api.Bucket.Versioning.Suspended(dstBucket)
	if replicationState.Present {
		effectiveVersion, versionCode := resolveReplicationDestinationVersion(replicationState, dstOpts.Versioned, dstOpts.VersionSuspended, dstOpts.VersionID)
		if versionCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(versionCode), r.URL)
			return
		}
		dstOpts.VersionID = effectiveVersion
	}
	if dstOpts.IfMatch != nil {
		if code := api.authorizeCopyObjectIfMatchCurrent(ctx, r, dstBucket, dstObject, objectAPI.GetObjectInfo); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
	}
	cpSrcDstSame := types.IsStringEqual(types.PathJoin(srcBucket, srcObject), types.PathJoin(dstBucket, dstObject))

	getObjectNInfo := objectAPI.GetObjectNInfo
	// A self-copy must capture origin metadata before any cache reader can
	// normalize its ETag/size or repeat the authorization callback. Reading
	// origin also avoids retaining a cache read lock while replacing its key.

	// Source policy conditions require tags from the selected stored version.
	// The destination authorization above already validated the signature;
	// defer source policy evaluation until metadata is available rather than
	// rejecting valid tag-restricted reads against empty or client-supplied tags.
	sourceAuthorizationChecked := false
	authorizeCopyMetadata := func(o types.ObjectInfo) bool {
		sourceAuthorizationChecked = true
		if s3Error := api.checkCopySourceAuthType(ctx, sourceAuthBase, srcBucket, srcObject, vid, o.UserTags); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return true
		}
		effectiveTags := effectiveCopyTags(o)
		selfCopyRequest := r
		if cpSrcDstSame {
			selfCopyRequest = withSelfCopyEventHoldConditions(r, o.UserDefined)
		}
		if dstOpts.IfMatch != nil {
			capturedTags := effectiveTags
			authRequest := selfCopyRequest
			dstOpts.IfMatch.Authorize = func(current types.ObjectInfo) error {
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
			// Capture storage metadata before read/decryption changes its ETag
			// or size. The write side must not commit a stale self-copy after
			// another writer has changed this source snapshot.
			snapshot := o.Clone()
			dstOpts.CopySourceExpected = &snapshot
			dstOpts.CopySourceVersionID = srcOpts.VersionID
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
	getOpts.AuthorizeReadFn = authorizeCopyMetadata
	getOpts.CheckPrecondFn = checkCopyPrecondFn

	// Self-copy reads without retaining a source lock. Native destination
	// writers recheck the raw source snapshot under their write lock before
	// committing, including when a read transforms the ETag or object size.
	lock := types.NoLock
	if !cpSrcDstSame {
		lock = types.ReadLock
	}

	var rs *types.HTTPRangeSpec
	gr, err := getObjectNInfo(ctx, srcBucket, srcObject, rs, r.Header, lock, getOpts)
	// A missing version, delete marker, or backend without a precondition
	// callback must not expose source errors/metadata before authorization.
	if !sourceAuthorizationChecked {
		var actual types.ObjectInfo
		if gr != nil {
			actual = gr.ObjInfo
		}
		if authorizeCopyMetadata(actual) {
			if gr != nil {
				gr.Close()
			}
			return
		}
	}
	if err != nil {
		if types.IsErrPreconditionFailed(err) {
			return
		}
		if api.Bucket.Versioning.Enabled(srcBucket) && gr != nil {
			// Versioning enabled quite possibly object is deleted might be delete-marker
			// if present set the headers, no idea why AWS S3 sets these headers.
			if gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
				w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
				w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
			}
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	defer gr.Close()
	srcInfo := gr.ObjInfo
	if replicationState.Present {
		if replicationState.SourceVersionID != "" && srcInfo.VersionID != replicationState.SourceVersionID {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
		if replicationState.HasUploadIdentity && (replicationState.UploadIdentity.VersionID != srcInfo.VersionID || replicationState.UploadIdentity.NullVersion != (srcInfo.VersionID == types.NullVersionID)) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
	}
	sourceMetadata := types.CloneMSS(srcInfo.UserDefined)

	// Direct copies retain the 5 TiB ceiling using logical plaintext size,
	// independent of compressed or encrypted physical storage size.
	actualSize, err := crypto.GetActualSize(srcInfo)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if api.isMaxObjectSize(actualSize) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}
	copyChecksumPlan, checksumCode := planCopyChecksum(r, sourceMetadata, actualSize, cpSrcDstSame)
	if checksumCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
		return
	}
	selfCopyRouteRewrite := cpSrcDstSame &&
		multipart.ResolveSelfCopyStorageRoute(srcOpts.VersionID, dstOpts.VersionID, dstOpts.Versioned, srcInfo.TransitionStatus) == multipart.SelfCopyStorageRewrite
	if selfCopyRouteRewrite {
		// The storage layer falls through to PutObject on this route. Treat the
		// request as a full rewrite and keep the source stream unconsumed so
		// storage remains the only reader owner.
		copyChecksumPlan.fullRewrite = true
	}
	var copyFinalizer *copyChecksumFinalizer
	if copyChecksumPlan.recompute {
		copyFinalizer, checksumCode = newCopyChecksumFinalizer(dstBucket, dstObject, copyChecksumPlan.algorithm, copyChecksumPlan.expectedDigest, actualSize, copyChecksumPlan.writePartState, copyChecksumPlan.recomputePartSizes)
		if checksumCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
			return
		}
	}

	// We have to copy metadata only if source and destination are same.
	// this changes for encryption which can be observed below.
	if cpSrcDstSame {
		srcInfo.MetadataOnly = !copyChecksumPlan.fullRewrite
	}

	if dstSc != "" {
		srcInfo.MetadataOnly = false
	}

	var reader io.Reader = gr
	if copyFinalizer != nil {
		reader = io.TeeReader(reader, copyFinalizer)
	}
	logicalReader := reader

	length := actualSize

	if !cpSrcDstSame {
		if err := api.enforceBucketQuota(ctx, dstBucket, actualSize); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}

	// Check if either the source is encrypted or the destination will be encrypted.
	_, objectEncryption := crypto.IsRequested(r.Header)
	objectEncryption = objectEncryption || crypto.IsSourceEncrypted(srcInfo.UserDefined)

	var compressMetadata map[string]string
	isDstCompressed := objectAPI.IsCompressionSupported() &&
		api.isCompressible(r.Header, dstObject) &&
		!cpSrcDstSame && !objectEncryption
	if isDstCompressed {
		compressMetadata = make(map[string]string, 2)
		// Preserving the compression metadata.
		compressMetadata[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
		compressMetadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(actualSize, 10)

		s2c := api.newS2CompressReader(reader, actualSize)
		defer s2c.Close()
		reader = etag.Wrap(s2c, reader)
		length = -1
	} else {
		delete(srcInfo.UserDefined, types.ReservedMetadataPrefix+"compression")
		delete(srcInfo.UserDefined, types.ReservedMetadataPrefix+"actual-size")
		reader = logicalReader
	}

	srcInfo.Reader, err = hash.NewReader(reader, length, "", "", actualSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	pReader := types.NewPutObjReader(srcInfo.Reader)
	if copyFinalizer != nil {
		pReader.FinalizeMetadata = copyFinalizer.finalize
	}

	// Handle encryption
	var encMetadata = make(map[string]string)
	preserveStoredValidator := false
	if objectAPI.IsEncryptionSupported() {
		// Encryption parameters not applicable for this object.
		if _, ok := crypto.IsEncrypted(srcInfo.UserDefined); !ok && crypto.SSECopy.IsRequested(r.Header) {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
			return
		}
		// Encryption parameters not present for this object.
		if crypto.SSEC.IsEncrypted(srcInfo.UserDefined) && !crypto.SSECopy.IsRequested(r.Header) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidSSECustomerAlgorithm), r.URL)
			return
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
				return
			}
		}

		// A self-copy that keeps the same encryption kind and physical
		// storage class keeps the same encrypted representation, object key
		// and stored validator. SSE-C may re-seal the same object key under a
		// new customer key. A requested storage-class change must still
		// rewrite the object bytes and erasure parity while preserving the
		// logical self-copy validator.
		sameSSEC := sseCopyC && sseC
		sameSSES3 := sseCopyS3 && sseS3 && !sseC
		sameEncryption := cpSrcDstSame && (sameSSEC || sameSSES3)
		if sameEncryption && dstSc == "" && !copyChecksumPlan.fullRewrite {
			for k, v := range srcInfo.UserDefined {
				if strings.HasPrefix(strings.ToLower(k), types.ReservedMetadataPrefixLower) {
					encMetadata[k] = v
				}
			}
			if sameSSEC {
				oldKey, err = api.ParseSSECopyCustomerRequest(r.Header, srcInfo.UserDefined)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return
				}
				if err = api.rotateKey(oldKey, newKey, srcBucket, srcObject, encMetadata); err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return
				}
				srcInfo.KeyRotation = true
			}
			srcInfo.MetadataOnly = true
			preserveStoredValidator = true
		} else {
			if cpSrcDstSame && sameSSEC {
				// SSE-C exposes the stored validator suffix; retain it across
				// the full representation rewrite with a new object key.
				preserveStoredValidator = true
			}
			if isSourceEncrypted || isTargetEncrypted {
				// We are not only copying just metadata instead
				// we are creating a new object at this point, even
				// if source and destination are same objects.
				if !srcInfo.KeyRotation {
					srcInfo.MetadataOnly = false
				}
			}

			// Calculate the physical size of the target representation from the
			// logical plaintext size already measured for the source. Source
			// metadata may already describe the destination representation.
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
				encReader, objEncKey, err = api.newEncryptReader(srcInfo.Reader, newKey, dstBucket, dstObject, encMetadata, sseS3)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return
				}
				reader = etag.Wrap(encReader, srcInfo.Reader)
			}

			if isSourceEncrypted {
				// Remove all source encrypted related metadata to
				// avoid copying them in target object.
				crypto.RemoveInternalEntries(srcInfo.UserDefined)
			}

			// do not try to verify encrypted content
			srcInfo.Reader, err = hash.NewReader(reader, targetSize, "", "", actualSize)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}

			if isTargetEncrypted {
				pReader, err = crypto.WithEncryption(pReader, srcInfo.Reader, &objEncKey)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return
				}
			}
		}
	}

	srcInfo.PutObjReader = pReader

	srcInfo.UserDefined, err = api.getCpObjMetadataFromHeader(ctx, r, srcInfo.UserDefined)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if !cpSrcDstSame {
		// A new object never inherits another object's internal system state.
		for key := range srcInfo.UserDefined {
			if strings.HasPrefix(strings.ToLower(key), types.ReservedMetadataPrefixLower) {
				delete(srcInfo.UserDefined, key)
			}
		}
	}

	objTags := effectiveCopyTags(srcInfo)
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
		if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, dstBucket, dstObject, &dstOpts, getObjectInfo); overwriteErr != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
			return
		}
	} else {
		api.installObjectLockWritePrecondition(r, dstBucket, &dstOpts, false)
	}

	lockResult, s3Err := api.resolvePutObjectLock(ctx, r, dstBucket, dstObject, getObjectInfo, retPerms, holdPerms, cpSrcDstSame && selfCopyPreservesRetention(sourceMetadata))
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}
	if cpSrcDstSame {
		if err = api.applySelfCopyLockMetadata(ctx, r, dstBucket, dstObject, srcInfo.UserDefined, sourceMetadata, lockResult); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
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
		return
	}
	if ok, _ := api.mustReplicate(ctx, r, dstBucket, dstObject, srcInfo.UserDefined, srcInfo.ReplicationStatus.String()); ok {
		srcInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	// Store the preserved compression metadata.
	for k, v := range compressMetadata {
		srcInfo.UserDefined[k] = v
	}

	// We need to preserve the encryption headers set in EncryptRequest,
	// so we do not want to override them, copy them instead.
	for k, v := range encMetadata {
		srcInfo.UserDefined[k] = v
	}

	// Ensure that metadata does not contain sensitive information
	crypto.RemoveSensitiveEntries(srcInfo.UserDefined)
	applyCopyChecksumMetadata(srcInfo.UserDefined, sourceMetadata, copyChecksumPlan)
	replicationCopy := hasHeaderPresenceFold(r.Header, xhttp.OpenStorSourceReplicationRequest) &&
		strings.EqualFold(strings.TrimSpace(r.Header.Get(xhttp.AmzBucketReplicationStatus)), replication.Replica.String())
	if replicationCopy {
		// Replication metadata repair mirrors the authenticated source state;
		// destination-only internal state absent from the source is cleared,
		// including storage self-copy preservation.
		if !replicationState.HasChecksum {
			deleteMetadataFold(srcInfo.UserDefined, checksum.ChecksumMetadataKey)
			deleteMetadataFold(srcInfo.UserDefined, checksum.PartStateMetadataKey)
			deleteMetadataFold(srcInfo.UserDefined, checksum.LogicalPartStateMetadataKey)
			dstOpts.DeleteMetadataKeys = append(dstOpts.DeleteMetadataKeys,
				checksum.ChecksumMetadataKey, checksum.PartStateMetadataKey, checksum.LogicalPartStateMetadataKey)
		}
		if !replicationState.HasUploadIdentity {
			deleteMetadataFold(srcInfo.UserDefined, checksum.UploadIdentityMetadataKey)
			dstOpts.DeleteMetadataKeys = append(dstOpts.DeleteMetadataKeys, checksum.UploadIdentityMetadataKey)
		}
	}
	if replicationState.Present {
		if code := api.applyReplicationSourceStateMetadata(ctx, dstBucket, dstObject, srcInfo.UserDefined, replicationState, dstOpts.VersionID); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
		if code := applyReplicationChecksumState(srcInfo.UserDefined, replicationState, actualSize, dstBucket, dstObject); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
	}
	if cpSrcDstSame && dstOpts.CopySourceExpected != nil &&
		((!objectEncryption && !crypto.IsSourceEncrypted(sourceMetadata)) || preserveStoredValidator) {
		// A self-copy preserves the stored validator because logical identity
		// and bytes are unchanged, even when the physical representation changes.
		srcInfo.UserDefined["etag"] = dstOpts.CopySourceExpected.ETag
	}
	if !cpSrcDstSame {
		if err = api.addCrossCopyUploadIdentity(dstBucket, dstObject, &dstOpts, srcInfo.UserDefined); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}
	if copyFinalizer != nil && srcInfo.MetadataOnly {
		if _, err = io.Copy(io.Discard, srcInfo.Reader); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		if err = copyFinalizer.finalize(srcInfo.UserDefined); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}
	if copyFinalizer != nil {
		pReader.FinalizeMetadata = copyFinalizer.finalize
	}

	// Check if x-amz-metadata-directive or x-amz-tagging-directive was not set to REPLACE and source,
	// destination are same objects. Apply this restriction also when
	// metadataOnly is true indicating that we are not overwriting the object.
	// if encryption is enabled we do not need explicit "REPLACE" metadata to
	// be enabled as well - this is to allow for key-rotation.
	sameCopyRequiresDirective := srcInfo.MetadataOnly
	if !sameCopyRequiresDirective && cpSrcDstSame && !copyChecksumPlan.recompute &&
		selfCopyRouteRewrite && dstSc == "" && !objectEncryption {
		// Preserve the InvalidCopyDest rule for plaintext preserve-state
		// self-copies that only became rewrites because storage cannot update
		// the source in place.
		sameCopyRequiresDirective = true
	}
	if !api.isDirectiveReplace(r.Header.Get(xhttp.AmzMetadataDirective)) && !api.isDirectiveReplace(r.Header.Get(xhttp.AmzTagDirective)) &&
		sameCopyRequiresDirective && srcOpts.VersionID == "" && !objectEncryption {
		// If x-amz-metadata-directive is not set to REPLACE then we need
		// to error out if source and destination are same.
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopyDest), r.URL)
		return
	}

	var objInfo types.ObjectInfo

	copyObjectFn := objectAPI.CopyObject

	// Copy source object to destination, if source and destination
	// object is same then only metadata is updated.
	objInfo, err = copyObjectFn(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	objInfo.ETag = crypto.GetDecryptedETag(r.Header, objInfo, false, api.kms())
	response := api.generateCopyObjectResponse(objInfo.ETag, objInfo.ModTime)
	encodedSuccessResponse := api.encodeResponse(response)
	if replicate, sync := api.mustReplicate(ctx, r, dstBucket, dstObject, objInfo.UserDefined, objInfo.ReplicationStatus.String()); replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
	}

	api.setPutObjHeaders(w, objInfo, false)
	setCopyChecksumResponseHeaders(w, objInfo.UserDefined)
	// We must not use the http.Header().Set method here because some (broken)
	// clients expect the x-amz-copy-source-version-id header key to be literally
	// "x-amz-copy-source-version-id"- not in canonicalized form, preserve it.
	if srcOpts.VersionID != "" {
		w.Header()[strings.ToLower(xhttp.AmzCopySourceVersionID)] = []string{srcOpts.VersionID}
	}

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)

	// Notify object created event.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedCopy,
		BucketName:   dstBucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// PutObjectHandler - PUT Object
// ----------
// This implementation of the PUT operation adds an object to a bucket.
// Notice: The S3 client can send secret keys in headers for encryption related jobs,
// the handler should ensure to remove these keys before sending them to the object layer.
// Currently these keys are:
//   - X-Amz-Server-Side-Encryption-Customer-Key
//   - X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key
func (api *Handler) PutObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObject")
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

	if _, ok := crypto.IsRequested(r.Header); ok && !objectAPI.IsEncryptionSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	r = api.withObjectLockDefaultConditions(r, bucket)

	// X-Amz-Copy-Source shouldn't be set for this call.
	if _, ok := r.Header[xhttp.AmzCopySource]; ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	// Validate storage class metadata if present
	if sc := r.Header.Get(xhttp.AmzStorageClass); sc != "" {
		if !storageclass.IsValid(sc) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidStorageClass), r.URL)
			return
		}
	}

	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidDigest), r.URL)
		return
	}

	/// if Content-Length is unknown/missing, deny the request
	size := r.ContentLength
	rAuthType := api.getRequestAuthType(r)
	if rAuthType == authTypeStreamingSigned {
		if sizeStr, ok := r.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
				return
			}
			size, err = strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}
	}
	if size == -1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	/// maximum Upload size for objects in a single operation
	if api.isMaxObjectSize(size) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}

	metadata, err := api.extractMetadata(ctx, r)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if authErr := api.enforceReplicationMetadataIAM(ctx, r, bucket, object, metadata); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}

	if objTags := r.Header.Get(xhttp.AmzObjectTagging); objTags != "" {
		if !objectAPI.IsTaggingSupported() {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}

		if _, err := tags.ParseObjectTags(objTags); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		metadata[xhttp.AmzObjectTagging] = objTags
	}

	var (
		md5hex              = clientETag.String()
		sha256hex           = ""
		reader    io.Reader = r.Body
		s3Err     APIErrorCode
		putObject = objectAPI.PutObject
	)

	// Conditional replacement can authorize PutObject using the existing
	// object's tags. Authenticate first, then evaluate those stored tags.
	hasIfMatch := len(r.Header.Values(xhttp.IfMatch)) != 0
	if !hasIfMatch {
		if s3Err = api.isPutActionAllowed(ctx, rAuthType, bucket, object, r, iampolicy.PutObjectAction); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
	}

	switch rAuthType {
	case authTypeStreamingSigned:
		// Initialize stream signature verifier.
		reader, s3Err = api.newSignV4ChunkedReader(r)
		if s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
	case authTypePresigned, authTypeSigned:
		if s3Err = api.reqSignatureV4Verify(r, api.Config.ServerRegion, serviceS3); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
		if !api.skipContentSha256Cksum(r) {
			sha256hex = api.getContentSha256Cksum(r, serviceS3)
		}
	}

	if hasIfMatch {
		if s3Err = api.authorizeObjectIfMatchBeforeWrite(ctx, r, bucket, object, objectAPI.GetObjectInfo); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, bucket, object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}
	replicationState, stateCode := api.parseReplicationSourceState(r)
	if stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return
	}

	checksumStream, reader, s3Err := newReplicationObjectChecksumStream(r, reader, replicationState)
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}

	if err := api.enforceBucketQuota(ctx, bucket, size); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Check if bucket encryption is enabled
	_, err = api.Bucket.SSEConfig.Get(bucket)
	// This request header needs to be set prior to setting ObjectOptions
	if err == nil && !crypto.SSEC.IsRequested(r.Header) {
		r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	}

	actualSize := size
	if objectAPI.IsCompressionSupported() && api.isCompressible(r.Header, object) && size > 0 {
		// Storing the compression metadata.
		metadata[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
		metadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(size, 10)

		actualReader, err := hash.NewReader(reader, size, md5hex, sha256hex, actualSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		// Set compression metrics.
		s2c := api.newS2CompressReader(actualReader, actualSize)
		defer s2c.Close()
		reader = etag.Wrap(s2c, actualReader)
		size = -1   // Since compressed size is un-predictable.
		md5hex = "" // Do not try to verify the content.
		sha256hex = ""
	}

	hashReader, err := hash.NewReader(reader, size, md5hex, sha256hex, actualSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	rawReader := hashReader
	pReader := types.NewPutObjReader(rawReader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata

	var opts types.ObjectOptions
	opts, err = api.putOpts(ctx, r, bucket, object, metadata)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if conditionalError := api.setObjectWriteConditions(ctx, r, bucket, object, &opts); conditionalError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(conditionalError), r.URL)
		return
	}

	if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, bucket, object, &opts, objectAPI.GetObjectInfo); overwriteErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
		return
	}
	retPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.PutObjectRetentionAction)
	holdPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.PutObjectLegalHoldAction)
	lockResult, s3Err := api.resolvePutObjectLock(ctx, r, bucket, object, objectAPI.GetObjectInfo, retPerms, holdPerms, false)
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}
	applyLockResultMetadata(metadata, lockResult)
	if replicationState.Present {
		effectiveVersion, versionCode := resolveReplicationDestinationVersion(replicationState, opts.Versioned, opts.VersionSuspended, opts.VersionID)
		if versionCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(versionCode), r.URL)
			return
		}
		opts.VersionID = effectiveVersion
		if code := api.applyReplicationSourceStateMetadata(ctx, bucket, object, metadata, replicationState, effectiveVersion); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
	}
	if ok, _ := api.mustReplicate(ctx, r, bucket, object, metadata, ""); ok {
		metadata[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	if r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() {
		if s3Err = api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.ReplicateObjectAction); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
	}
	var objectEncryptionKey crypto.ObjectKey
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsRequested(r.Header); ok && !types.HasSuffix(object, types.SlashSeparator) { // handle SSE requests
			if crypto.SSECopy.IsRequested(r.Header) {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
				return
			}

			reader, objectEncryptionKey, err = api.EncryptRequest(hashReader, r, bucket, object, metadata)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}

			wantSize := int64(-1)
			if size >= 0 {
				info := types.ObjectInfo{Size: size}
				wantSize = crypto.EncryptedSize(info)
			}

			// do not try to verify encrypted content
			hashReader, err = hash.NewReader(etag.Wrap(reader, hashReader), wantSize, "", "", actualSize)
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

	// Ensure that metadata does not contain sensitive information
	crypto.RemoveSensitiveEntries(metadata)

	// Create the object..
	objInfo, err := putObject(ctx, bucket, object, pReader, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	switch kind, encrypted := crypto.IsEncrypted(objInfo.UserDefined); {
	case encrypted:
		switch kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			objInfo.ETag, _ = crypto.DecryptETag(objectEncryptionKey, types.ObjectInfo{ETag: objInfo.ETag})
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
	if replicate, sync := api.mustReplicate(ctx, r, bucket, object, metadata, ""); replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
	}
	api.setPutObjHeaders(w, objInfo, false)
	checksumStream.setResponseHeaders(w)

	api.writeSuccessResponseHeadersOnly(w)

	// Notify object created event.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedPut,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

type extractResponseWrittenError string

func (e extractResponseWrittenError) Error() string { return string(e) }

const errExtractResponseWritten extractResponseWrittenError = "object extract error response written"

// PutObjectExtractHandler - PUT Object extract is an extended API
// based off from AWS Snowball feature to auto extract compressed
// stream will be extracted in the same directory it is stored in
// and the folder structures will be built out accordingly.
func (api *Handler) PutObjectExtractHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectExtract")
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

	if _, ok := crypto.IsRequested(r.Header); ok && !objectAPI.IsEncryptionSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	r = api.withObjectLockDefaultConditions(r, bucket)

	// X-Amz-Copy-Source shouldn't be set for this call.
	if _, ok := r.Header[xhttp.AmzCopySource]; ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	// Validate storage class metadata if present
	sc := r.Header.Get(xhttp.AmzStorageClass)
	if sc != "" {
		if !storageclass.IsValid(sc) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidStorageClass), r.URL)
			return
		}
	}

	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidDigest), r.URL)
		return
	}

	/// if Content-Length is unknown/missing, deny the request
	size := r.ContentLength
	rAuthType := api.getRequestAuthType(r)
	if rAuthType == authTypeStreamingSigned {
		if sizeStr, ok := r.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
				return
			}
			size, err = strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}
	}

	if size == -1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	/// maximum Upload size for objects in a single operation
	if api.isMaxObjectSize(size) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}

	var (
		md5hex              = clientETag.String()
		sha256hex           = ""
		reader    io.Reader = r.Body
		s3Err     APIErrorCode
		putObject = objectAPI.PutObject
	)

	// Check if put is allowed
	if s3Err = api.isPutActionAllowed(ctx, rAuthType, bucket, object, r, iampolicy.PutObjectAction); s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}

	switch rAuthType {
	case authTypeStreamingSigned:
		// Initialize stream signature verifier.
		reader, s3Err = api.newSignV4ChunkedReader(r)
		if s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
	case authTypePresigned, authTypeSigned:
		if s3Err = api.reqSignatureV4Verify(r, api.Config.ServerRegion, serviceS3); s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return
		}
		if !api.skipContentSha256Cksum(r) {
			sha256hex = api.getContentSha256Cksum(r, serviceS3)
		}
	}

	hreader, err := hash.NewReader(reader, size, md5hex, sha256hex, size)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if err := api.enforceBucketQuota(ctx, bucket, size); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Check if bucket encryption is enabled
	_, err = api.Bucket.SSEConfig.Get(bucket)
	// This request header needs to be set prior to setting ObjectOptions
	if err == nil && !crypto.SSEC.IsRequested(r.Header) {
		r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	}

	retPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.PutObjectRetentionAction)
	holdPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.PutObjectLegalHoldAction)

	getObjectInfo := objectAPI.GetObjectInfo

	// Archive extraction is streaming and stops at the first per-entry error.
	// Entries committed before a protected target or later failure remain
	// stored; a failed request does not roll them back.
	putObjectTar := func(reader io.Reader, info os.FileInfo, object string) error {
		size := info.Size()
		metadata := map[string]string{
			xhttp.AmzStorageClass: sc,
		}

		actualSize := size
		if objectAPI.IsCompressionSupported() && api.isCompressible(r.Header, object) && size > 0 {
			// Storing the compression metadata.
			metadata[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
			metadata[types.ReservedMetadataPrefix+"actual-size"] = strconv.FormatInt(size, 10)

			actualReader, err := hash.NewReader(reader, size, "", "", actualSize)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return errExtractResponseWritten
			}

			// Set compression metrics.
			s2c := api.newS2CompressReader(actualReader, actualSize)
			defer s2c.Close()
			reader = etag.Wrap(s2c, actualReader)
			size = -1 // Since compressed size is un-predictable.
		}

		hashReader, err := hash.NewReader(reader, size, "", "", actualSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return errExtractResponseWritten
		}

		rawReader := hashReader
		pReader := types.NewPutObjReader(rawReader)

		// get encryption options
		opts, err := api.putOpts(ctx, r, bucket, object, metadata)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return errExtractResponseWritten
		}
		opts.MTime = info.ModTime()

		if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, bucket, object, &opts, getObjectInfo); overwriteErr != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
			return errExtractResponseWritten
		}
		lockResult, s3Err := api.resolvePutObjectLock(ctx, r, bucket, object, getObjectInfo, retPerms, holdPerms, false)
		if s3Err != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
			return errExtractResponseWritten
		}
		applyLockResultMetadata(metadata, lockResult)

		if ok, _ := api.mustReplicate(ctx, r, bucket, object, metadata, ""); ok {
			metadata[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
		}

		if r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() {
			if s3Err = api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.ReplicateObjectAction); s3Err != ErrNone {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
				return errExtractResponseWritten
			}
		}

		var objectEncryptionKey crypto.ObjectKey
		if objectAPI.IsEncryptionSupported() {
			if _, ok := crypto.IsRequested(r.Header); ok && !types.HasSuffix(object, types.SlashSeparator) { // handle SSE requests
				if crypto.SSECopy.IsRequested(r.Header) {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
					return errExtractResponseWritten
				}

				reader, objectEncryptionKey, err = api.EncryptRequest(hashReader, r, bucket, object, metadata)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return errExtractResponseWritten
				}

				wantSize := int64(-1)
				if size >= 0 {
					info := types.ObjectInfo{Size: size}
					wantSize = crypto.EncryptedSize(info)
				}

				// do not try to verify encrypted content
				hashReader, err = hash.NewReader(etag.Wrap(reader, hashReader), wantSize, "", "", actualSize)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return errExtractResponseWritten
				}

				pReader, err = crypto.WithEncryption(pReader, hashReader, &objectEncryptionKey)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return errExtractResponseWritten
				}
			}
		}

		// Ensure that metadata does not contain sensitive information
		crypto.RemoveSensitiveEntries(metadata)

		// Create the object..
		objInfo, err := putObject(ctx, bucket, object, pReader, opts)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return errExtractResponseWritten
		}

		if replicate, sync := api.mustReplicate(ctx, r, bucket, object, metadata, ""); replicate {
			api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
		}
		return nil
	}

	if err := api.untar(hreader, putObjectTar); err != nil {
		if errors.Is(err, errExtractResponseWritten) {
			return
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	w.Header()[xhttp.ETag] = []string{`"` + hex.EncodeToString(hreader.MD5Current()) + `"`}
	api.writeSuccessResponseHeadersOnly(w)
}

/// Multipart Handler

// NewMultipartUploadHandler - New multipart upload.
// Notice: The S3 client can send secret keys in headers for encryption related jobs,
// the handler should ensure to remove these keys before sending them to the object layer.
// Currently these keys are:
//   - X-Amz-Server-Side-Encryption-Customer-Key
//   - X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key
func (api *Handler) NewMultipartUploadHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "NewMultipartUpload")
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

	if _, ok := crypto.IsRequested(r.Header); ok && !objectAPI.IsEncryptionSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	r = api.withObjectLockDefaultConditions(r, bucket)

	if s3Error := api.checkRequestAuthType(ctx, r, policy.PutObjectAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, bucket, object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}
	replicationState, stateCode := api.parseReplicationSourceState(r)
	if stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return
	}

	// Check if bucket encryption is enabled
	_, err = api.Bucket.SSEConfig.Get(bucket)
	// This request header needs to be set prior to setting ObjectOptions
	if err == nil && !crypto.SSEC.IsRequested(r.Header) {
		r.Header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	}

	// Validate storage class metadata if present
	if sc := r.Header.Get(xhttp.AmzStorageClass); sc != "" {
		if !storageclass.IsValid(sc) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidStorageClass), r.URL)
			return
		}
	}

	var encMetadata = map[string]string{}

	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsRequested(r.Header); ok {
			if err = api.setEncryptionMetadata(r, bucket, object, encMetadata); err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
			// Set this for multipart only operations, we need to differentiate during
			// decryption if the file was actually multipart or not.
			encMetadata[types.ReservedMetadataPrefix+"Encrypted-Multipart"] = ""
		}
	}

	// Extract metadata that needs to be saved.
	metadata, err := api.extractMetadata(ctx, r)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if authErr := api.enforceReplicationMetadataIAM(ctx, r, bucket, object, metadata); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}

	retPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.PutObjectRetentionAction)
	holdPerms := api.isPutActionAllowed(ctx, api.getRequestAuthType(r), bucket, object, r, iampolicy.PutObjectLegalHoldAction)
	lockResult, s3Err := api.resolvePutObjectLock(ctx, r, bucket, object, objectAPI.GetObjectInfo, retPerms, holdPerms, false)
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}
	applyLockResultMetadata(metadata, lockResult)
	if ok, _ := api.mustReplicate(ctx, r, bucket, object, metadata, ""); ok {
		metadata[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	// We need to preserve the encryption headers set in EncryptRequest,
	// so we do not want to override them, copy them instead.
	for k, v := range encMetadata {
		metadata[k] = v
	}

	// Ensure that metadata does not contain sensitive information
	crypto.RemoveSensitiveEntries(metadata)

	if objectAPI.IsCompressionSupported() && api.isCompressible(r.Header, object) {
		// Storing the compression metadata.
		metadata[types.ReservedMetadataPrefix+"compression"] = types.CompressionAlgorithmV2
	}

	checksumState, includeChecksumState, checksumCode := newReplicationMultipartChecksumState(r, replicationState)
	if checksumCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
		return
	}
	if includeChecksumState {
		encodedChecksumState, err := checksum.EncodePartState(checksumState)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		metadata[checksum.PartStateMetadataKey] = encodedChecksumState
	}
	opts, err := api.putOpts(ctx, r, bucket, object, metadata)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if replicationState.Present {
		effectiveVersion, versionCode := resolveReplicationDestinationVersion(replicationState, opts.Versioned, opts.VersionSuspended, opts.VersionID)
		if versionCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(versionCode), r.URL)
			return
		}
		opts.VersionID = effectiveVersion
		if code := api.applyReplicationSourceStateMetadata(ctx, bucket, object, metadata, replicationState, effectiveVersion); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
	}
	newMultipartUpload := objectAPI.NewMultipartUpload

	initiation, err := newMultipartUpload(ctx, bucket, object, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if initiation.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, initiation.VersionID)
	}
	if includeChecksumState {
		w.Header().Set(amzChecksumAlgorithm, checksumState.Algorithm.String())
		w.Header().Set(amzChecksumType, checksumState.Type.String())
	}

	response := api.generateInitiateMultipartUploadResponse(bucket, object, initiation.UploadID)
	encodedSuccessResponse := api.encodeResponse(response)

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

// CopyObjectPartHandler - uploads a part by copying data from an existing object as data source.
func (api *Handler) CopyObjectPartHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "CopyObjectPart")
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

	dstBucket := api.urlVar(r, "bucket")
	dstObject, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Part copying does not set object tags. Ignore unused tagging headers.
	if s3Error := api.checkRequestAuthType(ctx, api.withRequestObjectTags(r, ""), policy.PutObjectAction, dstBucket, dstObject); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Read escaped copy source path to check for parameters.
	cpSrcPath, vid := api.getCopySource(r)

	srcBucket, srcObject := types.Path2BucketObject(cpSrcPath)
	// If source object is empty or bucket is empty, reply back invalid copy source.
	if srcObject == "" || srcBucket == "" {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	if vid != "" && vid != types.NullVersionID {
		_, err := uuid.Parse(vid)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, types.VersionNotFound{
				Bucket:    srcBucket,
				Object:    srcObject,
				VersionID: vid,
			}), r.URL)
			return
		}
	}

	uploadID := r.URL.Query().Get(xhttp.UploadID)
	partIDString := r.URL.Query().Get(xhttp.PartNumber)

	partIDValue, err := strconv.ParseUint(partIDString, 10, 32)
	if err != nil || partIDValue == 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidPart), r.URL)
		return
	}

	// check partID with maximum part ID for multipart objects
	if partIDValue > types.MaxPartID {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMaxParts), r.URL)
		return
	}
	partID := int(partIDValue)

	var srcOpts, dstOpts types.ObjectOptions
	srcOpts, err = api.copySrcOpts(ctx, r, srcBucket, srcObject)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	srcOpts.VersionID = vid

	// convert copy src and dst encryption options for GET/PUT calls
	var getOpts = types.ObjectOptions{VersionID: srcOpts.VersionID}
	if srcOpts.ServerSideEncryption != nil {
		getOpts.ServerSideEncryption = encrypt.SSE(srcOpts.ServerSideEncryption)
	}

	dstOpts, err = api.copyDstOpts(ctx, r, dstBucket, dstObject, nil)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	getObjectNInfo := objectAPI.GetObjectNInfo

	// Get request range.
	var rs *types.HTTPRangeSpec
	var parseRangeErr error
	if rangeHeader := r.Header.Get(xhttp.AmzCopySourceRange); rangeHeader != "" {
		rs, parseRangeErr = api.parseCopyPartRangeSpec(rangeHeader)
	}

	// Source policy conditions require tags from the selected stored version.
	// The destination authorization above already validated the signature;
	// defer source policy evaluation until metadata is available rather than
	// rejecting valid tag-restricted reads against empty or client-supplied tags.
	sourceAuthorizationChecked := false
	getOpts.AuthorizeReadFn = func(o types.ObjectInfo) bool {
		sourceAuthorizationChecked = true
		if s3Error := api.checkCopySourceAuthType(ctx, r, srcBucket, srcObject, vid, o.UserTags); s3Error != ErrNone {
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
		if parseRangeErr != nil {
			api.Logger.LogIf(ctx, parseRangeErr)
			api.writeCopyPartErr(ctx, w, parseRangeErr, r.URL)
			// Range header mismatch is pre-condition like failure
			// so return true to indicate Range precondition failed.
			return true
		}
		return false
	}
	getOpts.CheckPrecondFn = checkCopyPartPrecondFn
	gr, err := getObjectNInfo(ctx, srcBucket, srcObject, rs, r.Header, types.ReadLock, getOpts)
	// A missing version, delete marker, or backend without a precondition
	// callback must not expose source errors/metadata before authorization.
	if !sourceAuthorizationChecked {
		objectTags := ""
		if gr != nil {
			objectTags = gr.ObjInfo.UserTags
		}
		if s3Error := api.checkCopySourceAuthType(ctx, r, srcBucket, srcObject, vid, objectTags); s3Error != ErrNone {
			if gr != nil {
				gr.Close()
			}
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	}
	if err != nil {
		if types.IsErrPreconditionFailed(err) {
			return
		}
		if api.Bucket.Versioning.Enabled(srcBucket) && gr != nil {
			// Versioning enabled quite possibly object is deleted might be delete-marker
			// if present set the headers, no idea why AWS S3 sets these headers.
			if gr.ObjInfo.VersionID != "" && gr.ObjInfo.DeleteMarker {
				w.Header()[xhttp.AmzVersionID] = []string{gr.ObjInfo.VersionID}
				w.Header()[xhttp.AmzDeleteMarker] = []string{strconv.FormatBool(gr.ObjInfo.DeleteMarker)}
			}
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	defer gr.Close()
	srcInfo := gr.ObjInfo

	// The reader may already expose only the selected decoded range. Validate
	// against the original logical source size, never its stored physical size.
	actualPartSize, err := crypto.GetActualSize(srcInfo)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Special care for CopyObjectPart
	if partRangeErr := api.checkCopyPartRangeWithSize(rs, actualPartSize); partRangeErr != nil {
		api.writeCopyPartErr(ctx, w, partRangeErr, r.URL)
		return
	}

	// Get the object offset & length
	startOffset, length, err := rs.GetOffsetLength(actualPartSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	/// maximum copy size for multipart objects in a single operation
	if api.isMaxAllowedPartSize(length) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}
	if err := api.enforceBucketQuota(ctx, dstBucket, length); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	actualPartSize = length
	var reader io.Reader = etag.NewReader(gr, nil)

	mi, err := objectAPI.GetMultipartInfo(ctx, dstBucket, dstObject, uploadID, dstOpts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	checksumStream, reader, checksumCode := newMultipartChecksumStream(r, reader, mi.UserDefined, partID, actualPartSize)
	if checksumCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
		return
	}

	// Read compression metadata preserved in the init multipart for the decision.
	_, isCompressed := mi.UserDefined[types.ReservedMetadataPrefix+"compression"]
	// Compress only if the compression is enabled during initial multipart.
	if isCompressed {
		s2c := api.newS2CompressReader(reader, actualPartSize)
		defer s2c.Close()
		reader = etag.Wrap(s2c, reader)
		length = -1
	}

	srcInfo.Reader, err = hash.NewReader(reader, length, "", "", actualPartSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	dstOpts, err = api.copyDstOpts(ctx, r, dstBucket, dstObject, mi.UserDefined)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	rawReader := srcInfo.Reader
	pReader := types.NewPutObjReader(rawReader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata

	_, isEncrypted := crypto.IsEncrypted(mi.UserDefined)
	var objectEncryptionKey crypto.ObjectKey
	if objectAPI.IsEncryptionSupported() && isEncrypted {
		if !crypto.SSEC.IsRequested(r.Header) && crypto.SSEC.IsEncrypted(mi.UserDefined) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrSSEMultipartEncrypted), r.URL)
			return
		}
		if crypto.S3.IsEncrypted(mi.UserDefined) && crypto.SSEC.IsRequested(r.Header) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrSSEMultipartEncrypted), r.URL)
			return
		}
		var key []byte
		if crypto.SSEC.IsRequested(r.Header) {
			key, err = api.ParseSSECustomerRequest(r)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}
		key, err = api.decryptObjectInfo(key, dstBucket, dstObject, mi.UserDefined)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		copy(objectEncryptionKey[:], key)

		partEncryptionKey := objectEncryptionKey.DerivePartKey(uint32(partIDValue))
		encReader, err := sio.EncryptReader(reader, sio.Config{Key: partEncryptionKey[:], CipherSuites: fips.CipherSuitesDARE()})
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		reader = etag.Wrap(encReader, reader)

		wantSize := int64(-1)
		if length >= 0 {
			info := types.ObjectInfo{Size: length}
			wantSize = crypto.EncryptedSize(info)
		}

		srcInfo.Reader, err = hash.NewReader(reader, wantSize, "", "", actualPartSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		pReader, err = crypto.WithEncryption(pReader, srcInfo.Reader, &objectEncryptionKey)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}

	srcInfo.PutObjReader = pReader
	// Copy source object to destination, if source and destination
	// object is same then only metadata is updated.
	partInfo, err := objectAPI.CopyObjectPart(ctx, srcBucket, srcObject, dstBucket, dstObject, uploadID, partID,
		startOffset, length, srcInfo, srcOpts, dstOpts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if isEncrypted {
		partInfo.ETag = crypto.TryDecryptETag(objectEncryptionKey[:], partInfo.ETag, crypto.SSEC.IsRequested(r.Header))
	}

	if partInfo.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, partInfo.VersionID)
	}
	response := api.generateCopyObjectPartResponse(partInfo.ETag, partInfo.LastModified)
	checksumStream.setCopyPartResponse(&response)
	encodedSuccessResponse := api.encodeResponse(response)

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

// PutObjectPartHandler - uploads an incoming part for an ongoing multipart operation.
func (api *Handler) PutObjectPartHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectPart")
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

	if _, ok := crypto.IsRequested(r.Header); ok && !objectAPI.IsEncryptionSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	// X-Amz-Copy-Source shouldn't be set for this call.
	if _, ok := r.Header[xhttp.AmzCopySource]; ok {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidCopySource), r.URL)
		return
	}

	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidDigest), r.URL)
		return
	}

	/// if Content-Length is unknown/missing, throw away
	size := r.ContentLength

	rAuthType := api.getRequestAuthType(r)
	// For auth type streaming signature, we need to gather a different content length.
	if rAuthType == authTypeStreamingSigned {
		if sizeStr, ok := r.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
				return
			}
			size, err = strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}
	}
	if size == -1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	/// maximum Upload size for multipart objects in a single operation
	if api.isMaxAllowedPartSize(size) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
		return
	}

	uploadID := r.URL.Query().Get(xhttp.UploadID)
	partIDString := r.URL.Query().Get(xhttp.PartNumber)

	partIDValue, err := strconv.ParseUint(partIDString, 10, 32)
	if err != nil || partIDValue == 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidPart), r.URL)
		return
	}

	// check partID with maximum part ID for multipart objects
	if partIDValue > types.MaxPartID {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMaxParts), r.URL)
		return
	}
	partID := int(partIDValue)

	var (
		md5hex              = clientETag.String()
		sha256hex           = ""
		reader    io.Reader = r.Body
		s3Error   APIErrorCode
	)
	if s3Error = api.isPutActionAllowed(ctx, rAuthType, bucket, object, r, iampolicy.PutObjectAction); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, bucket, object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}
	if _, stateCode := api.parseReplicationSourceState(r); stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return
	}

	switch rAuthType {
	case authTypeStreamingSigned:
		// Initialize stream signature verifier.
		reader, s3Error = api.newSignV4ChunkedReader(r)
		if s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	case authTypePresigned, authTypeSigned:
		if s3Error = api.reqSignatureV4Verify(r, api.Config.ServerRegion, serviceS3); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}

		if !api.skipContentSha256Cksum(r) {
			sha256hex = api.getContentSha256Cksum(r, serviceS3)
		}
	}

	if err := api.enforceBucketQuota(ctx, bucket, size); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	actualSize := size

	// get encryption options
	var opts types.ObjectOptions
	if crypto.SSEC.IsRequested(r.Header) {
		opts, err = api.getOpts(ctx, r, bucket, object)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}

	mi, err := objectAPI.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	checksumStream, reader, s3Error := newMultipartChecksumStream(r, reader, mi.UserDefined, partID, actualSize)
	if s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	// Read compression metadata preserved in the init multipart for the decision.
	_, isCompressed := mi.UserDefined[types.ReservedMetadataPrefix+"compression"]

	if objectAPI.IsCompressionSupported() && isCompressed {
		actualReader, err := hash.NewReader(reader, size, md5hex, sha256hex, actualSize)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		// Set compression metrics.
		s2c := api.newS2CompressReader(actualReader, actualSize)
		defer s2c.Close()
		reader = etag.Wrap(s2c, actualReader)
		size = -1   // Since compressed size is un-predictable.
		md5hex = "" // Do not try to verify the content.
		sha256hex = ""
	}

	hashReader, err := hash.NewReader(reader, size, md5hex, sha256hex, actualSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	rawReader := hashReader
	pReader := types.NewPutObjReader(rawReader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata

	_, isEncrypted := crypto.IsEncrypted(mi.UserDefined)
	var objectEncryptionKey crypto.ObjectKey
	if objectAPI.IsEncryptionSupported() && isEncrypted {
		if !crypto.SSEC.IsRequested(r.Header) && crypto.SSEC.IsEncrypted(mi.UserDefined) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrSSEMultipartEncrypted), r.URL)
			return
		}

		opts, err = api.putOpts(ctx, r, bucket, object, mi.UserDefined)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		var key []byte
		if crypto.SSEC.IsRequested(r.Header) {
			key, err = api.ParseSSECustomerRequest(r)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}

		// Calculating object encryption key
		key, err = api.decryptObjectInfo(key, bucket, object, mi.UserDefined)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		copy(objectEncryptionKey[:], key)

		partEncryptionKey := objectEncryptionKey.DerivePartKey(uint32(partIDValue))
		in := io.Reader(hashReader)
		if size > encryptBufferThreshold {
			// The encryption reads in blocks of 64KB.
			// We add a buffer on bigger files to reduce the number of syscalls upstream.
			in = bufio.NewReaderSize(hashReader, encryptBufferSize)
		}
		reader, err = sio.EncryptReader(in, sio.Config{Key: partEncryptionKey[:], CipherSuites: fips.CipherSuitesDARE()})
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		wantSize := int64(-1)
		if size >= 0 {
			info := types.ObjectInfo{Size: size}
			wantSize = crypto.EncryptedSize(info)
		}
		// do not try to verify encrypted content
		hashReader, err = hash.NewReader(etag.Wrap(reader, hashReader), wantSize, "", "", actualSize)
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

	putObjectPart := objectAPI.PutObjectPart

	partInfo, err := putObjectPart(ctx, bucket, object, uploadID, partID, pReader, opts)
	if err != nil {
		// Verify if the underlying error is signature mismatch.
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	etag := partInfo.ETag
	switch kind, encrypted := crypto.IsEncrypted(mi.UserDefined); {
	case encrypted:
		switch kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			etag = crypto.TryDecryptETag(objectEncryptionKey[:], etag, false)
		case crypto.SSEC:
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))

			if len(etag) >= 32 && strings.Count(etag, "-") != 1 {
				etag = etag[len(etag)-32:]
			}
		}
	}

	// We must not use the http.Header().Set method here because some (broken)
	// clients expect the ETag header key to be literally "ETag" - not "Etag" (case-sensitive).
	// Therefore, we have to set the ETag directly as map entry.
	w.Header()[xhttp.ETag] = []string{"\"" + etag + "\""}
	if partInfo.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, partInfo.VersionID)
	}
	checksumStream.setResponseHeaders(w)

	api.writeSuccessResponseHeadersOnly(w)
}

// AbortMultipartUploadHandler - Abort multipart upload
func (api *Handler) AbortMultipartUploadHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "AbortMultipartUpload")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	abortMultipartUpload := objectAPI.AbortMultipartUpload

	if s3Error := api.checkRequestAuthType(ctx, r, policy.AbortMultipartUploadAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	uploadID, _, _, _, s3Error := api.getObjectResources(r.URL.Query())
	if s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	opts := types.ObjectOptions{}
	uploadInfo, err := objectAPI.GetMultipartInfo(ctx, bucket, object, uploadID, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if err := abortMultipartUpload(ctx, bucket, object, uploadID, opts); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if uploadInfo.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, uploadInfo.VersionID)
	}

	api.writeSuccessNoContent(w)
}

// ListObjectPartsHandler - List object parts
func (api *Handler) ListObjectPartsHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "ListObjectParts")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if s3Error := api.checkRequestAuthType(ctx, r, policy.ListMultipartUploadPartsAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	uploadID, partNumberMarker, maxParts, encodingType, s3Error := api.getObjectResources(r.URL.Query())
	if s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if partNumberMarker < 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidPartNumberMarker), r.URL)
		return
	}
	if maxParts < 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMaxParts), r.URL)
		return
	}

	opts := types.ObjectOptions{}
	listPartsInfo, err := objectAPI.ListObjectParts(ctx, bucket, object, uploadID, partNumberMarker, maxParts, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	var ssec bool
	if _, ok := crypto.IsEncrypted(listPartsInfo.UserDefined); ok && objectAPI.IsEncryptionSupported() {
		var key []byte
		if crypto.SSEC.IsEncrypted(listPartsInfo.UserDefined) {
			ssec = true
		}
		var objectEncryptionKey []byte
		if crypto.S3.IsEncrypted(listPartsInfo.UserDefined) {
			// Calculating object encryption key
			objectEncryptionKey, err = api.decryptObjectInfo(key, bucket, object, listPartsInfo.UserDefined)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return
			}
		}
		for i := range listPartsInfo.Parts {
			curp := listPartsInfo.Parts[i]
			curp.ETag = crypto.TryDecryptETag(objectEncryptionKey, curp.ETag, ssec)
			// Storage listings expose logical plaintext sizes on every backend.
			curp.Size = curp.ActualSize
			listPartsInfo.Parts[i] = curp
		}
	}

	if listPartsInfo.VersionID != "" {
		w.Header().Set(xhttp.AmzVersionID, listPartsInfo.VersionID)
	}
	response := api.generateListPartsResponse(listPartsInfo, encodingType)
	encodedSuccessResponse := api.encodeResponse(response)

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)
}

type whiteSpaceWriter struct {
	http.ResponseWriter
	http.Flusher
	written bool
}

func (w *whiteSpaceWriter) Write(b []byte) (n int, err error) {
	n, err = w.ResponseWriter.Write(b)
	w.written = true
	return
}

func (w *whiteSpaceWriter) WriteHeader(statusCode int) {
	if !w.written {
		w.ResponseWriter.WriteHeader(statusCode)
	}
}

// Send empty whitespaces every 10 seconds to the client till completeMultiPartUpload() is
// done so that the client does not time out. Downside is we might send 200 OK and
// then send error XML. But according to S3 spec the client is supposed to check
// for error XML even if it received 200 OK. But for erasure this is not a problem
// as completeMultiPartUpload() is quick. Even For FS, it would not be an issue as
// we do background append as and when the parts arrive and completeMultiPartUpload
// is quick. Only in a rare case where parts would be out of order will
// FS:completeMultiPartUpload() take a longer time.
func (s3 *Handler) sendWhiteSpace(w http.ResponseWriter) <-chan bool {
	doneCh := make(chan bool)
	go func() {
		ticker := time.NewTicker(time.Second * 10)
		headerWritten := false
		for {
			select {
			case <-ticker.C:
				// Write header if not written yet.
				if !headerWritten {
					w.Write([]byte(xml.Header))
					headerWritten = true
				}

				// Once header is written keep writing empty spaces
				// which are ignored by client SDK XML parsers.
				// This occurs when server takes long time to completeMultiPartUpload()
				w.Write([]byte(" "))
				w.(http.Flusher).Flush()
			case doneCh <- headerWritten:
				ticker.Stop()
				return
			}
		}

	}()
	return doneCh
}

// CompleteMultipartUploadHandler - Complete multipart upload.
func (api *Handler) CompleteMultipartUploadHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "CompleteMultipartUpload")
	if sseErr := api.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if len(r.Header.Values(xhttp.IfMatch)) != 0 {
		// Verify the signature and install the body-hash reader before reading
		// origin metadata for the tag-dependent PutObject authorization.
		if s3Error := api.isReqAuthenticated(ctx, r, api.Config.ServerRegion, serviceS3); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
		if s3Error := api.authorizeObjectIfMatchBeforeWrite(ctx, r, bucket, object, objectAPI.GetObjectInfo); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	} else {
		if s3Error := api.checkRequestAuthType(ctx, r, policy.PutObjectAction, bucket, object); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, bucket, object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}
	replicationState, completeStateCode := api.parseReplicationSourceState(r)
	if completeStateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(completeStateCode), r.URL)
		return
	}

	// Content-Length is required and should be non-zero
	if r.ContentLength <= 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return
	}

	// Get upload id.
	uploadID, _, _, _, s3Error := api.getObjectResources(r.URL.Query())
	if s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	complMultipartUpload := &types.CompleteMultipartUpload{}
	if err = api.xmlDecoder(r.Body, complMultipartUpload, r.ContentLength); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if len(complMultipartUpload.Parts) == 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedXML), r.URL)
		return
	}
	if len(complMultipartUpload.Parts) > types.MaxPartID {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidMaxParts), r.URL)
		return
	}
	if !sort.IsSorted(types.CompletedParts(complMultipartUpload.Parts)) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidPartOrder), r.URL)
		return
	}

	// Reject retention or governance headers if set, CompleteMultipartUpload spec
	// does not use these headers, and should not be passed down to checkPutObjectLockAllowed
	if objectlock.IsObjectLockRequested(r.Header) || objectlock.IsObjectLockGovernanceBypassSet(r.Header) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}

	if _, _, _, s3Err := api.checkPutObjectLockAllowed(ctx, r, bucket, object, objectAPI.GetObjectInfo, ErrNone, ErrNone); s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}

	mi, err := objectAPI.GetMultipartInfo(ctx, bucket, object, uploadID, types.ObjectOptions{})
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	var objectEncryptionKey []byte
	var isEncrypted, ssec bool
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsEncrypted(mi.UserDefined); ok {
			var key []byte
			isEncrypted = true
			ssec = crypto.SSEC.IsEncrypted(mi.UserDefined)
			if crypto.S3.IsEncrypted(mi.UserDefined) {
				// Calculating object encryption key
				objectEncryptionKey, err = api.decryptObjectInfo(key, bucket, object, mi.UserDefined)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return
				}
			}
		}
	}

	listPartsInfo, err := objectAPI.ListObjectParts(ctx, bucket, object, uploadID, 0, types.MaxPartID, types.ObjectOptions{})
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	partsMap := make(map[string]types.PartInfo, len(listPartsInfo.Parts))
	for _, part := range listPartsInfo.Parts {
		partsMap[strconv.Itoa(part.PartNumber)] = part
	}
	var logicalSize int64
	for _, requested := range complMultipartUpload.Parts {
		stored, ok := partsMap[strconv.Itoa(requested.PartNumber)]
		if !ok {
			// The backend returns its authoritative InvalidPart error below.
			continue
		}
		partSize := stored.ActualSize
		if partSize < 0 || partSize > types.MaxMultipartObjectSize-logicalSize {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEntityTooLarge), r.URL)
			return
		}
		logicalSize += partSize
	}
	if err := api.enforceBucketQuota(ctx, bucket, logicalSize); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Complete parts.
	completeParts := make([]types.CompletePart, 0, len(complMultipartUpload.Parts))
	for _, part := range complMultipartUpload.Parts {
		part.ETag = types.CanonicalizeETag(part.ETag)
		if bkPartInfo, ok := partsMap[strconv.Itoa(part.PartNumber)]; ok {
			bkETag := bkPartInfo.ETag
			if isEncrypted {
				// ETag is stored in the backend in encrypted form. Validate client sent ETag with
				// decrypted ETag.
				bkETag = crypto.TryDecryptETag(objectEncryptionKey, bkPartInfo.ETag, ssec)
			}
			if bkETag != part.ETag {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidPart), r.URL)
				return
			}
			if isEncrypted {
				part.ETag = bkPartInfo.ETag
			}
		}
		completeParts = append(completeParts, part)
	}
	if checksumCode := validateMultipartCompletion(r, bucket, object, uploadID, mi, completeParts, logicalSize); checksumCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumCode), r.URL)
		return
	}

	completeMultiPartUpload := objectAPI.CompleteMultipartUpload
	completeOpts := types.ObjectOptions{
		Versioned:        api.Bucket.Versioning.Enabled(bucket),
		VersionSuspended: api.Bucket.Versioning.Suspended(bucket),
	}
	completeMeta := make(map[string]string, 6)
	if etag := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceETag)); etag != "" {
		completeMeta["etag"] = etag
	}
	if replicationState.Present {
		if code := validateReplicationStateVersion(replicationState, mi.VersionID); code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
		if replicationState.HasChecksum {
			state, err := checksum.DecodePartState(mi.UserDefined[checksum.PartStateMetadataKey])
			if err != nil || state.Algorithm != replicationState.ChecksumAlgorithm || state.Type != replicationState.ChecksumType {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
				return
			}
		}
		if !replicationState.SourceMTimeZero() {
			completeOpts.MTime = replicationState.SourceMTime
		}
		if replicationState.HasEventHold || replicationState.HasUploadIdentity {
			if code := api.applyReplicationSourceStateMetadata(ctx, bucket, object, completeMeta, replicationState, mi.VersionID); code != ErrNone {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
				return
			}
		}
	}
	if len(completeMeta) != 0 {
		completeOpts.UserDefined = completeMeta
	}
	if conditionalError := api.setObjectWriteConditions(ctx, r, bucket, object, &completeOpts); conditionalError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(conditionalError), r.URL)
		return
	}
	if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, bucket, object, &completeOpts, objectAPI.GetObjectInfo); overwriteErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
		return
	}

	// This code is specifically to handle the requirements for slow
	// complete multipart upload operations on FS mode.
	writeErrorResponseWithoutXMLHeader := func(ctx context.Context, w http.ResponseWriter, err APIError, reqURL *url.URL) {
		switch err.Code {
		case "SlowDown", "XOpenStorServerNotInitialized", "XOpenStorReadQuorum", "XOpenStorWriteQuorum":
			// Set retxry-after header to indicate user-agents to retry request after 120secs.
			// https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Retry-After
			w.Header().Set(xhttp.RetryAfter, "120")
		}

		// Generate error response.
		errorResponse := api.getAPIErrorResponse(ctx, err, reqURL.Path,
			w.Header().Get(xhttp.AmzRequestID), api.Config.DeploymentID)
		encodedErrorResponse, _ := xml.Marshal(errorResponse)
		api.setCommonHeaders(w)
		w.Header().Set(xhttp.ContentType, string(MimeXML))
		w.Write(encodedErrorResponse)
		w.(http.Flusher).Flush()
	}

	api.setEventStreamHeaders(w)

	w = &whiteSpaceWriter{ResponseWriter: w, Flusher: w.(http.Flusher)}
	completeDoneCh := api.sendWhiteSpace(w)
	objInfo, err := completeMultiPartUpload(ctx, bucket, object, uploadID, completeParts, completeOpts)
	// Stop writing white spaces to the client. Note that close(doneCh) style is not used as it
	// can cause white space to be written after we send XML response in a race condition.
	headerWritten := <-completeDoneCh
	if err != nil {
		if headerWritten {
			writeErrorResponseWithoutXMLHeader(ctx, w, api.toAPIError(ctx, err), r.URL)
		} else {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		}
		return
	}

	// Get object location.
	location := api.getObjectLocation(r, api.Config.DomainNames, bucket, object)
	// Generate complete multipart response.
	response := api.generateCompleteMultipartUploadResponse(bucket, object, location, objInfo.ETag)
	if err = setCompleteMultipartChecksumResponse(&response, objInfo.UserDefined); err != nil {
		apiError := api.toAPIError(ctx, err)
		if headerWritten {
			writeErrorResponseWithoutXMLHeader(ctx, w, apiError, r.URL)
		} else {
			api.writeErrorResponse(ctx, w, apiError, r.URL)
		}
		return
	}
	var encodedSuccessResponse []byte
	if !headerWritten {
		encodedSuccessResponse = api.encodeResponse(response)
	} else {
		encodedSuccessResponse, err = xml.Marshal(response)
		if err != nil {
			writeErrorResponseWithoutXMLHeader(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}

	api.setPutObjHeaders(w, objInfo, false)
	if replicate, sync := api.mustReplicate(ctx, r, bucket, object, objInfo.UserDefined, objInfo.ReplicationStatus.String()); replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.ObjectReplicationType)
	}

	// Write success response.
	api.writeSuccessResponseXML(w, encodedSuccessResponse)

	// Notify object created event.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedCompleteMultipartUpload,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

/// Delete Handler

// DeleteObjectHandler - delete an object
func (api *Handler) DeleteObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteObject")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	var condition *types.ObjectIfMatchCondition
	if len(r.Header.Values(xhttp.IfMatch)) != 0 {
		var code APIErrorCode
		condition, code = api.prepareObjectIfMatchDelete(ctx, r, bucket, object, objectAPI.GetObjectInfo)
		if code != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(code), r.URL)
			return
		}
	} else {
		if len(r.Header.Values(xhttp.IfNoneMatch)) != 0 {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
		if s3Error := api.checkRequestAuthType(ctx, r, policy.DeleteObjectAction, bucket, object); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	}

	getObjectInfo := objectAPI.GetObjectInfo

	opts, err := api.delOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	opts.IfMatch = condition
	var (
		hasLockEnabled, hasLifecycleConfig bool
		goi                                types.ObjectInfo
		gerr                               error
	)
	replicateDeletes := api.hasReplicationRules(ctx, bucket, []types.ObjectToDelete{{ObjectName: object, VersionID: opts.VersionID}})
	// Replication derives an event from a metadata snapshot outside the final
	// delete lock. Do not claim a conditional contract for that path yet,
	// including a configuration whose rules do not currently select this key.
	if condition != nil {
		replicationConfig, configErr := api.getReplicationConfig(ctx, bucket)
		if _, absent := configErr.(types.BucketReplicationConfigNotFound); configErr != nil && !absent {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, configErr), r.URL)
			return
		}
		if replicationConfig != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
	}
	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); rcfg.LockEnabled {
		hasLockEnabled = true
	}
	if _, err := api.Bucket.Metadata.GetLifecycleConfig(bucket); err == nil {
		hasLifecycleConfig = true
	}
	if replicateDeletes || hasLockEnabled || hasLifecycleConfig {
		goi, gerr = getObjectInfo(ctx, bucket, object, types.ObjectOptions{
			VersionID: opts.VersionID,
		})
	}

	replicateDel, replicateSync := api.checkReplicateDelete(ctx, bucket, types.ObjectToDelete{ObjectName: object, VersionID: opts.VersionID}, goi, gerr)
	if replicateDel {
		if opts.VersionID != "" {
			opts.VersionPurgeStatus = types.Pending
		} else {
			opts.DeleteMarkerReplicationStatus = string(replication.Pending)
		}
	}

	vID := opts.VersionID
	if r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() {
		// check if replica has permission to be deleted.
		if apiErrCode := api.checkRequestAuthType(ctx, r, policy.ReplicateDeleteAction, bucket, object); apiErrCode != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(apiErrCode), r.URL)
			return
		}
		opts.DeleteMarkerReplicationStatus = replication.Replica.String()
		if opts.VersionPurgeStatus.Empty() {
			// opts.VersionID holds delete marker version ID to replicate and not yet present on disk
			vID = ""
		}
	}

	apiErr := ErrNone
	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); rcfg.LockEnabled {
		versioningEnabled := api.Bucket.Versioning.Enabled(bucket)
		// Explicit versions and current-object deletes in unversioned or
		// suspended buckets replace protected data; versioned current deletes
		// create a delete marker without removing protected versions.
		enforce := vID != "" || (!versioningEnabled && !goi.DeleteMarker)
		if enforce {
			apiErr = api.enforceRetentionBypassForDelete(ctx, r, bucket, types.ObjectToDelete{
				ObjectName: object,
				VersionID:  vID,
			}, goi, gerr)
			if apiErr != ErrNone && apiErr != ErrNoSuchKey {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(apiErr), r.URL)
				return
			}
		}
	}

	if apiErr == ErrNoSuchKey {
		api.writeSuccessNoContent(w)
		return
	}

	deleteObject := objectAPI.DeleteObject
	opts.MutationPrecondition = api.objectLockDeletePrecondition(r, bucket)

	// The backend removes remote data before releasing its durable source
	// reference. Propagate remote failures so clients can retry safely.
	objInfo, err := deleteObject(ctx, bucket, object, opts)
	if err != nil && (condition != nil || !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err)) {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if objInfo.Name == "" {
		api.writeSuccessNoContent(w)
		return
	}

	api.setPutObjHeaders(w, objInfo, true)
	api.writeSuccessNoContent(w)

	eventName := event.ObjectRemovedDelete
	if objInfo.DeleteMarker {
		eventName = event.ObjectRemovedDeleteMarkerCreated
	}

	// Notify object deleted event.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    eventName,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})

	if replicateDel {
		dmVersionID := ""
		versionID := ""
		if objInfo.DeleteMarker {
			dmVersionID = objInfo.VersionID
		} else {
			versionID = objInfo.VersionID
		}
		dobj := types.DeletedObjectVersionInfo{
			DeletedObject: types.DeletedObject{
				ObjectName:                    object,
				VersionID:                     versionID,
				DeleteMarkerVersionID:         dmVersionID,
				DeleteMarkerReplicationStatus: string(objInfo.ReplicationStatus),
				DeleteMarkerMTime:             types.DeleteMarkerMTime{Time: objInfo.ModTime},
				DeleteMarker:                  objInfo.DeleteMarker,
				VersionPurgeStatus:            objInfo.VersionPurgeStatus,
			},
			Bucket: bucket,
		}
		api.scheduleReplicationDelete(ctx, dobj, objectAPI, replicateSync)
	}

}

// stageObjectLockMetadataDeletion stages every stored case variant as an
// explicit deletion and removes it from the returned metadata snapshot.
func stageObjectLockMetadataDeletion(metadata, updates map[string]string, keys ...string) {
	for existing := range metadata {
		for _, key := range keys {
			if strings.EqualFold(existing, key) {
				updates[existing] = ""
				delete(metadata, existing)
				break
			}
		}
	}
}

// PutObjectLegalHoldHandler - set legal hold configuration to object,
func (api *Handler) PutObjectLegalHoldHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectLegalHold")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	// Check permissions to perform this legal hold operation
	if s3Err := api.checkRequestAuthType(ctx, r, policy.PutObjectLegalHoldAction, bucket, object); s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}

	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	body, integrityError := api.readRequestChecksumBody(ctx, r, maxBucketVersioningConfigSize)
	if integrityError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(integrityError), r.URL)
		return
	}

	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); !rcfg.LockEnabled {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	legalHold, err := objectlock.ParseObjectLegalHold(bytes.NewReader(body))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	lockedCtx, unlock, lockErr := api.lockObjectMetadataTransaction(ctx, objectAPI, bucket, object, &opts)
	if lockErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, lockErr), r.URL)
		return
	}
	released := false
	releaseLock := func() {
		if released {
			return
		}
		released = true
		unlock()
	}
	defer releaseLock()
	ctx = lockedCtx
	getObjectInfo := func(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
		opts.NoLock = true
		return objectAPI.GetObjectInfo(ctx, bucket, object, opts)
	}

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if objInfo.DeleteMarker {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMethodNotAllowed), r.URL)
		return
	}
	lowerHold := strings.ToLower(xhttp.AmzObjectLockLegalHold)
	metadataUpdate := make(map[string]string, 2)
	stageObjectLockMetadataDeletion(objInfo.UserDefined, metadataUpdate, xhttp.AmzObjectLockLegalHold)
	status := strings.ToUpper(string(legalHold.Status))
	objInfo.UserDefined[lowerHold] = status
	metadataUpdate[lowerHold] = status
	replicate, sync := api.mustReplicate(ctx, r, bucket, object, objInfo.UserDefined, "")
	if replicate {
		objInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
		metadataUpdate[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	// if version-id is not specified retention is supposed to be set on the latest object.
	if opts.VersionID == "" {
		opts.VersionID = objInfo.VersionID
	}
	popts := types.ObjectOptions{
		MTime:       opts.MTime,
		VersionID:   opts.VersionID,
		UserDefined: metadataUpdate,
		NoLock:      true,
	}
	if _, err = objectAPI.PutObjectMetadata(ctx, bucket, object, popts); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	// The metadata transaction is committed; drop its object write lock before
	// synchronous metadata replication re-reads and updates the same object.
	releaseLock()
	if replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.MetadataReplicationType)
	}
	api.writeSuccessResponseHeadersOnly(w)

	// Notify object event.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedPutLegalHold,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})

}

// GetObjectLegalHoldHandler - get legal hold configuration to object,
func (api *Handler) GetObjectLegalHoldHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetObjectLegalHold")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetObjectLegalHoldAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); !rcfg.LockEnabled {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	legalHold := objectlock.GetObjectLegalHoldMeta(objInfo.UserDefined)
	if legalHold.IsEmpty() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNoSuchObjectLockConfiguration), r.URL)
		return
	}

	api.writeSuccessResponseXML(w, api.encodeResponse(legalHold))
	// Notify object legal hold accessed via a GET request.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectAccessedGetLegalHold,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// PutObjectRetentionHandler - set object hold configuration to object,
func (api *Handler) PutObjectRetentionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectRetention")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	cred, owner, claims, s3Err := api.validateSignature(api.getRequestAuthType(r), r)
	if s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}

	if _, err := objectAPI.GetBucketInfo(ctx, bucket); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	body, integrityError := api.readRequestChecksumBody(ctx, r, maxBucketVersioningConfigSize)
	if integrityError != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(integrityError), r.URL)
		return
	}

	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); !rcfg.LockEnabled {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	objRetention, err := objectlock.ParseObjectRetention(bytes.NewReader(body))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Keep authorization, the selected version read, and the metadata write in
	// one per-version transaction on the owning pool/set. Lower layers must not
	// reacquire this lock. Revalidate after acquisition so a delete/recreate
	// migration to another pool retries under the owning pool's lock.
	lockedCtx, unlock, lockErr := api.lockObjectMetadataTransaction(ctx, objectAPI, bucket, object, &opts)
	if lockErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, lockErr), r.URL)
		return
	}
	released := false
	releaseLock := func() {
		if released {
			return
		}
		released = true
		unlock()
	}
	defer releaseLock()
	ctx = lockedCtx

	getObjectInfo := func(ctx context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
		opts.NoLock = true
		return objectAPI.GetObjectInfo(ctx, bucket, object, opts)
	}

	objInfo, gerr := getObjectInfo(ctx, bucket, object, opts)
	if gerr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, gerr), r.URL)
		return
	}
	if objInfo.DeleteMarker {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMethodNotAllowed), r.URL)
		return
	}
	now, err := objectlock.UTCNowNTP()
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	existing, _, evalErr := objectlock.EvaluateRetention(objInfo.UserDefined, now)
	if evalErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, evalErr), r.URL)
		return
	}
	transition, err := objectlock.TransitionRetention(objInfo.UserDefined, objRetention, now)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	byPassSet := objectlock.IsObjectLockGovernanceBypassSet(r.Header)
	if transition.GovernanceBypassRequired && !byPassSet {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
		return
	}
	effectiveBypass := transition.GovernanceBypassRequired && byPassSet
	retDate := objRetention.RetainUntilDate.Time
	days := 0
	if !retDate.IsZero() {
		days = int(math.Ceil(math.Abs(retDate.Sub(now).Hours()) / 24))
	}
	condRequest := withRequestEventHoldConditions(r, objRetention)
	if s3Err := api.isPutRetentionAllowed(bucket, object, days, retDate, objRetention.Mode, existing.Mode, effectiveBypass, condRequest, cred, owner, claims); s3Err != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Err), r.URL)
		return
	}
	lowerMode := strings.ToLower(xhttp.AmzObjectLockMode)
	lowerDate := strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)
	metadataUpdate := make(map[string]string, 4)
	deleteKeys := make([]string, 0, 1)
	stageObjectLockMetadataDeletion(objInfo.UserDefined, metadataUpdate, xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate)
	for existingKey := range objInfo.UserDefined {
		if !strings.EqualFold(existingKey, objectlock.EventHoldMetadataKey) {
			continue
		}
		if transition.EventHoldState == nil || existingKey != objectlock.EventHoldMetadataKey {
			deleteKeys = append(deleteKeys, existingKey)
			delete(objInfo.UserDefined, existingKey)
		}
	}
	if !transition.Clear && transition.StaticMode.Valid() && !transition.StaticRetainUntilDate.IsZero() {
		objInfo.UserDefined[lowerMode] = string(transition.StaticMode)
		objInfo.UserDefined[lowerDate] = transition.StaticRetainUntilDate.UTC().Format(iso8601TimeFormat)
		metadataUpdate[lowerMode] = objInfo.UserDefined[lowerMode]
		metadataUpdate[lowerDate] = objInfo.UserDefined[lowerDate]
	}
	if transition.EventHoldState != nil {
		encoded, encodeErr := transition.EventHoldState.Encode()
		if encodeErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, encodeErr), r.URL)
			return
		}
		objInfo.UserDefined[objectlock.EventHoldMetadataKey] = encoded
		metadataUpdate[objectlock.EventHoldMetadataKey] = encoded
	}
	replicate, sync := api.mustReplicate(ctx, r, bucket, object, objInfo.UserDefined, "")
	if replicate {
		objInfo.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
		metadataUpdate[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}
	// if version-id is not specified retention is supposed to be set on the latest object.
	if opts.VersionID == "" {
		opts.VersionID = objInfo.VersionID
	}
	popts := types.ObjectOptions{
		MTime:              opts.MTime,
		VersionID:          opts.VersionID,
		UserDefined:        metadataUpdate,
		DeleteMetadataKeys: deleteKeys,
		NoLock:             true,
	}
	if _, err = objectAPI.PutObjectMetadata(ctx, bucket, object, popts); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	// The metadata transaction is committed; drop its object write lock before
	// synchronous metadata replication re-reads and updates the same object.
	releaseLock()
	if replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objectAPI, sync, replication.MetadataReplicationType)
	}

	api.writeSuccessNoContent(w)
	// Notify object  event.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedPutRetention,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectRetentionHandler - get object retention configuration of object,
func (api *Handler) GetObjectRetentionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetObjectRetention")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if s3Error := api.checkRequestAuthType(ctx, r, policy.GetObjectRetentionAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	if rcfg, _ := api.Bucket.ObjectLock.Get(bucket); !rcfg.LockEnabled {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	now, err := objectlock.UTCNowNTP()
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	effective, hasRetention, evalErr := objectlock.EvaluateRetention(objInfo.UserDefined, now)
	if evalErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, evalErr), r.URL)
		return
	}
	if !hasRetention || !effective.Mode.Valid() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNoSuchObjectLockConfiguration), r.URL)
		return
	}
	retention := effective.ToObjectRetention()

	api.writeSuccessResponseXML(w, api.encodeResponse(retention))
	// Notify object retention accessed via a GET request.
	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectAccessedGetRetention,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// GetObjectTaggingHandler - GET object tagging
func (api *Handler) GetObjectTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "GetObjectTagging")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if !objAPI.IsTaggingSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	// Allow getObjectTagging if policy action is set.
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, ""), policy.GetObjectTaggingAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Get object tags
	tags, err := objAPI.GetObjectTags(ctx, bucket, object, opts)
	storedTags := ""
	if tags != nil {
		storedTags = tags.String()
	}
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, storedTags), policy.GetObjectTaggingAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if opts.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{opts.VersionID}
	}

	api.writeSuccessResponseXML(w, api.encodeResponse(tags))
}

// PutObjectTaggingHandler - PUT object tagging
func (api *Handler) PutObjectTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectTagging")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if !objAPI.IsTaggingSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	// Allow putObjectTagging if policy action is set
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, ""), policy.PutObjectTaggingAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	tags, err := tags.ParseObjectXML(io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	// The parsed XML is the tag set this operation will write. Bind policy
	// conditions to it without modifying any signed request headers.
	r = api.withRequestObjectTags(r, tags.String())

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	oi, lookupErr := objAPI.GetObjectInfo(ctx, bucket, object, opts)
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, oi.UserTags), policy.PutObjectTaggingAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if lookupErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, lookupErr), r.URL)
		return
	}
	// Storage rechecks the selected object's tags while holding its write lock.
	authCode := ErrNone
	opts.CheckPrecondFn = func(actual types.ObjectInfo) bool {
		authCode = api.checkRequestAuthType(ctx, api.withObjectTags(r, actual.UserTags), policy.PutObjectTaggingAction, bucket, object)
		return authCode != ErrNone
	}

	replicate, sync := api.mustReplicate(ctx, r, bucket, object, map[string]string{xhttp.AmzObjectTagging: tags.String()}, "")
	if replicate {
		opts.UserDefined = make(map[string]string)
		opts.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}

	tagsStr := tags.String()

	// Put object tags
	objInfo, err := objAPI.PutObjectTags(ctx, bucket, object, tagsStr, opts)
	if authCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(authCode), r.URL)
		return
	}
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if replicate {
		api.scheduleReplication(ctx, objInfo.Clone(), objAPI, sync, replication.MetadataReplicationType)
	}

	if objInfo.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}

	api.writeSuccessResponseHeadersOnly(w)

	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedPutTagging,
		BucketName:   bucket,
		Object:       objInfo,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})

}

// DeleteObjectTaggingHandler - DELETE object tagging
func (api *Handler) DeleteObjectTaggingHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "DeleteObjectTagging")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if !objAPI.IsTaggingSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Allow deleteObjectTagging if policy action is set
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, ""), policy.DeleteObjectTaggingAction, bucket, object); s3Error != ErrNone && s3Error != ErrAccessDenied {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	oi, err := objAPI.GetObjectInfo(ctx, bucket, object, opts)
	if s3Error := api.checkRequestAuthType(ctx, api.withObjectTags(r, oi.UserTags), policy.DeleteObjectTaggingAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	replicate, sync := api.mustReplicate(ctx, r, bucket, object, map[string]string{xhttp.AmzObjectTagging: oi.UserTags}, "")
	if replicate {
		opts.UserDefined = make(map[string]string)
		opts.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	}

	authCode := ErrNone
	opts.CheckPrecondFn = func(actual types.ObjectInfo) bool {
		authCode = api.checkRequestAuthType(ctx, api.withObjectTags(r, actual.UserTags), policy.DeleteObjectTaggingAction, bucket, object)
		return authCode != ErrNone
	}
	oi, err = objAPI.DeleteObjectTags(ctx, bucket, object, opts)
	if authCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(authCode), r.URL)
		return
	}
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if replicate {
		api.scheduleReplication(ctx, oi.Clone(), objAPI, sync, replication.MetadataReplicationType)
	}

	if oi.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{oi.VersionID}
	}
	api.writeSuccessNoContent(w)

	api.sendEvent(notifypkg.EventArgs{
		EventName:    event.ObjectCreatedDeleteTagging,
		BucketName:   bucket,
		Object:       oi,
		ReqParams:    api.extractReqParams(r),
		RespElements: api.extractRespElements(w),
		UserAgent:    r.UserAgent(),
		Host:         handlers.GetSourceIP(r),
	})
}

// RestoreObjectHandler - POST restore object handler.
// ----------
func (api *Handler) PostRestoreObjectHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PostRestoreObject")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))
	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	// Fetch object stat info.
	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	getObjectInfo := objectAPI.GetObjectInfo

	// Check for auth type to return S3 compatible error.
	if s3Error := api.checkRequestAuthType(ctx, r, policy.RestoreObjectAction, bucket, object); s3Error != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
		return
	}

	if r.ContentLength <= 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrEmptyRequestBody), r.URL)
		return
	}

	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	objInfo, err := getObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}

	if objInfo.TransitionStatus != lifecycle.TransitionComplete {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidObjectState), r.URL)
		return
	}

	restoreData, err := api.readConfigurationBody(ctx, r, bucketpkg.MaxRestoreObjectRequestSize)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	rreq, err := api.parseRestoreRequest(bytes.NewReader(restoreData))
	if err != nil {
		if errors.Is(err, bucketpkg.ErrRestoreSelectNotSupported) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
			return
		}
		apiErr := api.errorCodes().ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		api.writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}
	if err := rreq.Validate(ctx, objectAPI); err != nil {
		apiErr := api.errorCodes().ToAPIErr(ErrMalformedXML)
		apiErr.Description = err.Error()
		api.writeErrorResponse(ctx, w, apiErr, r.URL)
		return
	}
	statusCode := http.StatusAccepted
	restoreExpiry := lifecycle.ExpectedExpiryTime(time.Now(), rreq.Days)
	{
		var alreadyRestored bool
		objInfo, alreadyRestored, err = api.beginTransitionRestore(ctx, objectAPI, bucket, object, objInfo, rreq.Days)
		if err != nil {
			if err == bucketpkg.ErrTransitionRestoreInProgress {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectRestoreAlreadyInProgress), r.URL)
			} else {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			}
			return
		}
		if alreadyRestored {
			api.writeSuccessResponseHeadersOnly(w)
			return
		}
	}

	restoreEvent := notifypkg.EventArgs{
		BucketName: bucket, ReqParams: api.extractReqParams(r), RespElements: api.extractRespElements(w),
		UserAgent: r.UserAgent(), Host: handlers.GetSourceIP(r),
	}
	restoreContext := api.withTransitionRestoreEvent(api.Context, restoreEvent)
	w.WriteHeader(statusCode)
	// Notify object restore started via a POST request.
	restoreEvent.EventName, restoreEvent.Object = event.ObjectRestorePostInitiated, objInfo
	api.sendEvent(restoreEvent)
	// now process the restore in background
	go func() {
		if err := api.restoreTransitionedObject(restoreContext, bucket, object, objectAPI, objInfo, rreq, restoreExpiry); err != nil {
			api.Logger.LogIf(restoreContext, err)
		}
	}()
}
