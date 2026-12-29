// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"strings"
	"time"

	authz "github.com/openstor/openstor/internal/iamauthz"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/event"
	"github.com/openstor/openstor/pkg/handlers"
	"github.com/openstor/openstor/pkg/hash"
)

type postPolicyState struct {
	request        *http.Request
	form           *multipart.Form
	fileBody       io.ReadCloser
	fileSize       int64
	formValues     http.Header
	bucket         string
	object         string
	redirectURL    *url.URL
	successStatus  string
	cred           auth.Credentials
	claims         map[string]interface{}
	owner          bool
	metadata       map[string]string
	checksumStream *objectChecksumStream
	pReader        *types.PutObjReader
	opts           types.ObjectOptions
}

// PostPolicyBucketHandler handles browser form uploads. The public handler owns
// the form/file lifetimes and audit defer; phases preserve POST-specific
// authentication, Object Lock and response behavior.
func (api *Handler) PostPolicyBucketHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PostPolicyBucket")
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
	state, ok := api.parsePostPolicyRequest(ctx, w, r, objectAPI)
	if !ok {
		return
	}
	if state.form != nil {
		defer state.form.RemoveAll()
	}
	if state.fileBody != nil {
		defer state.fileBody.Close()
	}
	if !api.authorizePostPolicyRequest(ctx, w, state) {
		return
	}
	if !api.resolvePostPolicyObjectLock(ctx, w, state, objectAPI) {
		return
	}
	if !api.buildPostPolicyWrite(ctx, w, state, objectAPI) {
		return
	}
	api.commitPostPolicy(ctx, w, state, objectAPI)
}

func (api *Handler) parsePostPolicyRequest(ctx context.Context, w http.ResponseWriter, r *http.Request, _ types.ObjectLayer) (*postPolicyState, bool) {
	bucket := api.urlVar(r, "bucket")
	size := r.ContentLength
	if size < 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMissingContentLength), r.URL)
		return nil, false
	}
	resource, err := api.getResource(r.URL.Path, r.Host, api.Config.DomainNames)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return nil, false
	}
	if bucket != path.Clean(resource[1:]) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMethodNotAllowed), r.URL)
		return nil, false
	}
	reader, err := r.MultipartReader()
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return nil, false
	}
	form, err := reader.ReadForm(maxFormMemory)
	if err != nil {
		api.Logger.LogIf(ctx, err, logger.Application)
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return nil, false
	}
	var fileBody io.ReadCloser
	var fileName string
	var fileSize int64
	var formValues http.Header
	success := false
	defer func() {
		if !success {
			if fileBody != nil {
				_ = fileBody.Close()
			}
			if form != nil {
				_ = form.RemoveAll()
			}
		}
	}()
	fileBody, fileName, fileSize, formValues, err = api.extractPostPolicyFormValues(ctx, form)
	if err != nil {
		api.Logger.LogIf(ctx, err, logger.Application)
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return nil, false
	}
	if sseErr := api.rejectUnsupportedSSEForm(http.Header(formValues)); sseErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sseErr), r.URL)
		return nil, false
	}
	if fileBody == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrPOSTFileRequired), r.URL)
		return nil, false
	}
	formValues.Set("Bucket", bucket)
	if fileName != "" && strings.Contains(formValues.Get("Key"), "${filename}") {
		formValues.Set("Key", strings.Replace(formValues.Get("Key"), "${filename}", fileName, -1))
	}
	object := api.trimLeadingSlash(formValues.Get("Key"))
	for _, key := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockRetainUntilDate,
		xhttp.AmzObjectLockLegalHold,
		objectlock.AmzObjectLockEventHold,
		objectlock.AmzObjectLockEventHoldDurationDays,
		objectlock.AmzObjectLockEventHoldDurationYears,
	} {
		if values, ok := formValues[http.CanonicalHeaderKey(key)]; ok {
			r.Header[http.CanonicalHeaderKey(key)] = append([]string(nil), values...)
		}
	}
	req := api.withObjectLockDefaultConditions(r, bucket)
	successRedirect := formValues.Get("success_action_redirect")
	successStatus := formValues.Get("success_action_status")
	var redirectURL *url.URL
	if successRedirect != "" {
		redirectURL, err = url.Parse(successRedirect)
		if err != nil || !validPostRedirectURL(redirectURL) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
			return nil, false
		}
	}
	success = true
	return &postPolicyState{
		request: req, form: form, fileBody: fileBody, fileSize: fileSize,
		formValues: formValues, bucket: bucket, object: object,
		redirectURL: redirectURL, successStatus: successStatus,
	}, true
}

func (api *Handler) authorizePostPolicyRequest(ctx context.Context, w http.ResponseWriter, state *postPolicyState) bool {
	r := state.request
	formValues := state.formValues
	bucket, object := state.bucket, state.object
	cred, errCode := api.doesPolicySignatureMatch(formValues)
	if errCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(errCode), r.URL)
		return false
	}
	var claims map[string]interface{}
	var err error
	token := formValues.Get(xhttp.AmzSecurityToken)
	if token != "" && cred.AccessKey == "" {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNoAccessKey), r.URL)
		return false
	}
	if cred.IsServiceAccount() && token == "" {
		token = cred.SessionToken
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(cred.SessionToken)) != 1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidToken), r.URL)
		return false
	}
	claims, err = api.getClaimsFromToken(token)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	if !api.IAM.IsAllowed(authz.Args{
		AccountName: cred.AccessKey, Action: iampolicy.PutObjectAction,
		ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims),
		BucketName:      bucket, ObjectName: object,
		IsOwner: api.ActiveCred.AccessKey == cred.AccessKey, Claims: claims,
	}) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
		return false
	}
	owner := api.ActiveCred.AccessKey == cred.AccessKey
	policyBytes, err := base64.StdEncoding.DecodeString(formValues.Get("Policy"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMalformedPOSTRequest), r.URL)
		return false
	}
	lengthRange := contentLengthRange{}
	if len(policyBytes) > 0 {
		postPolicyForm, err := api.parsePostPolicyForm(bytes.NewReader(policyBytes))
		if err != nil {
			errAPI := api.errorCodes().ToAPIErr(ErrPostPolicyConditionInvalidFormat)
			errAPI.Description = fmt.Sprintf("%s '(%s)'", errAPI.Description, err)
			api.writeErrorResponse(ctx, w, errAPI, r.URL)
			return false
		}
		if err = api.checkPostPolicy(formValues, postPolicyForm); err != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErrWithErr(ErrAccessDenied, err), r.URL)
			return false
		}
		lengthRange = postPolicyForm.Conditions.ContentLengthRange
	}
	if sizeErr := api.validatePostObjectSize(state.fileSize, lengthRange); sizeErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(sizeErr), r.URL)
		return false
	}
	if err := api.enforceBucketQuota(ctx, bucket, state.fileSize); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	metadata := make(map[string]string)
	err = api.extractMetadataFromMime(ctx, textproto.MIMEHeader(formValues), metadata)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	if containsReplicaReplicationStatus(r.Header.Get(xhttp.AmzBucketReplicationStatus)) ||
		containsReplicaReplicationStatus(replicationStatusFromMetadata(metadata)) {
		if !api.IAM.IsAllowed(authz.Args{
			AccountName: cred.AccessKey, Groups: cred.Groups, Action: iampolicy.ReplicateObjectAction,
			ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims),
			BucketName:      bucket, ObjectName: object, IsOwner: owner, Claims: claims,
		}) {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
			return false
		}
	}
	state.cred = cred
	state.claims = claims
	state.owner = owner
	state.metadata = metadata
	return true
}

func (api *Handler) resolvePostPolicyObjectLock(ctx context.Context, w http.ResponseWriter, state *postPolicyState, objectAPI types.ObjectLayer) bool {
	r := state.request
	bucket, object := state.bucket, state.object
	cred, claims, owner := state.cred, state.claims, state.owner
	retentionPermErr, holdPermErr := ErrNone, ErrNone
	now, nowErr := objectlock.UTCNowNTP()
	if nowErr != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
		return false
	}
	if objectlock.IsObjectLockRetentionRequested(r.Header) {
		request, parseErr := objectlock.ParseObjectLockRequestHeadersAt(r.Header, now)
		if parseErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, parseErr), r.URL)
			return false
		}
		if _, transErr := objectlock.TransitionRetention(map[string]string{}, &request, now); transErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, transErr), r.URL)
			return false
		}
		retDate := request.RetainUntilDate.Time
		days := 0
		if !retDate.IsZero() {
			days = int(math.Ceil(math.Abs(retDate.Sub(now).Hours()) / 24))
		}
		retentionPermErr = api.isPutRetentionAllowed(bucket, object, days, retDate, request.Mode, "", false, r, cred, owner, claims)
	} else if !objectlock.IsObjectLockLegalHoldRequested(r.Header) {
		if retentionCfg, cfgErr := api.Bucket.ObjectLock.Get(bucket); cfgErr == nil && retentionCfg.LockEnabled && (retentionCfg.EventHold != nil || retentionCfg.Validity > 0) {
			retMode := retentionCfg.Mode
			retDate := time.Time{}
			if retentionCfg.EventHold != nil {
				if days, totalErr := retentionCfg.EventHold.TotalDays(); totalErr == nil {
					retDate = now.Add(time.Duration(days) * 24 * time.Hour)
				}
				if retentionCfg.Validity > 0 {
					fixedDate := now.Add(retentionCfg.Validity)
					if fixedDate.After(retDate) {
						retDate = fixedDate
					}
				}
			} else {
				retDate = now.Add(retentionCfg.Validity)
			}
			days := 0
			if !retDate.IsZero() {
				days = int(math.Ceil(math.Abs(retDate.Sub(now).Hours()) / 24))
			}
			retentionPermErr = api.isPutRetentionAllowed(bucket, object, days, retDate, retMode, "", false, r, cred, owner, claims)
		}
	}
	if objectlock.IsObjectLockLegalHoldRequested(r.Header) && !api.IAM.IsAllowed(authz.Args{
		AccountName: cred.AccessKey, Groups: cred.Groups, Action: iampolicy.PutObjectLegalHoldAction,
		ConditionValues: api.getConditionValues(r, "", cred.AccessKey, claims), BucketName: bucket,
		ObjectName: object, IsOwner: owner, Claims: claims,
	}) {
		holdPermErr = ErrAccessDenied
	}
	lockResult, lockErr := api.resolvePutObjectLock(ctx, r, bucket, object, objectAPI.GetObjectInfo, retentionPermErr, holdPermErr, false)
	if lockErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(lockErr), r.URL)
		return false
	}
	applyLockResultMetadata(state.metadata, lockResult)
	return true
}

func validPostRedirectURL(redirectURL *url.URL) bool {
	if redirectURL == nil || redirectURL.Host == "" {
		return false
	}
	if redirectURL.Scheme != "http" && redirectURL.Scheme != "https" {
		return false
	}
	// Reject backslashes so a browser cannot reinterpret the destination as a
	// network-path redirect.
	return !strings.Contains(redirectURL.Path, "\\")
}

func (api *Handler) buildPostPolicyWrite(ctx context.Context, w http.ResponseWriter, state *postPolicyState, objectAPI types.ObjectLayer) bool {
	r := state.request
	bucket, object := state.bucket, state.object
	checksumRequest := postObjectChecksumRequest(r, state.formValues)
	checksumStream, checksumReader, checksumErr := newObjectChecksumStream(checksumRequest, state.fileBody)
	if checksumErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(checksumErr), r.URL)
		return false
	}
	hashReader, err := hash.NewReader(checksumReader, state.fileSize, "", "", state.fileSize)
	if err != nil {
		api.Logger.LogIf(ctx, err)
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return false
	}
	pReader := types.NewPutObjReader(hashReader)
	pReader.FinalizeMetadata = checksumStream.finalizeMetadata
	api.applyBucketDefaultSSE(bucket, r.Header)
	opts, err := api.putOpts(ctx, r, bucket, object, state.metadata)
	if err != nil {
		api.writeErrorResponseHeadersOnly(w, api.toAPIError(ctx, err))
		return false
	}
	state.opts = opts
	if overwriteErr := api.enforceObjectOverwriteProtection(ctx, r, bucket, object, &state.opts, objectAPI.GetObjectInfo); overwriteErr != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(overwriteErr), r.URL)
		return false
	}
	if objectAPI.IsEncryptionSupported() {
		if _, ok := crypto.IsRequested(state.formValues); ok && !types.HasSuffix(object, types.SlashSeparator) {
			if crypto.SSECopy.IsRequested(r.Header) {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, crypto.ErrInvalidEncryptionParameters), r.URL)
				return false
			}
			var reader io.Reader
			var key []byte
			if crypto.SSEC.IsRequested(state.formValues) {
				key, err = api.ParseSSECustomerHeader(state.formValues)
				if err != nil {
					api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
					return false
				}
			}
			var objectEncryptionKey crypto.ObjectKey
			reader, objectEncryptionKey, err = api.newEncryptReader(hashReader, key, bucket, object, state.metadata, crypto.S3.IsRequested(state.formValues))
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
			info := types.ObjectInfo{Size: state.fileSize}
			hashReader, err = hash.NewReader(reader, crypto.EncryptedSize(info), "", "", state.fileSize)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
			pReader, err = crypto.WithEncryption(pReader, hashReader, &objectEncryptionKey)
			if err != nil {
				api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
				return false
			}
		}
	}
	state.checksumStream = checksumStream
	state.pReader = pReader
	return true
}

func (api *Handler) commitPostPolicy(ctx context.Context, w http.ResponseWriter, state *postPolicyState, objectAPI types.ObjectLayer) {
	r := state.request
	bucket, object := state.bucket, state.object
	objInfo, err := objectAPI.PutObject(ctx, bucket, object, state.pReader, state.opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	formattedETag, formatErr := formatResponseETag(objInfo.ETag)
	if formatErr != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInternalError), r.URL)
		return
	}
	w.Header()[xhttp.ETag] = []string{formattedETag}
	if objInfo.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}
	state.checksumStream.setResponseHeaders(w)
	w.Header().Set(xhttp.Location, api.getObjectLocation(r, api.Config.DomainNames, bucket, object))
	defer api.sendEvent(notifypkg.EventArgs{
		EventName: event.ObjectCreatedPost, BucketName: objInfo.Bucket, Object: objInfo,
		ReqParams: api.extractReqParams(r), RespElements: api.extractRespElements(w),
		UserAgent: r.UserAgent(), Host: handlers.GetSourceIP(r),
	})
	if state.redirectURL != nil {
		rawQuery, queryErr := api.getRedirectPostRawQuery(objInfo)
		if queryErr != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInternalError), r.URL)
			return
		}
		state.redirectURL.RawQuery = rawQuery
		api.writeRedirectSeeOther(w, state.redirectURL.String())
		return
	}
	switch state.successStatus {
	case "201":
		resp := api.encodeResponse(PostResponse{
			Bucket: objInfo.Bucket, Key: objInfo.Name, ETag: formattedETag,
			Location: w.Header().Get(xhttp.Location),
		})
		api.writeResponse(w, http.StatusCreated, resp, MimeXML)
	case "200":
		api.writeSuccessResponseHeadersOnly(w)
	default:
		api.writeSuccessNoContent(w)
	}
}
