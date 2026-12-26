/*
 * MinIO Cloud Storage, (C) 2015-2018 MinIO, Inc.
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
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/openstor/openstor/internal/logger"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/etag"
	"github.com/openstor/openstor/pkg/hash"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

// Verify if request has JWT.
func (s3 *Handler) isRequestJWT(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get(xhttp.Authorization), jwtAlgorithm)
}

// Verify if request has AWS Signature Version '4'.
func (s3 *Handler) isRequestSignatureV4(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get(xhttp.Authorization), signV4Algorithm)
}

// Verify if request has AWS PreSign Version '4'.
func (s3 *Handler) isRequestPresignedSignatureV4(r *http.Request) bool {
	_, ok := r.URL.Query()[xhttp.AmzCredential]
	return ok
}

// isRequestAnonymousUnsignedStreaming identifies the only streaming request
// that may use bucket-policy authorization without a seed signature. Query
// credentials are not an anonymous or streaming-header authentication source.
func (s3 *Handler) isRequestAnonymousUnsignedStreaming(r *http.Request) bool {
	if r.Method != http.MethodPut || r.Header.Get(xhttp.AmzContentSha256) != unsignedPayloadTrailer {
		return false
	}
	if _, ok := r.Header[xhttp.Authorization]; ok {
		return false
	}
	return !s3.isRequestPresignedSignatureV4(r)
}

// validateStreamingRequestAuthentication rejects presign query credentials on
// streaming requests. Streaming authentication uses either an Authorization
// header or the exact anonymous unsigned-trailer shape, never both.
func (s3 *Handler) validateStreamingRequestAuthentication(r *http.Request) APIErrorCode {
	if s3.isRequestSignStreamingV4(r) && s3.isRequestPresignedSignatureV4(r) {
		return ErrInvalidRequest
	}
	return ErrNone
}

// Verify if request has AWS Post policy Signature Version '4'.
//
// SECURITY (CVE-2023-28434): use a strict media-type comparison via
// mime.ParseMediaType instead of a loose strings.Contains. A substring match
// accepts content types such as "multipart/form-data-evil" or values where the
// token appears anywhere, which can cause the post-policy auth classification
// to disagree with the request router and allow bypassing reserved/meta bucket
// protection. Both the router matcher and this predicate must accept exactly
// the "multipart/form-data" media type. Matches upstream fix minio/minio#16849.
func (s3 *Handler) isRequestPostPolicySignatureV4(r *http.Request) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(xhttp.ContentType))
	if err != nil {
		return false
	}
	return mediaType == "multipart/form-data" && r.Method == http.MethodPost
}

// Verify if the request has AWS Streaming Signature Version '4'. This is only valid for 'PUT' operation.
func (s3 *Handler) isRequestSignStreamingV4(r *http.Request) bool {
	if r.Method != http.MethodPut {
		return false
	}
	switch r.Header.Get(xhttp.AmzContentSha256) {
	case streamingContentSHA256, streamingContentSHA256Trailer, unsignedPayloadTrailer:
		return true
	default:
		return false
	}
}

// Authorization type.
type authType int

// List of all supported auth types.
const (
	authTypeUnknown authType = iota
	authTypeAnonymous
	authTypePresigned
	authTypePostPolicy
	authTypeStreamingSigned
	authTypeSigned
	authTypeJWT
	authTypeSTS
)

// Get request authentication type.
func (s3 *Handler) getRequestAuthType(r *http.Request) authType {
	if s3.isRequestSignStreamingV4(r) {
		return authTypeStreamingSigned
	} else if s3.isRequestSignatureV4(r) {
		return authTypeSigned
	} else if s3.isRequestPresignedSignatureV4(r) {
		return authTypePresigned
	} else if s3.isRequestJWT(r) {
		return authTypeJWT
	} else if s3.isRequestPostPolicySignatureV4(r) {
		return authTypePostPolicy
	} else if _, ok := r.URL.Query()[xhttp.Action]; ok {
		return authTypeSTS
	} else if _, ok := r.Header[xhttp.Authorization]; !ok {
		return authTypeAnonymous
	}
	return authTypeUnknown
}

func (s3 *Handler) validateAdminSignature(ctx context.Context, r *http.Request, region string) (auth.Credentials, map[string]interface{}, bool, APIErrorCode) {
	var cred auth.Credentials
	var owner bool
	s3Err := ErrAccessDenied
	if _, ok := r.Header[xhttp.AmzContentSha256]; ok &&
		s3.getRequestAuthType(r) == authTypeSigned && !s3.skipContentSha256Cksum(r) {
		// We only support admin credentials to access admin APIs.
		cred, owner, s3Err = s3.getReqAccessKeyV4(r, region, serviceS3)
		if s3Err != ErrNone {
			return cred, nil, owner, s3Err
		}

		// we only support V4 (no presign) with auth body
		s3Err = s3.isReqAuthenticated(ctx, r, region, serviceS3)
	}
	if s3Err != ErrNone {
		reqInfo := (&logger.ReqInfo{}).AppendTags("method", r.Method).AppendTags("path", r.URL.Path)
		ctx := logger.SetReqInfo(ctx, reqInfo)
		s3.Logger.LogIf(ctx, errors.New(s3.getAPIError(s3Err).Description), logger.Application)
		return cred, nil, owner, s3Err
	}

	claims, s3Err := s3.checkClaimsFromToken(r, cred)
	if s3Err != ErrNone {
		return cred, nil, owner, s3Err
	}

	return cred, claims, owner, ErrNone
}

// checkAdminRequestAuth checks for authentication and authorization for the incoming
// request. It only accepts V2 and V4 requests. Presigned, JWT and anonymous requests
// are automatically rejected.
func (s3 *Handler) checkAdminRequestAuth(ctx context.Context, r *http.Request, action iampolicy.AdminAction, region string) (auth.Credentials, APIErrorCode) {
	cred, claims, owner, s3Err := s3.validateAdminSignature(ctx, r, region)
	if s3Err != ErrNone {
		return cred, s3Err
	}
	if s3.IAM.IsAllowed(iampolicy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          iampolicy.Action(action),
		ConditionValues: s3.getConditionValues(r, "", cred.AccessKey, claims),
		IsOwner:         owner,
		Claims:          claims,
	}) {
		// Request is allowed return the appropriate access key.
		return cred, ErrNone
	}

	return cred, ErrAccessDenied
}

// Fetch the security token set by the client.
func (s3 *Handler) getSessionToken(r *http.Request) (token string) {
	token = r.Header.Get(xhttp.AmzSecurityToken)
	if token != "" {
		return token
	}
	return r.URL.Query().Get(xhttp.AmzSecurityToken)
}

// Fetch claims in the security token returned by the client, doesn't return
// errors - upon errors the returned claims map will be empty.
func (s3 *Handler) mustGetClaimsFromToken(r *http.Request) map[string]interface{} {
	claims, _ := s3.getClaimsFromToken(s3.getSessionToken(r))
	return claims
}

// Fetch claims in the security token returned by the client.
func (s3 *Handler) getClaimsFromToken(token string) (map[string]interface{}, error) {
	if token == "" {
		return map[string]interface{}{}, nil
	}
	if s3.IAM == nil {
		return nil, errAuthentication
	}
	return s3.IAM.ClaimsFromToken(token)
}

// Fetch claims in the security token returned by the client and validate the token.
func (s3 *Handler) checkClaimsFromToken(r *http.Request, cred auth.Credentials) (map[string]interface{}, APIErrorCode) {
	token := s3.getSessionToken(r)
	if token != "" && cred.AccessKey == "" {
		return nil, ErrNoAccessKey
	}
	if cred.IsServiceAccount() && token == "" {
		token = cred.SessionToken
	}
	if subtle.ConstantTimeCompare([]byte(token), []byte(cred.SessionToken)) != 1 {
		return nil, ErrInvalidToken
	}
	claims, err := s3.getClaimsFromToken(token)
	if err != nil {
		return nil, s3.toAPIErrorCode(r.Context(), err)
	}
	return claims, ErrNone
}

// Check request auth type verifies the incoming http request
//   - validates the request signature
//   - validates the policy action if anonymous tests bucket policies if any,
//     for authenticated requests validates IAM policies.
//
// returns APIErrorCode if any to be replied to the client.
func (s3 *Handler) checkRequestAuthType(ctx context.Context, r *http.Request, action policy.Action, bucketName, objectName string) (s3Err APIErrorCode) {
	_, _, s3Err = s3.checkRequestAuthTypeCredential(ctx, r, action, bucketName, objectName)
	return s3Err
}

// Check request auth type verifies the incoming http request
//   - validates the request signature
//   - validates the policy action if anonymous tests bucket policies if any,
//     for authenticated requests validates IAM policies.
//
// returns APIErrorCode if any to be replied to the client.
// Additionally returns the accessKey used in the request, and if this request is by an admin.
func (s3 *Handler) checkRequestAuthTypeCredential(ctx context.Context, r *http.Request, action policy.Action, bucketName, objectName string) (cred auth.Credentials, owner bool, s3Err APIErrorCode) {
	// GET/HEAD with an explicit version reference use the distinct history
	// action. Never fall back to current-object authorization, including null.
	if action == policy.GetObjectAction && (r.Method == http.MethodGet || r.Method == http.MethodHead) && s3.objectReadVersionSelected(r) {
		action = policy.GetObjectVersionAction
	}
	deleteVersionID := s3.getObjectVersionID(r)
	if item, ok := r.Context().Value(deleteObjectConditionsContextKey{}).(deleteObjectConditions); ok {
		deleteVersionID = item.versionID
	}
	if action == policy.DeleteObjectAction && deleteVersionID != "" {
		action = policy.DeleteObjectVersionAction
	}
	switch s3.getRequestAuthType(r) {
	case authTypeUnknown, authTypeStreamingSigned:
		return cred, owner, ErrSignatureVersionNotSupported
	case authTypeSigned, authTypePresigned:
		region := s3.Config.ServerRegion
		switch action {
		case policy.GetBucketLocationAction, policy.ListAllMyBucketsAction:
			region = ""
		}
		if s3Err = s3.reqSignatureV4Verify(r, region, serviceS3); s3Err != ErrNone {
			return cred, owner, s3Err
		}
		cred, owner, s3Err = s3.getReqAccessKeyV4(r, region, serviceS3)
	}
	if s3Err != ErrNone {
		return cred, owner, s3Err
	}

	var claims map[string]interface{}
	claims, s3Err = s3.checkClaimsFromToken(r, cred)
	if s3Err != ErrNone {
		return cred, owner, s3Err
	}
	if authType := s3.getRequestAuthType(r); authType == authTypeSigned || authType == authTypePresigned {
		if s3Err = s3.installRequestIntegrityReader(ctx, r); s3Err != ErrNone {
			return cred, owner, s3Err
		}
	}

	// LocationConstraint is valid only for CreateBucketAction.
	var locationConstraint string
	if action == policy.CreateBucketAction {
		// To extract region from XML in request body, get copy of request body.
		payload, err := io.ReadAll(io.LimitReader(r.Body, maxLocationConstraintSize))
		if err != nil {
			s3.Logger.LogIf(ctx, err, logger.Application)
			return cred, owner, ErrMalformedXML
		}

		// Populate payload to extract location constraint.
		r.Body = io.NopCloser(bytes.NewReader(payload))

		var s3Error APIErrorCode
		locationConstraint, s3Error = s3.parseLocationConstraint(r)
		if s3Error != ErrNone {
			return cred, owner, s3Error
		}

		// Populate payload again to handle it in HTTP handler.
		r.Body = io.NopCloser(bytes.NewReader(payload))
	}
	if cred.AccessKey != "" {
		logger.GetReqInfo(ctx).AccessKey = cred.AccessKey
	}

	if action != policy.ListAllMyBucketsAction && cred.AccessKey == "" {
		// Anonymous checks are not meant for ListBuckets action
		if s3.Bucket.Policy.IsAllowed(policy.Args{
			AccountName:     cred.AccessKey,
			Action:          action,
			BucketName:      bucketName,
			ConditionValues: s3.getConditionValues(r, locationConstraint, "", nil),
			IsOwner:         false,
			ObjectName:      objectName,
		}) {
			// Request is allowed return the appropriate access key.
			return cred, owner, ErrNone
		}

		return cred, owner, ErrAccessDenied
	}

	if s3.IAM.IsAllowed(iampolicy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          iampolicy.Action(action),
		BucketName:      bucketName,
		ConditionValues: s3.getConditionValues(r, "", cred.AccessKey, claims),
		ObjectName:      objectName,
		IsOwner:         owner,
		Claims:          claims,
	}) {
		// Request is allowed return the appropriate access key.
		return cred, owner, ErrNone
	}

	return cred, owner, ErrAccessDenied
}

// checkCopySourceAuthType authorizes exactly the version the copy handler will
// read. CopyObject and UploadPartCopy are PUT requests, so their source action
// cannot be inferred from the destination URL or the GET/HEAD request method.
func (s3 *Handler) checkCopySourceAuthType(ctx context.Context, r *http.Request, bucket, object, versionID, objectTags string) APIErrorCode {
	action := policy.Action(policy.GetObjectAction)
	if versionID != "" {
		action = policy.GetObjectVersionAction
	}
	return s3.checkRequestAuthType(ctx, s3.withCopySourceVersionID(s3.withObjectTags(r, objectTags), versionID), action, bucket, object)
}

// checkObjectReadActionsAuthType evaluates stored tags only after storage
// selected the object/version. A caller with ListBucket permission receives
// the same missing-key result whether it authenticated through IAM or a
// bucket policy; other lookup and policy failures remain hidden.
func (s3 *Handler) checkObjectReadActionsAuthType(ctx context.Context, r *http.Request, bucket, object, objectTags string, lookupErr error, currentExtraAction, versionExtraAction policy.Action) APIErrorCode {
	policyRequest := s3.withObjectTags(r, objectTags)
	readResult := s3.checkRequestAuthType(ctx, policyRequest, policy.GetObjectAction, bucket, object)
	extraResult := ErrNone
	if currentExtraAction != "" {
		extraAction := currentExtraAction
		if s3.objectReadVersionSelected(r) && versionExtraAction != "" {
			extraAction = versionExtraAction
		}
		extraResult = s3.checkRequestAuthType(ctx, policyRequest, extraAction, bucket, object)
	}
	for _, result := range []APIErrorCode{readResult, extraResult} {
		if result != ErrNone && result != ErrAccessDenied {
			return result
		}
	}
	if lookupErr != nil && s3.toAPIError(ctx, lookupErr).Code == "NoSuchKey" {
		if s3.checkRequestAuthType(ctx, r, policy.ListBucketAction, bucket, "") == ErrNone {
			return ErrNoSuchKey
		}
		return ErrAccessDenied
	}
	if readResult != ErrNone {
		return readResult
	}
	return extraResult
}

func (s3 *Handler) checkObjectReadAuthType(ctx context.Context, r *http.Request, bucket, object, objectTags string, lookupErr error) APIErrorCode {
	return s3.checkObjectReadActionsAuthType(ctx, r, bucket, object, objectTags, lookupErr, "", "")
}

// checkObjectAttributesAuthType requires both the object read action and the
// corresponding attributes action. An explicit version, including null,
// upgrades both actions and never falls back to current-object permission.
func (s3 *Handler) checkObjectAttributesAuthType(ctx context.Context, r *http.Request, bucket, object, objectTags string, lookupErr error) APIErrorCode {
	return s3.checkObjectReadActionsAuthType(ctx, r, bucket, object, objectTags, lookupErr,
		policy.GetObjectAttributesAction, policy.GetObjectVersionAttributesAction)
}

// checkGetPartAuthType authorizes the exact upload version resolved by the
// handler. Every in-progress read also needs GetIncompleteUpload; completed
// reads do not acquire that permission implicitly.
func (s3 *Handler) checkGetPartAuthType(ctx context.Context, r *http.Request, bucket, object, resolvedVersionID string, versionedUpload, inProgress bool, objectTags string, lookupErr error) APIErrorCode {
	policyRequest := s3.withGetPartVersion(r, resolvedVersionID, versionedUpload)
	var incompleteAction policy.Action
	if inProgress {
		incompleteAction = policy.GetIncompleteUploadAction
	}
	return s3.checkObjectReadActionsAuthType(ctx, policyRequest, bucket, object, objectTags, lookupErr, incompleteAction, incompleteAction)
}

// checkUnknownGetPartAuthType authorizes an unknown upload without assuming
// its versioned or in-progress state. Callers must be allowed across every
// possible upload state before receiving NoSuchUpload.
func (s3 *Handler) checkUnknownGetPartAuthType(ctx context.Context, r *http.Request, bucket, object string) APIErrorCode {
	request := r.WithContext(context.WithValue(r.Context(), getPartVersionContextKey{}, getPartVersion{}))
	actions := []policy.Action{policy.GetObjectAction, policy.GetObjectVersionAction, policy.GetIncompleteUploadAction}
	denied := false
	for _, action := range actions {
		result := s3.checkRequestAuthType(ctx, request, action, bucket, object)
		if result == ErrNone {
			continue
		}
		if result != ErrAccessDenied {
			return result
		}
		denied = true
	}
	if denied {
		return ErrAccessDenied
	}
	return ErrNone
}

// checkDeleteObjectItemAuthType authorizes one DeleteObjects entry using only
// that entry's version and ETag. Strong validators require read and delete
// permission; wildcard existence checks require only delete permission.
func (s3 *Handler) checkDeleteObjectItemAuthType(ctx context.Context, r *http.Request, bucket, object, versionID, ifMatch, objectTags string) APIErrorCode {
	if ifMatch != "" && versionID != "" {
		return ErrInvalidRequest
	}
	policyRequest := withDeleteObjectConditions(s3.withObjectTags(r, objectTags), versionID, ifMatch)
	if ifMatch != "" {
		condition, code := s3.parseObjectIfMatch([]string{ifMatch})
		if code != ErrNone {
			return code
		}
		if !condition.Any {
			if code = s3.checkRequestAuthType(ctx, policyRequest, policy.GetObjectAction, bucket, object); code != ErrNone {
				return code
			}
		}
	}
	return s3.checkRequestAuthType(ctx, policyRequest, policy.DeleteObjectAction, bucket, object)
}

func (s3 *Handler) reqSignatureV4Verify(r *http.Request, region string, stype serviceType) (s3Error APIErrorCode) {
	sha256sum := s3.getContentSha256Cksum(r, stype)
	switch {
	case s3.isRequestSignatureV4(r):
		return s3.doesSignatureMatch(sha256sum, r, region, stype)
	case s3.isRequestPresignedSignatureV4(r):
		return s3.doesPresignedSignatureMatch(sha256sum, r, region, stype)
	default:
		return ErrAccessDenied
	}
}

// Verify if request has valid AWS Signature Version '4'.
func (s3 *Handler) isReqAuthenticated(ctx context.Context, r *http.Request, region string, stype serviceType) (s3Error APIErrorCode) {
	if errCode := s3.reqSignatureV4Verify(r, region, stype); errCode != ErrNone {
		return errCode
	}
	return s3.installRequestIntegrityReader(ctx, r)
}

// installRequestIntegrityReader installs payload verification after request
// authentication. Session credentials and claims can therefore be rejected
// before malformed integrity input or XML determines the response.
func (s3 *Handler) installRequestIntegrityReader(ctx context.Context, r *http.Request) (s3Error APIErrorCode) {
	clientETag, err := etag.FromContentMD5(r.Header)
	if err != nil {
		return ErrInvalidDigest
	}

	// Extract either 'X-Amz-Content-Sha256' header or 'X-Amz-Content-Sha256' query parameter (if V4 presigned)
	// Do not verify 'X-Amz-Content-Sha256' if skipSHA256.
	var contentSHA256 []byte
	if skipSHA256 := s3.skipContentSha256Cksum(r); !skipSHA256 && s3.isRequestPresignedSignatureV4(r) {
		if sha256Sum, ok := r.URL.Query()[xhttp.AmzContentSha256]; ok && len(sha256Sum) > 0 {
			contentSHA256, err = hex.DecodeString(sha256Sum[0])
			if err != nil {
				return ErrContentSHA256Mismatch
			}
		}
	} else if _, ok := r.Header[xhttp.AmzContentSha256]; !skipSHA256 && ok {
		contentSHA256, err = hex.DecodeString(r.Header.Get(xhttp.AmzContentSha256))
		if err != nil || len(contentSHA256) == 0 {
			return ErrContentSHA256Mismatch
		}
	}

	// Verify 'Content-Md5' and/or 'X-Amz-Content-Sha256' if present.
	// The verification happens implicit during reading.
	reader, err := hash.NewReader(r.Body, -1, clientETag.String(), hex.EncodeToString(contentSHA256), -1)
	if err != nil {
		return s3.toAPIErrorCode(ctx, err)
	}
	r.Body = reader
	return ErrNone
}

// List of all support S3 auth types.
var supportedS3AuthTypes = map[authType]struct{}{
	authTypeAnonymous:       {},
	authTypePresigned:       {},
	authTypeSigned:          {},
	authTypePostPolicy:      {},
	authTypeStreamingSigned: {},
}

// Validate if the authType is valid and supported.
func (s3 *Handler) isSupportedS3AuthType(aType authType) bool {
	_, ok := supportedS3AuthTypes[aType]
	return ok
}

// setAuthHandler to validate authorization header for the incoming request.
//
//nolint:unused
func (s3 *Handler) setAuthHandler(h http.Handler) http.Handler {
	// handler for validating incoming authorization headers.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		aType := s3.getRequestAuthType(r)
		if s3.isSupportedS3AuthType(aType) {
			// Let top level caller validate for anonymous and known signed requests.
			h.ServeHTTP(w, r)
			return
		} else if aType == authTypeJWT {
			// Validate Authorization header if its valid for JWT request.
			if _, _, authErr := s3.authenticateBearerRequest(r); authErr != nil {
				w.WriteHeader(http.StatusUnauthorized)
				w.Write([]byte(authErr.Error()))
				return
			}
			h.ServeHTTP(w, r)
			return
		} else if aType == authTypeSTS {
			h.ServeHTTP(w, r)
			return
		}
		s3.writeErrorResponse(r.Context(), w, s3.errorCodes().ToAPIErr(ErrSignatureVersionNotSupported), r.URL)
		atomic.AddUint64(&s3.HTTPStats.rejectedRequestsAuth, 1)
	})
}

func (s3 *Handler) validateSignature(atype authType, r *http.Request) (auth.Credentials, bool, map[string]interface{}, APIErrorCode) {
	var cred auth.Credentials
	var owner bool
	var s3Err APIErrorCode
	switch atype {
	case authTypeUnknown, authTypeStreamingSigned:
		return cred, owner, nil, ErrSignatureVersionNotSupported
	case authTypePresigned, authTypeSigned:
		region := s3.Config.ServerRegion
		if s3Err = s3.reqSignatureV4Verify(r, region, serviceS3); s3Err != ErrNone {
			return cred, owner, nil, s3Err
		}
		cred, owner, s3Err = s3.getReqAccessKeyV4(r, region, serviceS3)
	}
	if s3Err != ErrNone {
		return cred, owner, nil, s3Err
	}

	claims, s3Err := s3.checkClaimsFromToken(r, cred)
	if s3Err != ErrNone {
		return cred, owner, nil, s3Err
	}
	if atype == authTypePresigned || atype == authTypeSigned {
		if s3Err = s3.installRequestIntegrityReader(s3.Context, r); s3Err != ErrNone {
			return cred, owner, nil, s3Err
		}
	}

	return cred, owner, claims, ErrNone
}

func (s3 *Handler) isPutRetentionAllowed(bucketName, objectName string, retDays int, retDate time.Time, retMode, existingMode objectlock.RetMode, byPassSet bool, r *http.Request, cred auth.Credentials, owner bool, claims map[string]interface{}) (s3Err APIErrorCode) {
	if code := eventHoldAuthorizationError(r.Header); code != ErrNone {
		return code
	}
	bypassRequired := byPassSet && existingMode == objectlock.RetGovernance
	var retSet bool
	if cred.AccessKey == "" {
		conditions := s3.getConditionValues(r, "", "", nil)
		conditions["object-lock-mode"] = []string{string(retMode)}
		conditions["object-lock-retain-until-date"] = []string{retDate.Format(time.RFC3339)}
		if retDays > 0 {
			conditions["object-lock-remaining-retention-days"] = []string{strconv.Itoa(retDays)}
		}
		bypassAllowed := false
		if bypassRequired {
			bypassAllowed = s3.Bucket.Policy.IsAllowed(policy.Args{
				AccountName:     cred.AccessKey,
				Groups:          cred.Groups,
				Action:          policy.BypassGovernanceRetentionAction,
				BucketName:      bucketName,
				ConditionValues: conditions,
				IsOwner:         false,
				ObjectName:      objectName,
			})
		}
		if s3.Bucket.Policy.IsAllowed(policy.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          policy.PutObjectRetentionAction,
			BucketName:      bucketName,
			ConditionValues: conditions,
			IsOwner:         false,
			ObjectName:      objectName,
		}) {
			retSet = true
		}
		if retSet && (!bypassRequired || bypassAllowed) {
			return ErrNone
		}
		return ErrAccessDenied
	}

	conditions := s3.getConditionValues(r, "", cred.AccessKey, claims)
	conditions["object-lock-mode"] = []string{string(retMode)}
	conditions["object-lock-retain-until-date"] = []string{retDate.Format(time.RFC3339)}
	if retDays > 0 {
		conditions["object-lock-remaining-retention-days"] = []string{strconv.Itoa(retDays)}
	}
	bypassAllowed := false
	if bypassRequired {
		bypassAllowed = s3.IAM.IsAllowed(iampolicy.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          iampolicy.BypassGovernanceRetentionAction,
			BucketName:      bucketName,
			ObjectName:      objectName,
			ConditionValues: conditions,
			IsOwner:         owner,
			Claims:          claims,
		})
	}
	if s3.IAM.IsAllowed(iampolicy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          iampolicy.PutObjectRetentionAction,
		BucketName:      bucketName,
		ConditionValues: conditions,
		ObjectName:      objectName,
		IsOwner:         owner,
		Claims:          claims,
	}) {
		retSet = true
	}
	if retSet && (!bypassRequired || bypassAllowed) {
		return ErrNone
	}
	return ErrAccessDenied
}

// isPutActionAllowed - check if PUT operation is allowed on the resource, this
// call verifies bucket policies and IAM policies, supports multi user
// checks etc.
func (s3 *Handler) isPutActionAllowed(ctx context.Context, atype authType, bucketName, objectName string, r *http.Request, action iampolicy.Action) (s3Err APIErrorCode) {
	if atype == authTypeStreamingSigned {
		if errCode := s3.validateStreamingRequestAuthentication(r); errCode != ErrNone {
			return errCode
		}
	}

	var cred auth.Credentials
	var owner bool
	switch atype {
	case authTypeUnknown:
		return ErrSignatureVersionNotSupported
	case authTypeStreamingSigned, authTypePresigned, authTypeSigned:
		if atype != authTypeStreamingSigned || !s3.isRequestAnonymousUnsignedStreaming(r) {
			region := s3.Config.ServerRegion
			cred, owner, s3Err = s3.getReqAccessKeyV4(r, region, serviceS3)
		}
	}
	if s3Err != ErrNone {
		return s3Err
	}

	claims, s3Err := s3.checkClaimsFromToken(r, cred)
	if s3Err != ErrNone {
		return s3Err
	}

	if cred.AccessKey != "" {
		logger.GetReqInfo(ctx).AccessKey = cred.AccessKey
	}

	if code := eventHoldAuthorizationError(r.Header); code != ErrNone {
		return code
	}

	// Retention permission is optional only when the request neither sets
	// retention nor inherits a bucket default. Event-hold-only requests still
	// require retention authorization even though they have no fixed mode/date.
	if action == iampolicy.PutObjectRetentionAction &&
		r.Header.Get(xhttp.AmzObjectLockMode) == "" &&
		r.Header.Get(xhttp.AmzObjectLockRetainUntilDate) == "" {
		eventHoldRequested := false
		for key := range r.Header {
			if strings.EqualFold(key, "X-Amz-Object-Lock-Event-Hold") ||
				strings.EqualFold(key, "X-Amz-Object-Lock-Event-Hold-Duration-Days") ||
				strings.EqualFold(key, "X-Amz-Object-Lock-Event-Hold-Duration-Years") {
				eventHoldRequested = true
				break
			}
		}
		if !eventHoldRequested {
			if r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() {
				// With no source retention or event hold, a replica needs
				// ReplicateObject rather than PutObjectRetention because the
				// destination default is not inherited.
				action = iampolicy.ReplicateObjectAction
			} else {
				retentionCfg, err := s3.Bucket.ObjectLock.Get(bucketName)
				if err != nil {
					return s3.toAPIErrorCode(ctx, err)
				}
				if !retentionCfg.LockEnabled || !retentionCfg.Mode.Valid() {
					return ErrNone
				}
			}
		}
	}

	if cred.AccessKey == "" {
		if s3.Bucket.Policy.IsAllowed(policy.Args{
			AccountName:     cred.AccessKey,
			Groups:          cred.Groups,
			Action:          policy.Action(action),
			BucketName:      bucketName,
			ConditionValues: s3.getConditionValues(r, "", "", nil),
			IsOwner:         false,
			ObjectName:      objectName,
		}) {
			return ErrNone
		}
		return ErrAccessDenied
	}

	if s3.IAM.IsAllowed(iampolicy.Args{
		AccountName:     cred.AccessKey,
		Groups:          cred.Groups,
		Action:          action,
		BucketName:      bucketName,
		ConditionValues: s3.getConditionValues(r, "", cred.AccessKey, claims),
		ObjectName:      objectName,
		IsOwner:         owner,
		Claims:          claims,
	}) {
		return ErrNone
	}
	return ErrAccessDenied
}
