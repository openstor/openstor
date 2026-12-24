/*
 * MinIO Cloud Storage, (C) 2018,2020 MinIO, Inc.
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
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/policy/condition"
	"github.com/openstor/openstor/pkg/handlers"
)

type objectTaggingContextKey struct{}

type requestObjectTaggingContextKey struct{}

type copySourceVersionIDContextKey struct{}

// withCopySourceVersionID binds source authorization to the version selected
// by the copy handler without changing signed headers or query parameters.
// Empty means the current source and must override any destination versionId.
func (s3 *Handler) withCopySourceVersionID(r *http.Request, versionID string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), copySourceVersionIDContextKey{}, versionID))
}

// withObjectTags carries server-loaded tags without changing signed headers.
// An empty stored tag set must also override any client-supplied tags.
func (s3 *Handler) withObjectTags(r *http.Request, objectTags string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), objectTaggingContextKey{}, objectTags))
}

// withRequestObjectTags binds authorization to tags parsed by the handler.
// PutObjectTagging writes its XML body, not an optional X-Amz-Tagging header.
// Preserve signed headers and the distinction from existing stored tags.
func (s3 *Handler) withRequestObjectTags(r *http.Request, requestTags string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), requestObjectTaggingContextKey{}, requestTags))
}

func (s3 *Handler) isSupportedJWTClaim(name string) bool {
	for _, key := range condition.JWTKeys {
		if key.Name() == name {
			return true
		}
	}
	return false
}

func (s3 *Handler) getConditionValues(r *http.Request, lc string, username string, claims map[string]interface{}) map[string][]string {
	currTime := types.UTCNow()

	principalType := "Anonymous"
	if username != "" {
		principalType = "User"
		if len(claims) > 0 {
			principalType = "AssumedRole"
		}
		if username == s3.ActiveCred.AccessKey {
			principalType = "Account"
		}
	}

	vid, isCopySource := r.Context().Value(copySourceVersionIDContextKey{}).(string)
	if !isCopySource {
		vid = s3.getObjectVersionID(r)
		if vid == "" && r.Method != http.MethodGet && r.Method != http.MethodHead {
			_, vid = s3.getCopySource(r)
		}
	}

	authType := s3.getRequestAuthType(r)
	var signatureVersion string
	switch authType {
	case authTypeSigned, authTypePresigned, authTypeStreamingSigned, authTypePostPolicy:
		signatureVersion = signV4Algorithm
	}

	var authtype string
	switch authType {
	case authTypePresigned:
		authtype = "REST-QUERY-STRING"
	case authTypeSigned, authTypeStreamingSigned:
		authtype = "REST-HEADER"
	case authTypePostPolicy:
		authtype = "POST"
	}

	args := map[string][]string{
		"CurrentTime":      {currTime.Format(time.RFC3339)},
		"EpochTime":        {strconv.FormatInt(currTime.Unix(), 10)},
		"SecureTransport":  {strconv.FormatBool(r.TLS != nil)},
		"SourceIp":         {handlers.GetSourceIP(r)},
		"UserAgent":        {r.UserAgent()},
		"Referer":          {r.Referer()},
		"principaltype":    {principalType},
		"userid":           {username},
		"username":         {username},
		"versionid":        {vid},
		"signatureversion": {signatureVersion},
		"authType":         {authtype},
	}

	if lc != "" {
		args["LocationConstraint"] = []string{lc}
	}

	cloneHeader := r.Header.Clone()

	for _, objLock := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockLegalHold,
		xhttp.AmzObjectLockRetainUntilDate,
	} {
		if values, ok := cloneHeader[objLock]; ok {
			args[strings.TrimPrefix(objLock, "X-Amz-")] = values
		}
		cloneHeader.Del(objLock)
	}

	for key, values := range cloneHeader {
		// The x-amz-* family is the only request-header source exposed as
		// condition keys. Server-derived values (aws:SourceIp, aws:SecureTransport,
		// aws:username, ...) and request-parameter values (s3:prefix, ...) must not
		// be synthesizable from an arbitrary client header whose name happens to
		// match a condition-key spelling.
		if !strings.HasPrefix(strings.ToLower(key), "x-amz-") {
			continue
		}
		if existingValues, found := args[key]; found {
			args[key] = append(existingValues, values...)
		} else {
			args[key] = values
		}
	}

	// Only request parameters exposed by the S3 condition-key contract may
	// contribute query values. Listing handlers use url.Values.Get, so only the
	// first value is effective; evaluating every duplicate would let a policy be
	// satisfied by a value the handler will not use.
	for key, values := range r.URL.Query() {
		switch key {
		case condition.S3Prefix.Name(), condition.S3Delimiter.Name(), condition.S3MaxKeys.Name():
			if len(values) > 0 {
				args[key] = values[:1]
			}
		}
	}

	// JWT specific values
	for k, v := range claims {
		vStr, ok := v.(string)
		if !ok {
			continue
		}
		// Only supported JWT condition keys may come from identity claims.
		// Custom claims cannot replace server-derived or request-parameter
		// condition values.
		if s3.isSupportedJWTClaim(k) {
			args[k] = []string{vStr}
		}
	}

	// Dynamic tag conditions are derived from their authoritative sources.
	// Neither raw headers/query keys nor identity claims may supply them.
	existingPrefix := condition.S3ExistingObjectTag.Name()
	requestPrefix := condition.S3RequestObjectTag.Name()
	for key := range args {
		lowerKey := strings.ToLower(key)
		if strings.HasPrefix(lowerKey, strings.ToLower(existingPrefix)) || strings.HasPrefix(lowerKey, strings.ToLower(requestPrefix)) {
			delete(args, key)
		}
	}
	addTags := func(prefix, rawTags string) {
		if parsed, err := tags.ParseObjectTags(rawTags); err == nil {
			for key, value := range parsed.ToMap() {
				args[prefix+key] = []string{value}
			}
		}
	}
	// Existing tags come only from the selected stored object's metadata.
	// An empty set must stay empty even if the caller sends target tags.
	if objectTags, ok := r.Context().Value(objectTaggingContextKey{}).(string); ok {
		addTags(existingPrefix, objectTags)
	}
	// Request tags continue to describe this request, including a copy's
	// destination. They are independent of the source object's existing tags.
	requestTags, parsedRequestTags := r.Context().Value(requestObjectTaggingContextKey{}).(string)
	if !parsedRequestTags {
		requestTags = r.Header.Get(xhttp.AmzObjectTagging)
	}
	addTags(requestPrefix, requestTags)

	return args
}
