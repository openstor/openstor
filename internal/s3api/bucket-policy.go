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

	"github.com/openstor/openstor-sdk/v8/pkg/iampolicy/condition"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/handlers"
)

type objectTaggingContextKey struct{}

type requestObjectTaggingContextKey struct{}

type copySourceVersionIDContextKey struct{}

type getPartVersionContextKey struct{}

type getPartVersion struct {
	versionID string
	selected  bool
}

type deleteObjectConditionsContextKey struct{}

type deleteObjectConditions struct {
	versionID string
	ifMatch   string
}

// withDeleteObjectConditions binds one batch entry's authoritative values.
// An empty version selects the current object; an empty ETag means that the
// entry has no condition and must not inherit the enclosing HTTP headers.
func withDeleteObjectConditions(r *http.Request, versionID, ifMatch string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), deleteObjectConditionsContextKey{}, deleteObjectConditions{
		versionID: versionID,
		ifMatch:   ifMatch,
	}))
}

// withGetPartVersion binds the version resolved from upload identity rather
// than trusting a caller-supplied query value. A request that selects a
// version uses history permission even when the resolved identifier is null.
// Task 13 must reject upload/query identity conflicts before authorization;
// the query still selects history permission, never the resolved condition value.
func (s3 *Handler) withGetPartVersion(r *http.Request, resolvedVersionID string, versionedUpload bool) *http.Request {
	selected := versionedUpload || resolvedVersionID != "" || s3.getObjectVersionID(r) != ""
	return r.WithContext(context.WithValue(r.Context(), getPartVersionContextKey{}, getPartVersion{
		versionID: resolvedVersionID,
		selected:  selected,
	}))
}

func (s3 *Handler) objectReadVersionSelected(r *http.Request) bool {
	if selected, ok := r.Context().Value(getPartVersionContextKey{}).(getPartVersion); ok {
		return selected.selected
	}
	return s3.getObjectVersionID(r) != ""
}

const (
	amzObjectLockEventHold              = "X-Amz-Object-Lock-Event-Hold"
	amzObjectLockEventHoldDurationDays  = "X-Amz-Object-Lock-Event-Hold-Duration-Days"
	amzObjectLockEventHoldDurationYears = "X-Amz-Object-Lock-Event-Hold-Duration-Years"
)

type inheritedEventHoldConditionsContextKey struct{}

type inheritedEventHoldConditions struct {
	bound bool
	state string
	days  int
}

// withResolvedEventHoldConditions binds authoritative event-hold condition
// values for policy evaluation without changing signed data.
func withResolvedEventHoldConditions(r *http.Request, state string, days int) *http.Request {
	valid := state == "ON" && days > 0 && days <= 36500 || state == "OFF" && days == 0
	if !valid {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), inheritedEventHoldConditionsContextKey{}, inheritedEventHoldConditions{
		bound: true,
		state: state,
		days:  days,
	}))
}

// withAuthoritativeEventHoldAbsent binds explicit event-hold absence so raw
// unused request headers cannot contribute condition values.
func withAuthoritativeEventHoldAbsent(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), inheritedEventHoldConditionsContextKey{}, inheritedEventHoldConditions{}))
}

// withInheritedEventHoldConditions supplies resolved bucket defaults only
// when the request has no Object Lock headers. It never changes signed data.
func withInheritedEventHoldConditions(r *http.Request, state string, days int) *http.Request {
	if objectlock.HasObjectLockRequestHeaders(r.Header) {
		return r
	}
	return withResolvedEventHoldConditions(r, state, days)
}

// withRequestEventHoldConditions binds event-hold values parsed from an XML
// retention request for policy evaluation, including explicit XML absence.
func withRequestEventHoldConditions(r *http.Request, retention *objectlock.ObjectRetention) *http.Request {
	if retention == nil || retention.EventHold == "" {
		return withAuthoritativeEventHoldAbsent(r)
	}
	days := 0
	if retention.EventHold == objectlock.EventHoldOn && retention.EventHoldDuration != nil {
		total, err := retention.EventHoldDuration.TotalDays()
		if err != nil {
			return withAuthoritativeEventHoldAbsent(r)
		}
		days = int(total)
	}
	if bound := withResolvedEventHoldConditions(r, string(retention.EventHold), days); bound != r {
		return bound
	}
	return withAuthoritativeEventHoldAbsent(r)
}

// withSelfCopyEventHoldConditions binds the event-hold state applied by a
// same-key self-copy without explicit retention headers. Existing source
// retention state is preserved; an unprotected source inherits the
// destination bucket default already bound on r.
func withSelfCopyEventHoldConditions(r *http.Request, source map[string]string) *http.Request {
	if objectlock.IsObjectLockRetentionRequested(r.Header) {
		return r
	}
	state, present, err := objectlock.GetEventHoldStateMeta(source)
	if present {
		if err == nil {
			switch state.State {
			case objectlock.EventHoldOn:
				if days, totalErr := state.Duration.TotalDays(); totalErr == nil {
					return withResolvedEventHoldConditions(r, string(state.State), int(days))
				}
			case objectlock.EventHoldOff:
				return withResolvedEventHoldConditions(r, string(state.State), 0)
			}
		}
		return withAuthoritativeEventHoldAbsent(r)
	}
	if selfCopyPreservesRetention(source) {
		return withAuthoritativeEventHoldAbsent(r)
	}
	return r
}

// withObjectLockDefaultConditions evaluates inherited event-hold defaults for
// PutObject, PostObject, CopyObject and CreateMultipartUpload authorization.
func (s3 *Handler) withObjectLockDefaultConditions(r *http.Request, bucket string) *http.Request {
	if objectlock.HasObjectLockRequestHeaders(r.Header) {
		return r
	}
	if r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String() {
		return r
	}
	retentionCfg, err := s3.Bucket.ObjectLock.Get(bucket)
	if err != nil || !retentionCfg.LockEnabled || retentionCfg.EventHold == nil {
		return r
	}
	days, err := retentionCfg.EventHold.TotalDays()
	if err != nil {
		return r
	}
	return withInheritedEventHoldConditions(r, string(objectlock.EventHoldOn), int(days))
}

func headerValuesFold(header http.Header, name string) (values []string, present bool) {
	for key, current := range header {
		if strings.EqualFold(key, name) {
			values = append(values, current...)
			present = true
		}
	}
	return values, present
}

func deleteHeaderFold(header http.Header, name string) {
	for key := range header {
		if strings.EqualFold(key, name) {
			delete(header, key)
		}
	}
}

// eventHoldConditionValues derives policy input only from a structurally
// valid event-hold header set. Authorization rejects present invalid input
// before evaluating any condition, including negative and null conditions.
func eventHoldConditionValues(header http.Header) (state, days string, present, valid bool) {
	parsedState, duration, eventPresent, err := objectlock.ParseEventHoldHeaders(header)
	if !eventPresent {
		return "", "", false, false
	}
	if err != nil {
		return "", "", true, false
	}
	if parsedState == objectlock.EventHoldOn {
		modes, hasMode := headerValuesFold(header, xhttp.AmzObjectLockMode)
		if !hasMode || len(modes) != 1 || !objectlock.RetMode(strings.TrimSpace(modes[0])).Valid() {
			return "", "", true, false
		}
	}
	if duration != nil {
		total, err := duration.TotalDays()
		if err != nil {
			return "", "", true, false
		}
		return string(parsedState), strconv.FormatInt(total, 10), true, true
	}
	return string(parsedState), "", true, true
}

func eventHoldAuthorizationError(header http.Header) APIErrorCode {
	_, _, present, valid := eventHoldConditionValues(header)
	if present && !valid {
		return ErrInvalidRequest
	}
	return ErrNone
}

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
	if part, isGetPart := r.Context().Value(getPartVersionContextKey{}).(getPartVersion); isGetPart {
		vid = part.versionID
	} else if item, isDeleteItem := r.Context().Value(deleteObjectConditionsContextKey{}).(deleteObjectConditions); isDeleteItem {
		vid = item.versionID
	} else if !isCopySource {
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

	for _, mapping := range []struct {
		header string
		key    condition.Key
	}{
		{header: xhttp.IfMatch, key: condition.S3IfMatch},
		{header: xhttp.IfNoneMatch, key: condition.S3IfNoneMatch},
	} {
		if values, ok := headerValuesFold(cloneHeader, mapping.header); ok {
			args[mapping.key.Name()] = values
		}
		deleteHeaderFold(cloneHeader, mapping.header)
	}

	authoritativeEventHold, hasAuthoritativeEventHold := r.Context().Value(inheritedEventHoldConditionsContextKey{}).(inheritedEventHoldConditions)
	if !hasAuthoritativeEventHold {
		if state, days, present, valid := eventHoldConditionValues(cloneHeader); present && valid {
			args[condition.S3ObjectLockEventHold.Name()] = []string{state}
			if days != "" {
				args[condition.S3ObjectLockEventHoldDurationDays.Name()] = []string{days}
			}
		}
	}
	for _, header := range []string{
		amzObjectLockEventHold,
		amzObjectLockEventHoldDurationDays,
		amzObjectLockEventHoldDurationYears,
	} {
		deleteHeaderFold(cloneHeader, header)
	}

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

	if hasAuthoritativeEventHold {
		delete(args, condition.S3ObjectLockEventHold.Name())
		delete(args, condition.S3ObjectLockEventHoldDurationDays.Name())
		if authoritativeEventHold.bound {
			args[condition.S3ObjectLockEventHold.Name()] = []string{authoritativeEventHold.state}
			if authoritativeEventHold.days > 0 {
				args[condition.S3ObjectLockEventHoldDurationDays.Name()] = []string{strconv.Itoa(authoritativeEventHold.days)}
			}
		}
	}

	if item, ok := r.Context().Value(deleteObjectConditionsContextKey{}).(deleteObjectConditions); ok {
		if item.ifMatch == "" {
			delete(args, condition.S3IfMatch.Name())
		} else {
			args[condition.S3IfMatch.Name()] = []string{item.ifMatch}
		}
		delete(args, condition.S3IfNoneMatch.Name())
	}

	return args
}
