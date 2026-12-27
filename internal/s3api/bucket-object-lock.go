/*
 * MinIO Cloud Storage, (C) 2019-2020 MinIO, Inc.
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
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/bucket/replication"
)

// enforceRetentionBypassForDelete enforces whether an existing object under
// event hold, fixed retention, or legal hold can be deleted or overwritten.
// Governance mode permits an explicitly requested and authorized bypass;
// compliance mode and legal hold never do.
func (s3 *Handler) enforceRetentionBypassForDelete(ctx context.Context, r *http.Request, bucket string, object types.ObjectToDelete, oi types.ObjectInfo, gerr error) APIErrorCode {
	opts, err := s3.getOpts(ctx, r, bucket, object.ObjectName)
	if err != nil {
		return s3.toAPIErrorCode(ctx, err)
	}

	opts.VersionID = object.VersionID
	if gerr != nil { // error from GetObjectInfo
		switch gerr.(type) {
		case types.MethodNotAllowed: // This happens usually for a delete marker
			if oi.DeleteMarker {
				// Delete marker should be present and valid.
				return ErrNone
			}
		}
		if types.IsErrObjectNotFound(gerr) || types.IsErrVersionNotFound(gerr) {
			return ErrNone
		}
		return s3.toAPIErrorCode(ctx, gerr)
	}

	lhold := objectlock.GetObjectLegalHoldMeta(oi.UserDefined)
	if lhold.Status.Valid() && lhold.Status == objectlock.LegalHoldOn {
		return ErrObjectLocked
	}

	t, err := objectlock.UTCNowNTP()
	if err != nil {
		s3.Logger.LogIf(ctx, err)
		return ErrObjectLocked
	}
	ret, hasRetention, evalErr := objectlock.EvaluateRetention(oi.UserDefined, t)
	if evalErr != nil {
		// Malformed persisted event-hold state fails closed.
		return ErrObjectLocked
	}
	if hasRetention && ret.Mode.Valid() {
		switch ret.Mode {
		case objectlock.RetCompliance:
			if !ret.RetainUntilDate.Before(t) {
				return ErrObjectLocked
			}
			return ErrNone
		case objectlock.RetGovernance:
			byPassSet := objectlock.IsObjectLockGovernanceBypassSet(r.Header)
			if !byPassSet {
				if !ret.RetainUntilDate.Before(t) {
					return ErrObjectLocked
				}
				return ErrNone
			}
			// SECURITY (CVE-2023-25812): the bypass must require the
			// s3:BypassGovernanceRetention action specifically.
			policyRequest := withDeleteObjectConditions(r, object.VersionID, "")
			if s3.checkRequestAuthType(ctx, policyRequest, policy.BypassGovernanceRetentionAction, bucket, object.ObjectName) != ErrNone {
				return ErrAccessDenied
			}
		}
	}
	return ErrNone
}

// putObjectLockResult is the single authoritative parsed and transitioned lock
// model applied to new object versions and destinations.
type putObjectLockResult struct {
	Request         objectlock.ObjectRetention
	LegalHold       objectlock.ObjectLegalHold
	Transition      objectlock.RetentionTransition
	Mode            objectlock.RetMode
	RetainUntilDate objectlock.RetentionDate
	EventHoldState  *objectlock.EventHoldState
	Metadata        map[string]string
}

func lockResultMetadata(result putObjectLockResult) (map[string]string, error) {
	metadata := make(map[string]string, 4)
	if !result.Transition.Clear && result.Transition.StaticMode.Valid() && !result.Transition.StaticRetainUntilDate.IsZero() {
		metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(result.Transition.StaticMode)
		metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = result.Transition.StaticRetainUntilDate.UTC().Format(iso8601TimeFormat)
	}
	if result.Transition.EventHoldState != nil {
		encoded, err := result.Transition.EventHoldState.Encode()
		if err != nil {
			return nil, err
		}
		metadata[objectlock.EventHoldMetadataKey] = encoded
	}
	if result.LegalHold.Status.Valid() {
		metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = string(result.LegalHold.Status)
	}
	return metadata, nil
}

// selfCopyPreservesRetention reports whether a same-key copy source carries
// persisted Object Lock retention state that must be preserved instead of
// inheriting bucket defaults. Malformed event-hold metadata counts as present
// so the copy fails closed rather than silently replacing it with a default.
func selfCopyPreservesRetention(metadata map[string]string) bool {
	if _, present, _ := objectlock.GetEventHoldStateMeta(metadata); present {
		return true
	}
	retention := objectlock.GetObjectRetentionMeta(metadata)
	return retention.Mode.Valid()
}

func (s3 *Handler) resolvePutObjectLock(ctx context.Context, rq *http.Request, bucket, object string, getObjectInfoFn types.GetObjectInfoFn, retentionPermErr, holdPermErr APIErrorCode, selfCopyPreservesSource bool) (putObjectLockResult, APIErrorCode) {
	var result putObjectLockResult
	retentionRequested := objectlock.IsObjectLockRetentionRequested(rq.Header)
	legalHoldRequested := objectlock.IsObjectLockLegalHoldRequested(rq.Header)
	lockHeadersPresent := objectlock.HasObjectLockRequestHeaders(rq.Header)

	retentionCfg, err := s3.Bucket.ObjectLock.Get(bucket)
	if err != nil {
		return result, ErrInvalidBucketObjectLockConfiguration
	}
	if !retentionCfg.LockEnabled {
		if legalHoldRequested || retentionRequested {
			return result, ErrInvalidBucketObjectLockConfiguration
		}
		return result, ErrNone
	}

	opts, err := s3.getOpts(ctx, rq, bucket, object)
	if err != nil {
		return result, s3.toAPIErrorCode(ctx, err)
	}
	replica := rq.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String()
	now, err := objectlock.UTCNowNTP()
	if err != nil {
		s3.Logger.LogIf(ctx, err)
		return result, ErrObjectLocked
	}
	now = now.UTC()

	// Explicit version replacement must respect an existing protected version.
	if opts.VersionID != "" && !replica {
		if objInfo, gerr := getObjectInfoFn(ctx, bucket, object, opts); gerr == nil {
			if code := s3.enforceRetentionBypassForDelete(ctx, rq, bucket, types.ObjectToDelete{
				ObjectName: object,
				VersionID:  opts.VersionID,
			}, objInfo, nil); code != ErrNone {
				return result, code
			}
		}
	}

	if retentionRequested {
		request, err := objectlock.ParseObjectLockRequestHeadersAt(rq.Header, now)
		if err != nil {
			return result, s3.toAPIErrorCode(ctx, err)
		}
		transition, err := objectlock.TransitionRetention(map[string]string{}, &request, now)
		if err != nil {
			return result, s3.toAPIErrorCode(ctx, err)
		}
		result.Request = request
		result.Transition = transition
	} else if !legalHoldRequested && !replica && !selfCopyPreservesSource && lockHeadersPresent == false {
		if retentionCfg.EventHold != nil {
			duration := retentionCfg.EventHold.Copy()
			explicitMin := time.Time{}
			if retentionCfg.Validity > 0 {
				explicitMin = now.Add(retentionCfg.Validity)
			}
			state, err := objectlock.NewEventHoldState(retentionCfg.Mode, duration, explicitMin, now)
			if err != nil {
				return result, s3.toAPIErrorCode(ctx, err)
			}
			result.Transition = objectlock.RetentionTransition{
				Retention: objectlock.ObjectRetention{
					Mode:              retentionCfg.Mode,
					RetainUntilDate:   objectlock.RetentionDate{Time: state.HighWater},
					EventHold:         objectlock.EventHoldOn,
					EventHoldDuration: &duration,
				},
				EventHoldState:        &state,
				StaticMode:            retentionCfg.Mode,
				StaticRetainUntilDate: state.HighWater,
			}
		} else if retentionCfg.Validity > 0 {
			fixedDate := now.Add(retentionCfg.Validity)
			result.Transition = objectlock.RetentionTransition{
				Retention: objectlock.ObjectRetention{
					Mode:            retentionCfg.Mode,
					RetainUntilDate: objectlock.RetentionDate{Time: fixedDate},
				},
				StaticMode:            retentionCfg.Mode,
				StaticRetainUntilDate: fixedDate,
			}
		}
	}

	retentionApplied := result.Transition.StaticMode.Valid() || result.Transition.EventHoldState != nil ||
		result.Transition.Retention.Mode.Valid() || result.Transition.Retention.EventHold != ""
	if retentionApplied && retentionPermErr != ErrNone {
		return result, retentionPermErr
	}

	if legalHoldRequested {
		legalHold, lerr := objectlock.ParseObjectLockLegalHoldHeaders(rq.Header)
		if lerr != nil {
			return result, s3.toAPIErrorCode(ctx, lerr)
		}
		if holdPermErr != ErrNone {
			return result, holdPermErr
		}
		result.LegalHold = legalHold
	}

	if !result.Transition.Clear && result.Transition.StaticMode.Valid() {
		result.Mode = result.Transition.StaticMode
		result.RetainUntilDate = objectlock.RetentionDate{Time: result.Transition.StaticRetainUntilDate}
	}
	result.EventHoldState = result.Transition.EventHoldState
	result.Metadata, err = lockResultMetadata(result)
	if err != nil {
		return result, s3.toAPIErrorCode(ctx, err)
	}
	return result, ErrNone
}

// checkPutObjectLockAllowed preserves the established four-value helper while
// delegating to the authoritative resolver.
func (s3 *Handler) checkPutObjectLockAllowed(ctx context.Context, rq *http.Request, bucket, object string, getObjectInfoFn types.GetObjectInfoFn, retentionPermErr, holdPermErr APIErrorCode) (objectlock.RetMode, objectlock.RetentionDate, objectlock.ObjectLegalHold, APIErrorCode) {
	result, code := s3.resolvePutObjectLock(ctx, rq, bucket, object, getObjectInfoFn, retentionPermErr, holdPermErr, false)
	return result.Mode, result.RetainUntilDate, result.LegalHold, code
}

func objectLockPreconditionError(code APIErrorCode) error {
	switch code {
	case ErrNone:
		return nil
	case ErrObjectLocked:
		return objectlock.ErrObjectLocked
	case ErrAccessDenied:
		return types.ErrAuthentication
	default:
		return objectlock.ErrObjectLocked
	}
}

// objectLockWritePrecondition builds the authoritative overwrite/version
// replacement precondition evaluated by the backend under its destination lock.
func (s3 *Handler) objectLockWritePrecondition(r *http.Request, bucket string, opts types.ObjectOptions, protectCurrent bool) types.MutationPreconditionFn {
	retentionCfg, err := s3.Bucket.ObjectLock.Get(bucket)
	if err != nil || !retentionCfg.LockEnabled {
		return nil
	}
	replica := r.Header.Get(xhttp.AmzBucketReplicationStatus) == replication.Replica.String()
	if opts.Versioned && opts.VersionID == "" {
		return nil
	}
	if opts.VersionID != "" && replica {
		return nil
	}
	if opts.VersionID == "" && !protectCurrent {
		return nil
	}
	if opts.VersionID == "" && opts.Versioned {
		return nil
	}
	return func(ctx context.Context, bucket, object string, callOpts types.ObjectOptions, get types.GetObjectInfoFn) error {
		versionID := callOpts.VersionID
		if versionID == "" {
			versionID = opts.VersionID
		}
		lookupOpts := types.ObjectOptions{
			NoLock: true, VersionID: versionID,
			Versioned: callOpts.Versioned, VersionSuspended: callOpts.VersionSuspended,
		}
		oi, gerr := get(ctx, bucket, object, lookupOpts)
		if versionID == "" {
			if gerr != nil {
				if types.IsErrObjectNotFound(gerr) || types.IsErrVersionNotFound(gerr) {
					return nil
				}
				if _, marker := gerr.(types.MethodNotAllowed); marker {
					return nil
				}
				return gerr
			}
			if oi.DeleteMarker {
				return nil
			}
		} else if gerr != nil {
			if types.IsErrObjectNotFound(gerr) || types.IsErrVersionNotFound(gerr) {
				return nil
			}
			if _, marker := gerr.(types.MethodNotAllowed); marker {
				return nil
			}
			return gerr
		}
		code := s3.enforceRetentionBypassForDelete(ctx, r, bucket, types.ObjectToDelete{
			ObjectName: object,
			VersionID:  lookupOpts.VersionID,
		}, oi, nil)
		return objectLockPreconditionError(code)
	}
}

func (s3 *Handler) installObjectLockWritePrecondition(r *http.Request, bucket string, opts *types.ObjectOptions, protectCurrent bool) {
	if opts == nil {
		return
	}
	opts.MutationPrecondition = s3.objectLockWritePrecondition(r, bucket, *opts, protectCurrent)
}

// objectLockDeletePrecondition builds the authoritative delete/version-purge
// precondition evaluated by the backend under its destination/object lock.
func (s3 *Handler) objectLockDeletePrecondition(r *http.Request, bucket string) types.MutationPreconditionFn {
	retentionCfg, err := s3.Bucket.ObjectLock.Get(bucket)
	if err != nil || !retentionCfg.LockEnabled {
		return nil
	}
	return func(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
		lookupOpts := types.ObjectOptions{
			NoLock: true, VersionID: opts.VersionID,
			Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended,
		}
		oi, gerr := get(ctx, bucket, object, lookupOpts)
		enforce := opts.VersionID != ""
		if !enforce && opts.VersionID == "" && !opts.Versioned && !oi.DeleteMarker {
			enforce = true
		}
		if !enforce {
			return nil
		}
		code := s3.enforceRetentionBypassForDelete(ctx, r, bucket, types.ObjectToDelete{
			ObjectName: object,
			VersionID:  opts.VersionID,
		}, oi, gerr)
		return objectLockPreconditionError(code)
	}
}

// enforceObjectOverwriteProtection enforces event hold, fixed retention, and
// legal hold when a write replaces the current version of an unversioned or
// suspended bucket. The same predicate is installed as a backend mutation
// precondition evaluated again under the destination commit lock.
func (s3 *Handler) enforceObjectOverwriteProtection(ctx context.Context, r *http.Request, bucket, object string, opts *types.ObjectOptions, getObjectInfoFn types.GetObjectInfoFn) APIErrorCode {
	s3.installObjectLockWritePrecondition(r, bucket, opts, true)
	if opts == nil || opts.MutationPrecondition == nil {
		return ErrNone
	}
	if err := opts.MutationPrecondition(ctx, bucket, object, *opts, getObjectInfoFn); err != nil {
		return s3.toAPIErrorCode(ctx, err)
	}
	return ErrNone
}

// applyLockResultMetadata applies one lock result to a new object metadata map,
// deleting case variants of every managed key before setting the result.
func applyLockResultMetadata(metadata map[string]string, result putObjectLockResult) {
	for _, key := range []string{
		xhttp.AmzObjectLockMode,
		xhttp.AmzObjectLockRetainUntilDate,
		objectlock.EventHoldMetadataKey,
	} {
		for existing := range metadata {
			if strings.EqualFold(existing, key) {
				delete(metadata, existing)
			}
		}
	}
	if result.LegalHold.Status.Valid() {
		for existing := range metadata {
			if strings.EqualFold(existing, xhttp.AmzObjectLockLegalHold) {
				delete(metadata, existing)
			}
		}
	}
	for key, value := range result.Metadata {
		metadata[key] = value
	}
}

// applyObjectLockReadHeaders rebuilds response retention and event-hold
// metadata from the authoritative effective state only after retention
// authorization. It never exposes stale static dates or internal high-water
// state and never mutates the stored metadata map.
func (s3 *Handler) applyObjectLockReadHeaders(objInfo *types.ObjectInfo, retentionAuthorized, legalHoldAuthorized bool) {
	original := objInfo.UserDefined
	filteredRetention := objectlock.FilterObjectLockMetadata(original, true, !legalHoldAuthorized)
	if !retentionAuthorized {
		objInfo.UserDefined = filteredRetention
		return
	}
	now, err := objectlock.UTCNowNTP()
	if err != nil {
		objInfo.UserDefined = filteredRetention
		return
	}
	effective, hasRetention, evalErr := objectlock.EvaluateRetention(original, now)
	if evalErr != nil || !hasRetention || !effective.Mode.Valid() {
		objInfo.UserDefined = filteredRetention
		return
	}
	if effective.EventHold == "" {
		// Static fixed retention keeps its persisted timestamp representation.
		objInfo.UserDefined = objectlock.FilterObjectLockMetadata(original, false, !legalHoldAuthorized)
		return
	}
	metadata := objectlock.FilterObjectLockMetadata(original, true, !legalHoldAuthorized)
	metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(effective.Mode)
	if !effective.RetainUntilDate.IsZero() {
		metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = effective.RetainUntilDate.UTC().Format(iso8601TimeFormat)
	}
	metadata[strings.ToLower(objectlock.AmzObjectLockEventHold)] = string(effective.EventHold)
	if effective.EventHoldDuration != nil {
		if effective.EventHoldDuration.Days != nil {
			metadata[strings.ToLower(objectlock.AmzObjectLockEventHoldDurationDays)] = strconv.FormatUint(*effective.EventHoldDuration.Days, 10)
		}
		if effective.EventHoldDuration.Years != nil {
			metadata[strings.ToLower(objectlock.AmzObjectLockEventHoldDurationYears)] = strconv.FormatUint(*effective.EventHoldDuration.Years, 10)
		}
	}
	objInfo.UserDefined = metadata
}
