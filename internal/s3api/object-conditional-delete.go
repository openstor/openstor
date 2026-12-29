// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"

	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// This capability is separate from conditional PUT and multipart completion.
// It promises comparison and current-object deletion under the same write lock.
const conditionalDeleteHeader = "X-OpenStor-Conditional-Delete"

func (s3 *Handler) conditionalDeleteSupported() bool {
	return s3.Capabilities.ConditionalDelete()
}

func (s3 *Handler) authorizeObjectIfMatchDelete(ctx context.Context, r *http.Request, bucket, object string, current types.ObjectInfo) APIErrorCode {
	policyRequest := s3.withObjectTags(r, current.UserTags)
	for _, action := range []iampolicy.Action{iampolicy.GetObjectAction, iampolicy.DeleteObjectAction} {
		if code := s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, policyRequest, action); code != ErrNone {
			return code
		}
	}
	return ErrNone
}

// Authenticate before any current-object lookup. Policy evaluation follows the
// lookup because both permissions can depend on stored tags. The callback is
// evaluated again under the backend's final delete lock.
func (s3 *Handler) prepareObjectIfMatchDelete(ctx context.Context, r *http.Request, bucket, object string, get types.GetObjectInfoFn) (*types.ObjectIfMatchCondition, APIErrorCode) {
	switch s3.getRequestAuthType(r) {
	case authTypeSigned, authTypePresigned:
	default:
		return nil, ErrAccessDenied
	}
	if code := s3.reqSignatureV4Verify(r, s3.Config.ServerRegion, serviceS3); code != ErrNone {
		return nil, code
	}
	cred, _, code := s3.getReqAccessKeyV4(r, s3.Config.ServerRegion, serviceS3)
	if code != ErrNone {
		return nil, code
	}
	if _, code = s3.checkClaimsFromToken(r, cred); code != ErrNone {
		return nil, code
	}
	if len(r.Header.Values(xhttp.IfNoneMatch)) != 0 {
		return nil, ErrInvalidRequest
	}
	condition, code := s3.parseObjectIfMatch(r.Header.Values(xhttp.IfMatch))
	if code != ErrNone {
		return nil, code
	}
	if condition == nil || condition.Any || !s3.conditionalDeleteSupported() {
		return nil, ErrNotImplemented
	}
	// Do not turn a current-key deletion into a historical-version purge or
	// replication/import operation. In particular, presence of versionId=null
	// is an explicit version selection too.
	if r.URL.Query().Has(xhttp.VersionID) || s3.hasAnyOpenStorSourceHeader(r.Header) ||
		len(r.Header.Values(xhttp.AmzBucketReplicationStatus)) != 0 ||
		len(r.Header.Values(xhttp.AmzObjectLockBypassGovernance)) != 0 ||
		len(r.Header.Values(xhttp.OpenStorForceDelete)) != 0 {
		return nil, ErrNotImplemented
	}
	if code = s3.requireSignedObjectIfMatch(r); code != ErrNone {
		return nil, code
	}
	condition.Authorize = func(current types.ObjectInfo) error {
		if s3.authorizeObjectIfMatchDelete(ctx, r, bucket, object, current) != ErrNone {
			return errAuthentication
		}
		return nil
	}
	current, err := get(ctx, bucket, object, types.ObjectOptions{})
	if err != nil || current.DeleteMarker {
		current = types.ObjectInfo{}
	}
	if code = s3.authorizeObjectIfMatchDelete(ctx, r, bucket, object, current); code != ErrNone {
		return nil, code
	}
	if err != nil && !types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object)) {
		return nil, s3.toAPIErrorCode(ctx, err)
	}
	return condition, ErrNone
}

// authorizeDeleteObjectItemCondition evaluates tag-dependent permissions for a
// batch entry condition without re-reading the request body under the lock.
func (s3 *Handler) authorizeDeleteObjectItemCondition(ctx context.Context, r *http.Request, bucket, object, versionID, ifMatch string, any bool, objectTags string) APIErrorCode {
	policyRequest := withDeleteObjectConditions(s3.withObjectTags(r, objectTags), versionID, ifMatch)
	if !any {
		if code := s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, policyRequest, iampolicy.GetObjectAction); code != ErrNone {
			return code
		}
	}
	return s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, policyRequest, iampolicy.DeleteObjectAction)
}

// Called with the namespace write lock held until deletion commits. Internal
// callers are responsible for authorization, as with conditional object PUT.
func (s3 *Handler) checkObjectDeletePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	if opts.RequireNewObject {
		return types.NotImplemented{Message: "If-None-Match is not supported for DELETE"}
	}
	if opts.IfMatch != nil {
		if !s3.conditionalDeleteSupported() || opts.VersionID != "" || opts.DeleteMarker ||
			opts.DeleteMarkerReplicationStatus != "" || !opts.VersionPurgeStatus.Empty() ||
			opts.TransitionStatus != "" || opts.TransitionedObject != nil || opts.TransitionExpected != nil {
			return types.NotImplemented{Message: "Conditional DELETE supports the current live object only"}
		}
		if err := s3.checkObjectIfMatchCurrent(ctx, bucket, object, opts, get, true); err != nil {
			return err
		}
	}
	if opts.MutationPrecondition != nil {
		return opts.MutationPrecondition(ctx, bucket, object, opts, get)
	}
	return nil
}
