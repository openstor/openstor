// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/hex"
	"net/http"
	"strings"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

// This is deliberately separate from conditionalWritesHeader: its v1 contract
// continues to mean create-only PUT and CompleteMultipartUpload.
const conditionalMatchWritesHeader = "X-OpenStor-Conditional-Match"

// ObjectIfMatchCondition describes a condition on the current destination,
// never an explicitly selected historical version. Authorize runs under the
// destination write lock, before comparing or exposing current metadata.
// Internal object-layer callers are responsible for their own authorization.

func (s3 *Handler) conditionalMatchWritesSupported() bool {
	return s3.Capabilities.ConditionalMatchWrites()
}

// parseObjectIfMatch supports one strong entity tag (quoted or the customary
// bare S3 ETag) or '*'. Lists and weak validators are not this v1 contract.
func (s3 *Handler) parseObjectIfMatch(values []string) (*types.ObjectIfMatchCondition, APIErrorCode) {
	if len(values) == 0 {
		return nil, ErrNone
	}
	if len(values) != 1 {
		return nil, ErrInvalidRequest
	}
	value := strings.Trim(values[0], " \t")
	if value == "*" {
		return &types.ObjectIfMatchCondition{Any: true}, ErrNone
	}
	if value == "" {
		return nil, ErrInvalidRequest
	}
	if strings.HasPrefix(value, "W/") {
		return nil, ErrNotImplemented
	}
	if value[0] == '"' {
		end := strings.IndexByte(value[1:], '"')
		if end < 0 {
			return nil, ErrInvalidRequest
		}
		end++
		if tail := strings.Trim(value[end+1:], " \t"); tail != "" {
			if strings.HasPrefix(tail, ",") {
				return nil, ErrNotImplemented
			}
			return nil, ErrInvalidRequest
		}
		value = value[1:end]
	} else if strings.ContainsAny(value, ",*") {
		return nil, ErrNotImplemented
	}
	if value == "" {
		return nil, ErrInvalidRequest
	}
	for i := 0; i < len(value); i++ {
		// etagc: %x21 / %x23-7E / obs-text. ETags are opaque and
		// case-sensitive; do not unescape or normalize their contents.
		if value[i] < 0x21 || value[i] == '"' || value[i] == 0x7f {
			return nil, ErrInvalidRequest
		}
	}
	return &types.ObjectIfMatchCondition{ETag: value}, ErrNone
}

func (s3 *Handler) objectWriteSignedHeaders(r *http.Request) ([]string, APIErrorCode) {
	switch s3.getRequestAuthType(r) {
	case authTypeSigned, authTypeStreamingSigned:
		signed, code := s3.parseSignV4(r.Header.Get(xhttp.Authorization), s3.Config.ServerRegion, serviceS3)
		if code != ErrNone {
			return nil, code
		}
		return signed.SignedHeaders, ErrNone
	case authTypePresigned:
		signed, code := s3.parsePreSignV4(r.URL.Query(), s3.Config.ServerRegion, serviceS3)
		if code != ErrNone {
			return nil, code
		}
		return signed.SignedHeaders, ErrNone
	default:
		return nil, ErrNone
	}
}

// Called only after the handler has verified the request signature. Requiring
// the condition in SignedHeaders binds delegated/presigned uploads to it.
func (s3 *Handler) requireSignedObjectIfMatch(r *http.Request) APIErrorCode {
	signedHeaders, code := s3.objectWriteSignedHeaders(r)
	if code != ErrNone {
		return code
	}
	if signedHeaders == nil {
		return ErrAccessDenied
	}
	if !s3.contains(signedHeaders, "if-match") {
		return ErrUnsignedHeaders
	}
	return ErrNone
}

func (s3 *Handler) authorizeObjectIfMatch(ctx context.Context, r *http.Request, bucket, object string, current types.ObjectInfo) APIErrorCode {
	policyRequest := s3.withObjectTags(r, current.UserTags)
	// This policy evaluator does not re-read the upload body and supports
	// streaming SigV4. Reusing checkRequestAuthType here would reject it.
	for _, action := range []iampolicy.Action{iampolicy.GetObjectAction, iampolicy.PutObjectAction} {
		if code := s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, policyRequest, action); code != ErrNone {
			return code
		}
	}
	return ErrNone
}

// authorizeCopyObjectIfMatch evaluates destination CopyObject authorization
// under the destination write lock. GetObject uses the current stored tags;
// PutObject uses the effective destination tags being written while retaining
// the current existing tags for existing-object conditions.
func (s3 *Handler) authorizeCopyObjectIfMatch(ctx context.Context, r *http.Request, bucket, object string, current types.ObjectInfo, effectiveTags string) APIErrorCode {
	readRequest := s3.withObjectTags(r, current.UserTags)
	if code := s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, readRequest, iampolicy.GetObjectAction); code != ErrNone {
		return code
	}
	writeRequest := s3.withRequestObjectTags(s3.withObjectTags(r, current.UserTags), effectiveTags)
	return s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, writeRequest, iampolicy.PutObjectAction)
}

// The handler verifies the signature (or streaming seed) before calling this
// preliminary authorization. Validate the identity and session before reading
// current metadata, and authorize against origin tags before exposing lookup
// errors or inspecting an upload. The commit callback repeats authorization
// under the write lock because the current object can change after this read.
func (s3 *Handler) authorizeObjectIfMatchBeforeWrite(ctx context.Context, r *http.Request, bucket, object string, get types.GetObjectInfoFn) APIErrorCode {
	// Validate the supported operation and condition before doing an origin
	// lookup, including when the active backend cannot promise this contract.
	var preliminaryOpts types.ObjectOptions
	if code := s3.setObjectWriteConditions(ctx, r, bucket, object, &preliminaryOpts); code != ErrNone {
		return code
	}
	return s3.authorizeObjectIfMatchCurrent(ctx, r, bucket, object, get)
}

// Authenticate credentials/claims and authorize against the current destination
// metadata before an origin lookup or source read. The write-side condition
// callback repeats the tag-dependent authorization under the destination lock.
func (s3 *Handler) authorizeObjectIfMatchCurrent(ctx context.Context, r *http.Request, bucket, object string, get types.GetObjectInfoFn) APIErrorCode {
	return s3.authorizeObjectIfMatchCurrentActions(ctx, r, bucket, object, get, true)
}

// CopyObject authorization needs the copy source before it can evaluate the
// destination's effective PutObject tags. Preliminary validation still
// authenticates and checks the current-destination GetObject permission before
// reading the source.
func (s3 *Handler) authorizeCopyObjectIfMatchCurrent(ctx context.Context, r *http.Request, bucket, object string, get types.GetObjectInfoFn) APIErrorCode {
	return s3.authorizeObjectIfMatchCurrentActions(ctx, r, bucket, object, get, false)
}

func (s3 *Handler) authorizeObjectIfMatchCurrentActions(ctx context.Context, r *http.Request, bucket, object string, get types.GetObjectInfoFn, includePut bool) APIErrorCode {
	cred, _, code := s3.getReqAccessKeyV4(r, s3.Config.ServerRegion, serviceS3)
	if code != ErrNone {
		return code
	}
	if _, code = s3.checkClaimsFromToken(r, cred); code != ErrNone {
		return code
	}
	current, err := get(ctx, bucket, object, types.ObjectOptions{})
	if err != nil || current.DeleteMarker {
		current = types.ObjectInfo{}
	}
	if includePut {
		code = s3.authorizeObjectIfMatch(ctx, r, bucket, object, current)
	} else {
		code = s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, s3.withObjectTags(r, current.UserTags), iampolicy.GetObjectAction)
	}
	if code != ErrNone {
		return code
	}
	if err != nil && !types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object)) {
		return s3.toAPIErrorCode(ctx, err)
	}
	return ErrNone
}

func (s3 *Handler) setObjectWriteConditions(ctx context.Context, r *http.Request, bucket, object string, opts *types.ObjectOptions) APIErrorCode {
	values := r.Header.Values(xhttp.IfMatch)
	if len(values) == 0 {
		var code APIErrorCode
		opts.RequireNewObject, code = s3.conditionalWriteOptions(r)
		return code
	}
	if len(r.Header.Values(xhttp.IfNoneMatch)) != 0 {
		return ErrInvalidRequest
	}
	condition, code := s3.parseObjectIfMatch(values)
	if code != ErrNone {
		return code
	}
	if !s3.conditionalMatchWritesSupported() {
		return ErrNotImplemented
	}
	// Replication/import writes can select historical versions or replace
	// identity metadata; those are not current-object conditional writes.
	if opts.VersionID != "" || r.URL.Query().Get(xhttp.VersionID) != "" || s3.hasAnyOpenStorSourceHeader(r.Header) {
		return ErrNotImplemented
	}
	if code = s3.requireSignedObjectIfMatch(r); code != ErrNone {
		return code
	}
	condition.Authorize = func(current types.ObjectInfo) error {
		if s3.authorizeObjectIfMatch(ctx, r, bucket, object, current) != ErrNone {
			return errAuthentication
		}
		return nil
	}
	opts.IfMatch = condition
	return ErrNone
}

// Called only with the destination namespace write lock held. The same lock
// must remain held until commit, and all competing mutations must participate.
func (s3 *Handler) checkObjectWritePreconditions(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn) error {
	if opts.IfMatch == nil {
		if opts.RequireNewObject {
			if err := s3.requireNewErasureObject(ctx, bucket, object, opts, get); err != nil {
				return err
			}
		}
	} else {
		if opts.RequireNewObject || opts.VersionID != "" {
			return types.NotImplemented{Message: "If-Match cannot be combined with create-only or explicit-version writes"}
		}
		if err := s3.checkObjectIfMatchCurrent(ctx, bucket, object, opts, get, false); err != nil {
			return err
		}
	}
	if opts.MutationPrecondition != nil {
		return opts.MutationPrecondition(ctx, bucket, object, opts, get)
	}
	return nil
}

// checkObjectIfMatchCurrent evaluates the current live destination under the
// caller's write lock. Conditional writes keep the historical 404 result for a
// current delete marker; conditional deletion reports 412 instead.
func (s3 *Handler) checkObjectIfMatchCurrent(ctx context.Context, bucket, object string, opts types.ObjectOptions, get types.GetObjectInfoFn, deletePath bool) error {
	current, err := get(ctx, bucket, object, types.ObjectOptions{
		NoLock: true, Versioned: opts.Versioned, VersionSuspended: opts.VersionSuspended,
	})
	missing := types.IsErrObjectNotFound(types.ToObjectErr(err, bucket, object))
	if err != nil && !missing {
		return err
	}
	deleteMarker := current.DeleteMarker
	if deleteMarker && !deletePath {
		missing = true
	}
	if opts.IfMatch.Authorize != nil {
		authoritative := current
		if missing || (deletePath && deleteMarker) {
			authoritative = types.ObjectInfo{}
		}
		if err := opts.IfMatch.Authorize(authoritative); err != nil {
			return err
		}
	}
	if deletePath && deleteMarker {
		return types.PreConditionFailed{}
	}
	if missing {
		return types.ObjectNotFound{Bucket: bucket, Object: object}
	}
	// FS can synthesize metadata for files created outside the object API.
	// Its placeholder validator and directory entries are not authoritative
	// object snapshots, including for wildcard conditions and tag policies.
	if current.IsDir || current.ETag == "" || current.ETag == types.FSDefaultETag {
		return types.NotImplemented{Message: "If-Match requires authoritative current object metadata"}
	}
	// Historical compressed PUT responses and GET/HEAD validators are not
	// consistent. Do not guess which validator the client observed.
	if current.IsCompressed() {
		return types.NotImplemented{Message: "If-Match on a compressed current object is not supported"}
	}
	if opts.IfMatch.Any {
		return nil
	}
	visible, err := s3.objectIfMatchETag(bucket, object, current)
	if err != nil {
		return err
	}
	if visible != opts.IfMatch.ETag {
		return types.PreConditionFailed{}
	}
	return nil
}

// Resolve the validator exposed by native GET/HEAD without silently falling
// back to an encrypted storage ETag when key unsealing fails. Destination SSE
// headers describe the new object and must not select the current object's key.
func (s3 *Handler) objectIfMatchETag(bucket, object string, current types.ObjectInfo) (string, error) {
	if current.ETag == "" {
		return "", crypto.ErrObjectTampered
	}
	_, encrypted := crypto.IsEncrypted(current.UserDefined)
	if !encrypted || len(current.ETag) == 32 || crypto.IsMultiPart(current.UserDefined) {
		return current.ETag, nil
	}
	if crypto.SSEC.IsEncrypted(current.UserDefined) {
		// SSE-C exposes an opaque suffix, including on HEAD. No customer
		// decryption key is needed to compare this already-authorized tag.
		if len(current.ETag) < 32 {
			return "", crypto.ErrObjectTampered
		}
		if _, err := hex.DecodeString(current.ETag); err != nil {
			return "", crypto.ErrObjectTampered
		}
		return current.ETag[len(current.ETag)-32:], nil
	}
	keyBytes, err := s3.decryptObjectInfo(nil, bucket, object, current.UserDefined)
	if err != nil {
		return "", err
	}
	var key crypto.ObjectKey
	if len(keyBytes) != len(key) {
		return "", crypto.ErrObjectTampered
	}
	copy(key[:], keyBytes)
	return crypto.DecryptETag(key, current)
}
