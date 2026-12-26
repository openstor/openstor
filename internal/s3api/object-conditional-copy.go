// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/http"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// Conditional copy is a separate contract from create-only PUT/completion.
// It preserves source-copy preconditions and destination current-object
// preconditions; the two header families remain independent.
const conditionalCopyWritesHeader = "X-OpenStor-Conditional-Copy"

func (s3 *Handler) conditionalCopyWritesSupported() bool {
	return s3.Capabilities.ConditionalCopyWrites()
}

func (s3 *Handler) destinationCopyConditionUnsupported(r *http.Request, opts types.ObjectOptions) bool {
	return opts.VersionID != "" || r.URL.Query().Has(xhttp.VersionID) ||
		s3.hasAnyOpenStorSourceHeader(r.Header) ||
		len(r.Header.Values(xhttp.AmzBucketReplicationStatus)) != 0 ||
		len(r.Header.Values(xhttp.OpenStorForceDelete)) != 0
}

// Called after signature validation, before reading the source. Conditions
// belong to the destination; the existing copy-source headers remain separate.
func (s3 *Handler) setObjectCopyWriteConditions(r *http.Request, opts *types.ObjectOptions) APIErrorCode {
	ifMatchValues := r.Header.Values(xhttp.IfMatch)
	ifNoneMatchValues := r.Header.Values(xhttp.IfNoneMatch)
	if len(ifMatchValues) != 0 && len(ifNoneMatchValues) != 0 {
		return ErrInvalidRequest
	}
	if len(ifNoneMatchValues) != 0 {
		if len(ifNoneMatchValues) != 1 || ifNoneMatchValues[0] != "*" || !s3.conditionalCopyWritesSupported() {
			return ErrNotImplemented
		}
		if s3.destinationCopyConditionUnsupported(r, *opts) {
			return ErrNotImplemented
		}
		signedHeaders, code := s3.objectWriteSignedHeaders(r)
		if code != ErrNone {
			return code
		}
		if signedHeaders == nil {
			return ErrAccessDenied
		}
		if !s3.contains(signedHeaders, "if-none-match") {
			return ErrUnsignedHeaders
		}
		opts.RequireNewObject = true
		return ErrNone
	}
	if len(ifMatchValues) == 0 {
		return ErrNone
	}
	condition, code := s3.parseObjectIfMatch(ifMatchValues)
	if code != ErrNone {
		return code
	}
	if condition == nil || !s3.conditionalMatchWritesSupported() {
		return ErrNotImplemented
	}
	if s3.destinationCopyConditionUnsupported(r, *opts) {
		return ErrNotImplemented
	}
	if code = s3.requireSignedObjectIfMatch(r); code != ErrNone {
		return code
	}
	opts.IfMatch = condition
	return ErrNone
}

// Object-layer callers must not silently lose a destination condition through
// a metadata-only copy or a backend that does not implement this contract.
func (s3 *Handler) checkConditionalCopyOptions(opts types.ObjectOptions) error {
	if opts.IfMatch != nil && opts.RequireNewObject {
		return types.NotImplemented{}
	}
	if opts.IfMatch != nil && (!s3.conditionalMatchWritesSupported() || opts.VersionID != "") {
		return types.NotImplemented{}
	}
	if opts.RequireNewObject && (!s3.conditionalCopyWritesSupported() || opts.VersionID != "") {
		return types.NotImplemented{}
	}
	return nil
}
