// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/http"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// Conditional copy is a separate contract from create-only PUT/completion.
// It preserves source-copy preconditions and creates only a missing target.
const conditionalCopyWritesHeader = "X-OpenStor-Conditional-Copy"

func (s3 *Handler) conditionalCopyWritesSupported() bool {
	return s3.Capabilities.ConditionalCopyWrites()
}

// Called after signature validation, before reading the source. Conditions
// belong to the destination; the existing copy-source headers remain separate.
func (s3 *Handler) setObjectCopyWriteConditions(r *http.Request, opts *types.ObjectOptions) APIErrorCode {
	if len(r.Header.Values(xhttp.IfMatch)) != 0 {
		return ErrNotImplemented
	}
	values := r.Header.Values(xhttp.IfNoneMatch)
	if len(values) == 0 {
		return ErrNone
	}
	if len(values) != 1 || values[0] != "*" || !s3.conditionalCopyWritesSupported() {
		return ErrNotImplemented
	}
	if opts.VersionID != "" || r.URL.Query().Has(xhttp.VersionID) || s3.hasAnyOpenStorSourceHeader(r.Header) {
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

// Object-layer callers must not silently lose a destination condition through
// a metadata-only copy or a backend that does not implement this contract.
func (s3 *Handler) checkConditionalCopyOptions(opts types.ObjectOptions) error {
	if opts.IfMatch != nil || opts.RequireNewObject && (!s3.conditionalCopyWritesSupported() || opts.VersionID != "") {
		return types.NotImplemented{}
	}
	return nil
}
