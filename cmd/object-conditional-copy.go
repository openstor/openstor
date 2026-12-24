// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"net/http"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// Conditional copy is a separate contract from create-only PUT/completion.
// It preserves source-copy preconditions and creates only a missing target.
const conditionalCopyWritesHeader = "X-OpenStor-Conditional-Copy"

func conditionalCopyWritesSupported() bool {
	// Cached sources and deferred writes cannot participate in the same
	// origin-lock contract. Remote placement needs separate acceptance.
	return !globalIsDistErasure && conditionalWritesSupported()
}

// Called after signature validation, before reading the source. Conditions
// belong to the destination; the existing copy-source headers remain separate.
func setObjectCopyWriteConditions(r *http.Request, opts *types.ObjectOptions) APIErrorCode {
	if len(r.Header.Values(xhttp.IfMatch)) != 0 {
		return ErrNotImplemented
	}
	values := r.Header.Values(xhttp.IfNoneMatch)
	if len(values) == 0 {
		return ErrNone
	}
	if len(values) != 1 || values[0] != "*" || !conditionalCopyWritesSupported() {
		return ErrNotImplemented
	}
	if opts.VersionID != "" || r.URL.Query().Has(xhttp.VersionID) || hasAnyOpenStorSourceHeader(r.Header) {
		return ErrNotImplemented
	}
	signedHeaders, code := objectWriteSignedHeaders(r)
	if code != ErrNone {
		return code
	}
	if signedHeaders == nil {
		return ErrAccessDenied
	}
	if !contains(signedHeaders, "if-none-match") {
		return ErrUnsignedHeaders
	}
	opts.RequireNewObject = true
	return ErrNone
}

// Object-layer callers must not silently lose a destination condition through
// a metadata-only copy or a backend that does not implement this contract.
func checkConditionalCopyOptions(opts types.ObjectOptions) error {
	if opts.IfMatch != nil || opts.RequireNewObject && (!conditionalCopyWritesSupported() || opts.VersionID != "") {
		return types.NotImplemented{}
	}
	return nil
}
