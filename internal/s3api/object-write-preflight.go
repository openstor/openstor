// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"net/http"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// validateObjectWriteLayer preserves the shared write preflight ordering:
// an uninitialized object layer wins over unsupported encryption, and an
// unsupported encryption request wins over request-specific validation.
func validateObjectWriteLayer(r *http.Request, objectAPI types.ObjectLayer) APIErrorCode {
	if objectAPI == nil {
		return ErrServerNotInitialized
	}
	if _, ok := crypto.IsRequested(r.Header); ok && !objectAPI.IsEncryptionSupported() {
		return ErrNotImplemented
	}
	return ErrNone
}

// applyBucketDefaultSSE injects the bucket-default SSE-S3 header only when
// the bucket configuration lookup succeeds and the request is not SSE-C.
func (api *Handler) applyBucketDefaultSSE(bucket string, header http.Header) {
	if _, err := api.Bucket.SSEConfig.Get(bucket); err != nil {
		return
	}
	if crypto.SSEC.IsRequested(header) {
		return
	}
	header.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
}
