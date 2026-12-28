// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

// decodedContentLength parses the streaming decoded length while preserving
// the existing missing-length and parse-error response mapping.
func (api *Handler) decodedContentLength(ctx context.Context, r *http.Request) (int64, APIError) {
	size := r.ContentLength
	if api.getRequestAuthType(r) == authTypeStreamingSigned {
		if sizeStr, ok := r.Header[xhttp.AmzDecodedContentLength]; ok {
			if sizeStr[0] == "" {
				return 0, api.errorCodes().ToAPIErr(ErrMissingContentLength)
			}
			parsed, err := strconv.ParseInt(sizeStr[0], 10, 64)
			if err != nil {
				return 0, api.toAPIError(ctx, err)
			}
			size = parsed
		}
	}
	if size == -1 {
		return 0, api.errorCodes().ToAPIErr(ErrMissingContentLength)
	}
	return size, APIError{}
}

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
