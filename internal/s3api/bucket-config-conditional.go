// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
)

const (
	bucketConfigCapabilityHeader = "X-OpenStor-Bucket-Config"
	bucketConfigRevisionHeader   = "X-OpenStor-Config-Revision"
	bucketConfigIfMatchHeader    = "X-OpenStor-Config-If-Match"
	bucketConfigExistsHeader     = "X-OpenStor-Config-Exists"
)

func (s3 *Handler) bucketMetadataTransactionSupported(_ types.ObjectLayer) bool {
	return s3.Capabilities.BucketMetadataTransaction()
}

func (s3 *Handler) bucketMetadataErasureBackend(_ types.ObjectLayer) bool {
	return s3.Capabilities.BucketMetadataErasureBackend()
}

func (s3 *Handler) bucketConfigSupported(file string) bool {
	return s3.Capabilities.BucketConfigSupported(file)
}

// Called after authentication. Vendor headers are covered by SigV4's mandatory
// signed-header check, but V2 and anonymous policy grants cannot use this CAS.
func (s3 *Handler) bucketConfigCondition(r *http.Request, file string) (string, APIErrorCode) {
	values := r.Header.Values(bucketConfigIfMatchHeader)
	if len(values) == 0 {
		return "", ErrNone
	}
	if len(values) != 1 || len(values[0]) != 64 || strings.ToLower(values[0]) != values[0] {
		return "", ErrInvalidRequest
	}
	if _, err := hex.DecodeString(values[0]); err != nil {
		return "", ErrInvalidRequest
	}
	if s3.getRequestAuthType(r) != authTypeSigned {
		return "", ErrAccessDenied
	}
	signed, err := s3.parseSignV4(r.Header.Get("Authorization"), "", serviceS3)
	if err != ErrNone || !s3.contains(signed.SignedHeaders, strings.ToLower(bucketConfigIfMatchHeader)) {
		return "", ErrUnsignedHeaders
	}
	if !s3.bucketConfigSupported(file) {
		return "", ErrNotImplemented
	}
	return values[0], ErrNone
}

// ReadConfigWithRevision protects a fresh persistent read against legacy migration and
// updates too. Never calculate a revision from a possibly stale peer cache.

func (s3 *Handler) bucketConfigResponse(w http.ResponseWriter, revision string, exists bool) {
	w.Header().Set(bucketConfigCapabilityHeader, "v1")
	w.Header().Set(bucketConfigRevisionHeader, revision)
	if exists {
		w.Header().Set(bucketConfigExistsHeader, "true")
	} else {
		w.Header().Set(bucketConfigExistsHeader, "false")
	}
}

// Authentication and bucket existence have already been checked by the S3
// handler. Returning false preserves reads on legacy backends.
func (s3 *Handler) writeFreshBucketConfiguration(ctx context.Context, w http.ResponseWriter, r *http.Request, bucket, file string) bool {
	if !s3.bucketConfigSupported(file) {
		return false
	}
	data, revision, err := s3.Bucket.Metadata.ReadConfigWithRevision(ctx, bucket, file)
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return true
	}
	s3.bucketConfigResponse(w, revision, len(data) != 0)
	if len(data) == 0 {
		switch file {
		case bucketPolicyConfig:
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrNoSuchBucketPolicy), r.URL)
			return true
		case bucketLifecycleConfig:
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrNoSuchLifecycleConfiguration), r.URL)
			return true
		case bucketVersioningConfig:
			data = []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`)
		}
	}
	if file == bucketPolicyConfig {
		s3.writeSuccessResponseJSON(w, data)
	} else {
		s3.writeSuccessResponseXML(w, data)
	}
	return true
}

func (s3 *Handler) updateBucketConfiguration(ctx context.Context, w http.ResponseWriter, r *http.Request, bucket, file string, data []byte) bool {
	expected, code := s3.bucketConfigCondition(r, file)
	if code != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(code), r.URL)
		return false
	}
	commit, err := s3.Bucket.Metadata.UpdateConditional(ctx, bucket, file, data, expected)
	if err != nil {
		if errors.Is(err, bucketpkg.ErrBucketConfigInvalidState) {
			s3.writeErrorResponse(ctx, w, APIError{Code: "InvalidBucketState", Description: bucketpkg.ErrBucketConfigInvalidState.Error(), HTTPStatusCode: http.StatusConflict}, r.URL)
		} else {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		}
		return false
	}
	if s3.bucketConfigSupported(file) {
		s3.bucketConfigResponse(w, commit.Revision, commit.Exists)
	}

	return true
}
