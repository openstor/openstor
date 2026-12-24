// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package cmd

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"

	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/fs"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

const (
	bucketConfigCapabilityHeader = "X-OpenStor-Bucket-Config"
	bucketConfigRevisionHeader   = "X-OpenStor-Config-Revision"
	bucketConfigIfMatchHeader    = "X-OpenStor-Config-If-Match"
	bucketConfigExistsHeader     = "X-OpenStor-Config-Exists"
)

func bucketMetadataTransactionSupported(object types.ObjectLayer) bool {
	switch object.(type) {
	case *fs.FSObjects, *xl.ErasureServerPools:
		return true
	default:
		return false
	}
}

func bucketMetadataErasureBackend(object types.ObjectLayer) bool {
	_, ok := object.(*xl.ErasureServerPools)
	return ok
}

func bucketConfigSupported(file string) bool {
	switch obj := newObjectLayerFn().(type) {
	case *fs.FSObjects:
		return file == bucketPolicyConfig || file == bucketLifecycleConfig
	case *xl.ErasureServerPools:
		return obj.SinglePool() && (file == bucketPolicyConfig || file == bucketLifecycleConfig || file == bucketVersioningConfig)
	default:
		return false
	}
}

// Called after authentication. Vendor headers are covered by SigV4's mandatory
// signed-header check, but V2 and anonymous policy grants cannot use this CAS.
func bucketConfigCondition(r *http.Request, file string) (string, APIErrorCode) {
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
	if getRequestAuthType(r) != authTypeSigned {
		return "", ErrAccessDenied
	}
	signed, err := parseSignV4(r.Header.Get("Authorization"), "", serviceS3)
	if err != ErrNone || !contains(signed.SignedHeaders, strings.ToLower(bucketConfigIfMatchHeader)) {
		return "", ErrUnsignedHeaders
	}
	if !bucketConfigSupported(file) {
		return "", ErrNotImplemented
	}
	return values[0], ErrNone
}

// ReadConfigWithRevision protects a fresh persistent read against legacy migration and
// updates too. Never calculate a revision from a possibly stale peer cache.

func bucketConfigResponse(w http.ResponseWriter, revision string, exists bool) {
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
func writeFreshBucketConfiguration(ctx context.Context, w http.ResponseWriter, r *http.Request, bucket, file string) bool {
	if !bucketConfigSupported(file) {
		return false
	}
	data, revision, err := globalBucketMetadataSys.ReadConfigWithRevision(ctx, bucket, file)
	if err != nil {
		writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		return true
	}
	bucketConfigResponse(w, revision, len(data) != 0)
	if len(data) == 0 {
		switch file {
		case bucketPolicyConfig:
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNoSuchBucketPolicy), r.URL)
			return true
		case bucketLifecycleConfig:
			writeErrorResponse(ctx, w, errorCodes.ToAPIErr(ErrNoSuchLifecycleConfiguration), r.URL)
			return true
		case bucketVersioningConfig:
			data = []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></VersioningConfiguration>`)
		}
	}
	if file == bucketPolicyConfig {
		writeSuccessResponseJSON(w, data)
	} else {
		writeSuccessResponseXML(w, data)
	}
	return true
}

func updateBucketConfiguration(ctx context.Context, w http.ResponseWriter, r *http.Request, bucket, file string, data []byte) bool {
	expected, code := bucketConfigCondition(r, file)
	if code != ErrNone {
		writeErrorResponse(ctx, w, errorCodes.ToAPIErr(code), r.URL)
		return false
	}
	commit, err := globalBucketMetadataSys.UpdateConditional(ctx, bucket, file, data, expected)
	if err != nil {
		if errors.Is(err, bucketpkg.ErrBucketConfigInvalidState) {
			writeErrorResponse(ctx, w, APIError{Code: "InvalidBucketState", Description: bucketpkg.ErrBucketConfigInvalidState.Error(), HTTPStatusCode: http.StatusConflict}, r.URL)
		} else {
			writeErrorResponse(ctx, w, toAPIError(ctx, err), r.URL)
		}
		return false
	}
	if bucketConfigSupported(file) {
		bucketConfigResponse(w, commit.Revision, commit.Exists)
	}

	return true
}
