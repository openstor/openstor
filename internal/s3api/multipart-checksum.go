// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/openstor/openstor/internal/storage/multipart"
	"github.com/openstor/openstor/internal/storage/types"
	hashpkg "github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func validateLegacyMultipartCompletion(r *http.Request, info types.MultipartInfo, parts []types.CompletePart) APIErrorCode {
	if info.UserDefined[checksum.ChecksumMetadataKey] != "" {
		return ErrInvalidRequest
	}
	for _, part := range parts {
		if len(part.ChecksumDigests()) != 0 {
			return ErrInvalidRequest
		}
	}
	digestHeaders, code := checksumDigestHeaders(r.Header)
	if code != ErrNone {
		return code
	}
	if len(digestHeaders) != 0 {
		return ErrInvalidRequest
	}
	for _, header := range []string{amzChecksumType, amzChecksumAlgorithm, amzSDKChecksumAlgorithm, awsTrailerHeader, "x-amz-mp-object-size"} {
		if len(checksumHeaderValues(r.Header, header)) != 0 {
			return ErrInvalidRequest
		}
	}
	return ErrNone
}

func validateMultipartCompletion(r *http.Request, bucket, object, uploadID string, info types.MultipartInfo, parts []types.CompletePart, logicalSize int64) APIErrorCode {
	if info.UserDefined[checksum.PartStateMetadataKey] == "" {
		return validateLegacyMultipartCompletion(r, info, parts)
	}
	if values := checksumHeaderValues(r.Header, "x-amz-mp-object-size"); len(values) != 0 {
		if len(values) != 1 {
			return ErrInvalidRequest
		}
		declared, err := strconv.ParseInt(values[0], 10, 64)
		if err != nil || declared < 0 || declared != logicalSize {
			return ErrInvalidRequest
		}
	}
	for i, part := range parts {
		if i > 0 && part.PartNumber != parts[i-1].PartNumber+1 {
			return ErrInvalidPartOrder
		}
	}
	if _, _, err := multipart.Finalize(info.UserDefined, bucket, object, uploadID, parts); err != nil {
		var badDigest hashpkg.BadDigest
		if errors.As(err, &badDigest) {
			return ErrBadDigest
		}
		return ErrInvalidRequest
	}
	digestHeaders, code := checksumDigestHeaders(r.Header)
	if code != ErrNone {
		return code
	}
	if len(digestHeaders) > 1 {
		return ErrInvalidRequest
	}
	state, err := checksum.DecodePartState(info.UserDefined[checksum.PartStateMetadataKey])
	if err != nil {
		return ErrInvalidRequest
	}
	supplied := ""
	for algorithm, values := range digestHeaders {
		if algorithm != state.Algorithm || len(values) != 1 {
			return ErrInvalidRequest
		}
		supplied = values[0]
	}
	if err := multipart.ValidateClientFinal(info.UserDefined, parts, supplied); err != nil {
		return ErrBadDigest
	}
	return ErrNone
}
