// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	defaultObjectAttributesMaxParts = 1000
	maxObjectAttributesPartMarker   = 10000
)

// objectAttributesHeaderTokens returns every comma-separated value for a
// header, preserving duplicate and empty entries so validation can reject them.
func objectAttributesHeaderTokens(h http.Header, name string) ([]string, bool) {
	var tokens []string
	present := false
	for key, values := range h {
		if !strings.EqualFold(key, name) {
			continue
		}
		present = true
		for _, value := range values {
			for _, token := range strings.Split(value, ",") {
				tokens = append(tokens, strings.TrimSpace(token))
			}
		}
	}
	return tokens, present
}

func parseObjectAttributesSelection(h http.Header) (objectAttributesSelection, bool) {
	tokens, present := objectAttributesHeaderTokens(h, amzObjectAttributes)
	if !present || len(tokens) == 0 {
		return 0, false
	}
	var selection objectAttributesSelection
	seen := make(map[string]struct{}, len(tokens))
	for _, token := range tokens {
		if token == "" {
			return 0, false
		}
		if _, duplicate := seen[token]; duplicate {
			return 0, false
		}
		seen[token] = struct{}{}
		switch token {
		case "ETag":
			selection |= objectAttributeETag
		case "Checksum":
			selection |= objectAttributeChecksum
		case "ObjectParts":
			selection |= objectAttributeObjectParts
		case "StorageClass":
			selection |= objectAttributeStorageClass
		case "ObjectSize":
			selection |= objectAttributeObjectSize
		default:
			return 0, false
		}
	}
	return selection, selection != 0
}

// objectAttributesIntHeader returns (0, true) only for an absent header.
// Present-but-empty, multiple, ambiguous, and non-integer values are invalid.
func objectAttributesIntHeader(h http.Header, name string) (int, bool) {
	tokens, present := objectAttributesHeaderTokens(h, name)
	if !present {
		return 0, true
	}
	if len(tokens) != 1 || tokens[0] == "" {
		return 0, false
	}
	value, err := strconv.Atoi(tokens[0])
	if err != nil {
		return 0, false
	}
	return value, true
}

func parseObjectAttributesPagination(h http.Header) (maxParts, marker int, code APIErrorCode) {
	maxParts = defaultObjectAttributesMaxParts
	if value, ok := objectAttributesIntHeader(h, amzMaxParts); !ok || value < 0 {
		return 0, 0, ErrInvalidMaxParts
	} else if value > 0 {
		maxParts = value
	}
	if maxParts > defaultObjectAttributesMaxParts {
		maxParts = defaultObjectAttributesMaxParts
	}
	if value, ok := objectAttributesIntHeader(h, amzPartNumberMarker); !ok || value < 0 || value > maxObjectAttributesPartMarker {
		return 0, 0, ErrInvalidPartNumberMarker
	} else {
		marker = value
	}
	return maxParts, marker, ErrNone
}

func (s3 *Handler) setObjectAttributesDeleteMarkerHeaders(w http.ResponseWriter, objInfo types.ObjectInfo) {
	if !objInfo.ModTime.IsZero() {
		w.Header().Set(xhttp.LastModified, objInfo.ModTime.UTC().Format(http.TimeFormat))
	}
	if objInfo.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}
	if objInfo.DeleteMarker {
		w.Header()[xhttp.AmzDeleteMarker] = []string{"true"}
	}
}

// GetObjectAttributesHandler returns HeadObject/ListParts metadata as a single
// GetObjectAttributes XML response without streaming object bytes.
func (s3 *Handler) GetObjectAttributesHandler(w http.ResponseWriter, r *http.Request) {
	ctx := s3.newContext(r, w, "GetObjectAttributes")
	if sseErr := s3.rejectUnsupportedSSERequest(r); sseErr != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(sseErr), r.URL)
		return
	}
	defer s3.Logger.AuditLog(ctx, w, r, s3.mustGetClaimsFromToken(r))

	objectAPI := s3.ObjectAPI()
	if objectAPI == nil {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if crypto.S3.IsRequested(r.Header) {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrBadRequest), r.URL)
		return
	}
	if _, ok := crypto.IsRequested(r.Header); !objectAPI.IsEncryptionSupported() && ok {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrBadRequest), r.URL)
		return
	}

	bucket := s3.urlVar(r, "bucket")
	object, err := s3.unescapePath(s3.urlVar(r, "object"))
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}

	opts, err := s3.getOpts(ctx, r, bucket, object)
	if err != nil {
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
		return
	}
	selection, valid := parseObjectAttributesSelection(r.Header)
	if !valid {
		s3.writeErrorResponse(ctx, w, invalidS3Argument("The x-amz-object-attributes header must contain only unique ETag, Checksum, ObjectParts, StorageClass and ObjectSize values."), r.URL)
		return
	}
	maxParts, partNumberMarker, paginationCode := parseObjectAttributesPagination(r.Header)
	if paginationCode != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(paginationCode), r.URL)
		return
	}

	if authCode := s3.checkObjectAttributesAuthType(ctx, r, bucket, object, "", nil); authCode != ErrNone && authCode != ErrAccessDenied {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(authCode), r.URL)
		return
	}

	objInfo, lookupErr := objectAPI.GetObjectInfo(ctx, bucket, object, opts)
	if lookupErr != nil {
		authCode := s3.checkObjectAttributesAuthType(ctx, r, bucket, object, objInfo.UserTags, lookupErr)
		if objInfo.DeleteMarker {
			actionCode := s3.checkObjectAttributesAuthType(ctx, r, bucket, object, objInfo.UserTags, nil)
			if actionCode != ErrNone && actionCode != ErrAccessDenied {
				s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(actionCode), r.URL)
				return
			}
			if actionCode == ErrNone {
				if s3.toAPIError(ctx, lookupErr).Code == "NoSuchKey" &&
					s3.checkRequestAuthType(ctx, r, policy.ListBucketAction, bucket, "") != ErrNone {
					s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrAccessDenied), r.URL)
					return
				}
				s3.setObjectAttributesDeleteMarkerHeaders(w, objInfo)
				s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, lookupErr), r.URL)
				return
			}
		}
		if authCode != ErrNone {
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(authCode), r.URL)
			return
		}
		s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, lookupErr), r.URL)
		return
	}

	if authCode := s3.checkObjectAttributesAuthType(ctx, r, bucket, object, objInfo.UserTags, nil); authCode != ErrNone {
		s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(authCode), r.URL)
		return
	}

	if lc, lcErr := s3.Bucket.Lifecycle.Get(bucket); lcErr == nil {
		action := s3.EvalActionFromLifecycle(ctx, *lc, objInfo, false)
		if action == lifecycle.DeleteAction || action == lifecycle.DeleteVersionAction {
			s3.Bucket.Expiry.QueueExpiryTask(objInfo, action == lifecycle.DeleteVersionAction)
			s3.writeErrorResponse(ctx, w, s3.errorCodes().ToAPIErr(ErrNoSuchKey), r.URL)
			return
		}
	}

	if objectAPI.IsEncryptionSupported() {
		if _, err = s3.DecryptObjectInfo(&objInfo, r); err != nil {
			s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
			return
		}
		switch kind, _ := crypto.IsEncrypted(objInfo.UserDefined); kind {
		case crypto.S3:
			w.Header().Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		case crypto.SSEC:
			if _, err = crypto.SSEC.UnsealObjectKey(r.Header, objInfo.UserDefined, bucket, object); err != nil {
				s3.writeErrorResponse(ctx, w, s3.toAPIError(ctx, err), r.URL)
				return
			}
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerAlgorithm))
			w.Header().Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, r.Header.Get(xhttp.AmzServerSideEncryptionCustomerKeyMD5))
		}
	}

	response, responseErr := s3.buildObjectAttributesResponse(objInfo, selection, maxParts, partNumberMarker)
	if responseErr != nil {
		s3.writeErrorResponse(ctx, w, responseErr.apiError(s3), r.URL)
		return
	}
	if !objInfo.ModTime.IsZero() {
		w.Header().Set(xhttp.LastModified, objInfo.ModTime.UTC().Format(http.TimeFormat))
	}
	if objInfo.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}
	// Deliberately never set xhttp.ETag: the OpenStor SDK interprets an HTTP
	// ETag on this operation as an unsupported endpoint response.
	s3.writeSuccessResponseXML(w, s3.encodeResponse(response))
}

type objectAttributesInternalError struct {
	err error
}

func (e objectAttributesInternalError) apiError(s3 *Handler) APIError {
	if e.err != nil {
		s3.Logger.LogIf(context.Background(), e.err)
	}
	return s3.errorCodes().ToAPIErr(ErrInternalError)
}

func objectAttributesLogicalSize(objInfo types.ObjectInfo) (int64, error) {
	return crypto.GetActualSize(objInfo)
}

func objectAttributesPartSize(objInfo types.ObjectInfo, part types.ObjectPartInfo) int64 {
	if part.ActualSize != 0 || part.Size == 0 {
		return part.ActualSize
	}
	if objInfo.IsCompressed() {
		return part.ActualSize
	}
	if _, encrypted := crypto.IsEncrypted(objInfo.UserDefined); encrypted {
		return part.ActualSize
	}
	// Legacy plaintext metadata without ActualSize still records the logical
	// part size in Size.
	return part.Size
}

func objectAttributesChecksumDigest(meta checksum.ChecksumMetadata) string {
	digest := meta.Digest
	if meta.Type == checksum.COMPOSITE {
		if separator := strings.LastIndexByte(digest, '-'); separator > 0 {
			digest = digest[:separator]
		}
	}
	return digest
}

func setObjectAttributesChecksumValue(algorithm checksum.Algorithm, digest string, assign func(field string)) {
	switch algorithm {
	case checksum.CRC32:
		assign("CRC32")
	case checksum.CRC32C:
		assign("CRC32C")
	case checksum.CRC64NVME:
		assign("CRC64NVME")
	case checksum.SHA1:
		assign("SHA1")
	case checksum.SHA256:
		assign("SHA256")
	case checksum.SHA512:
		assign("SHA512")
	case checksum.MD5:
		assign("MD5")
	case checksum.XXHASH3:
		assign("XXHASH3")
	case checksum.XXHASH64:
		assign("XXHASH64")
	case checksum.XXHASH128:
		assign("XXHASH128")
	}
}

func objectAttributesChecksumResponse(meta checksum.ChecksumMetadata) *GetObjectAttributesChecksum {
	digest := objectAttributesChecksumDigest(meta)
	response := &GetObjectAttributesChecksum{ChecksumType: meta.Type.String()}
	setObjectAttributesChecksumValue(meta.Algorithm, digest, func(field string) {
		switch field {
		case "CRC32":
			response.ChecksumCRC32 = digest
		case "CRC32C":
			response.ChecksumCRC32C = digest
		case "CRC64NVME":
			response.ChecksumCRC64NVME = digest
		case "SHA1":
			response.ChecksumSHA1 = digest
		case "SHA256":
			response.ChecksumSHA256 = digest
		case "SHA512":
			response.ChecksumSHA512 = digest
		case "MD5":
			response.ChecksumMD5 = digest
		case "XXHASH3":
			response.ChecksumXXHASH3 = digest
		case "XXHASH64":
			response.ChecksumXXHASH64 = digest
		case "XXHASH128":
			response.ChecksumXXHASH128 = digest
		}
	})
	return response
}

func setObjectAttributesPartChecksum(part *GetObjectAttributesPart, algorithm checksum.Algorithm, digest string) {
	setObjectAttributesChecksumValue(algorithm, digest, func(field string) {
		switch field {
		case "CRC32":
			part.ChecksumCRC32 = digest
		case "CRC32C":
			part.ChecksumCRC32C = digest
		case "CRC64NVME":
			part.ChecksumCRC64NVME = digest
		case "SHA1":
			part.ChecksumSHA1 = digest
		case "SHA256":
			part.ChecksumSHA256 = digest
		case "SHA512":
			part.ChecksumSHA512 = digest
		case "MD5":
			part.ChecksumMD5 = digest
		case "XXHASH3":
			part.ChecksumXXHASH3 = digest
		case "XXHASH64":
			part.ChecksumXXHASH64 = digest
		case "XXHASH128":
			part.ChecksumXXHASH128 = digest
		}
	})
}

func objectAttributesDigestMap(parts []checksum.PartChecksum) map[int]string {
	digests := make(map[int]string, len(parts))
	for _, part := range parts {
		digests[part.Number] = base64.StdEncoding.EncodeToString(part.Digest)
	}
	return digests
}

func validateObjectAttributesPartStateParts(objInfo types.ObjectInfo, stateParts []checksum.PartChecksum) error {
	if len(stateParts) != len(objInfo.Parts) {
		return errObjectAttributesChecksumMismatch
	}
	byNumber := make(map[int]checksum.PartChecksum, len(stateParts))
	for _, part := range stateParts {
		byNumber[part.Number] = part
	}
	matched := make(map[int]struct{}, len(stateParts))
	for _, part := range objInfo.Parts {
		statePart, ok := byNumber[part.Number]
		if !ok {
			return errObjectAttributesChecksumMismatch
		}
		if _, duplicate := matched[part.Number]; duplicate {
			return errObjectAttributesChecksumMismatch
		}
		if statePart.Size != objectAttributesPartSize(objInfo, part) {
			return errObjectAttributesChecksumMismatch
		}
		matched[part.Number] = struct{}{}
	}
	if len(matched) != len(stateParts) {
		return errObjectAttributesChecksumMismatch
	}
	return nil
}

func validateObjectAttributesPreservedPartState(logicalSize int64, metadata checksum.ChecksumMetadata, state checksum.PartState) ([]types.ObjectPartInfo, error) {
	if logicalSize < 0 || len(state.Parts) == 0 {
		return nil, errObjectAttributesChecksumMismatch
	}
	if state.Algorithm != metadata.Algorithm || state.Type != metadata.Type {
		return nil, errObjectAttributesChecksumMismatch
	}
	parts := make([]types.ObjectPartInfo, len(state.Parts))
	var total int64
	for index, part := range state.Parts {
		if part.Number != index+1 || part.Size < 0 || part.Size > logicalSize-total {
			return nil, errObjectAttributesChecksumMismatch
		}
		total += part.Size
		parts[index] = types.ObjectPartInfo{Number: part.Number, Size: part.Size, ActualSize: part.Size}
	}
	if total != logicalSize {
		return nil, errObjectAttributesChecksumMismatch
	}
	var (
		computed string
		err      error
	)
	switch metadata.Type {
	case checksum.COMPOSITE:
		computed, err = state.Algorithm.Composite(state.Parts)
	case checksum.FULL_OBJECT:
		computed, err = state.Algorithm.FullObject(state.Parts)
	default:
		return nil, errObjectAttributesChecksumMismatch
	}
	if err != nil || computed != metadata.Digest {
		return nil, errObjectAttributesChecksumMismatch
	}
	return parts, nil
}

func objectAttributesChecksumState(objInfo types.ObjectInfo, rawPartState string, metadata checksum.ChecksumMetadata, state checksum.PartState, hasState bool) (map[int]string, []types.ObjectPartInfo, error) {
	logicalSize, err := objectAttributesLogicalSize(objInfo)
	if err != nil {
		return nil, nil, err
	}
	if marker := copyMetadataValue(objInfo.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
		if !hasState || rawPartState == "" || marker != checksum.LogicalPartStateMarker(rawPartState) {
			return nil, nil, errObjectAttributesChecksumMismatch
		}
		if len(state.Parts) > 1 {
			encodedIdentity := copyMetadataValue(objInfo.UserDefined, checksum.UploadIdentityMetadataKey)
			if encodedIdentity == "" {
				return nil, nil, errObjectAttributesChecksumMismatch
			}
			identity, err := checksum.DecodeUploadIdentity(encodedIdentity)
			if err != nil || !identity.Completed || identity.Bucket != objInfo.Bucket || identity.Object != objInfo.Name {
				return nil, nil, errObjectAttributesChecksumMismatch
			}
		}
		if len(objInfo.Parts) > 1 {
			if err := validateObjectAttributesPartStateParts(objInfo, state.Parts); err != nil {
				return nil, nil, err
			}
		} else if len(objInfo.Parts) == 1 {
			part := objInfo.Parts[0]
			if part.Number != 1 || objectAttributesPartSize(objInfo, part) != logicalSize {
				return nil, nil, errObjectAttributesChecksumMismatch
			}
		}
		logicalParts, err := validateObjectAttributesPreservedPartState(logicalSize, metadata, state)
		if err != nil {
			return nil, nil, err
		}
		return objectAttributesDigestMap(state.Parts), logicalParts, nil
	}
	switch metadata.Type {
	case checksum.COMPOSITE:
		if !hasState {
			return nil, nil, errObjectAttributesChecksumMismatch
		}
		if state.Algorithm != metadata.Algorithm || state.Type != metadata.Type {
			return nil, nil, errObjectAttributesChecksumMismatch
		}
		if err := validateObjectAttributesPartStateParts(objInfo, state.Parts); err != nil {
			return nil, nil, err
		}
		computed, err := state.Algorithm.Composite(state.Parts)
		if err != nil || computed != metadata.Digest {
			return nil, nil, errObjectAttributesChecksumMismatch
		}
		return objectAttributesDigestMap(state.Parts), objInfo.Parts, nil
	case checksum.FULL_OBJECT:
		if hasState {
			if state.Algorithm != metadata.Algorithm || state.Type != metadata.Type {
				return nil, nil, errObjectAttributesChecksumMismatch
			}
			if len(objInfo.Parts) == 0 {
				if len(state.Parts) != 1 || state.Parts[0].Number != 1 || state.Parts[0].Size != logicalSize {
					return nil, nil, errObjectAttributesChecksumMismatch
				}
			} else if err := validateObjectAttributesPartStateParts(objInfo, state.Parts); err != nil {
				return nil, nil, err
			}
			computed, err := state.Algorithm.FullObject(state.Parts)
			if err != nil || computed != metadata.Digest {
				return nil, nil, errObjectAttributesChecksumMismatch
			}
			return objectAttributesDigestMap(state.Parts), objInfo.Parts, nil
		}
		if len(objInfo.Parts) > 1 {
			return nil, nil, errObjectAttributesChecksumMismatch
		}
		if len(objInfo.Parts) == 1 {
			part := objInfo.Parts[0]
			if part.Number != 1 || objectAttributesPartSize(objInfo, part) != logicalSize {
				return nil, nil, errObjectAttributesChecksumMismatch
			}
		}
		// A completed upload identity can only belong to a checksummed
		// multipart destination (or a converted single-part copy), so missing
		// part state fails closed even when the backend persists no boundaries.
		if metadata.Algorithm.SupportsFullObject() &&
			copyMetadataValue(objInfo.UserDefined, checksum.UploadIdentityMetadataKey) != "" {
			return nil, nil, errObjectAttributesChecksumMismatch
		}
		if len(objInfo.Parts) == 1 {
			return map[int]string{objInfo.Parts[0].Number: metadata.Digest}, objInfo.Parts, nil
		}
		return map[int]string{}, objInfo.Parts, nil
	default:
		return nil, nil, errObjectAttributesChecksumMismatch
	}
}

func (s3 *Handler) buildObjectAttributesResponse(objInfo types.ObjectInfo, selection objectAttributesSelection, maxParts, partNumberMarker int) (GetObjectAttributesResponse, *objectAttributesInternalError) {
	var response GetObjectAttributesResponse

	var checksumMeta checksum.ChecksumMetadata
	var partState checksum.PartState
	hasAdditionalChecksum := false
	hasPartState := false
	rawPartState := ""
	partDigests := map[int]string{}
	logicalParts := objInfo.Parts
	if selection.has(objectAttributeChecksum) || selection.has(objectAttributeObjectParts) {
		if encoded := copyMetadataValue(objInfo.UserDefined, checksum.ChecksumMetadataKey); encoded != "" {
			decoded, err := checksum.DecodeChecksumMetadata(encoded)
			if err != nil {
				return response, &objectAttributesInternalError{err: err}
			}
			checksumMeta = decoded
			hasAdditionalChecksum = true
		}
		if encoded := copyMetadataValue(objInfo.UserDefined, checksum.PartStateMetadataKey); encoded != "" {
			decoded, err := checksum.DecodePartState(encoded)
			if err != nil {
				return response, &objectAttributesInternalError{err: err}
			}
			partState = decoded
			hasPartState = true
			rawPartState = encoded
		}
		markerPresent := copyMetadataValue(objInfo.UserDefined, checksum.LogicalPartStateMetadataKey) != ""
		if (hasPartState || markerPresent) && !hasAdditionalChecksum {
			return response, &objectAttributesInternalError{err: errObjectAttributesChecksumMismatch}
		}
		if hasAdditionalChecksum {
			var err error
			partDigests, logicalParts, err = objectAttributesChecksumState(objInfo, rawPartState, checksumMeta, partState, hasPartState)
			if err != nil {
				return response, &objectAttributesInternalError{err: err}
			}
		}
	}

	if selection.has(objectAttributeChecksum) && hasAdditionalChecksum {
		response.Checksum = objectAttributesChecksumResponse(checksumMeta)
	}
	if selection.has(objectAttributeETag) {
		response.ETag = objInfo.ETag
	}
	if selection.has(objectAttributeObjectSize) {
		size, err := objectAttributesLogicalSize(objInfo)
		if err != nil {
			return response, &objectAttributesInternalError{err: err}
		}
		response.ObjectSize = &size
	}
	if selection.has(objectAttributeStorageClass) {
		response.StorageClass = objInfo.StorageClass
		if response.StorageClass == "" {
			response.StorageClass = globalOpenStorDefaultStorageClass
		}
	}
	if selection.has(objectAttributeObjectParts) {
		parts := &GetObjectAttributesParts{
			PartsCount:       len(logicalParts),
			PartNumberMarker: partNumberMarker,
			MaxParts:         maxParts,
		}
		eligible := make([]types.ObjectPartInfo, 0, len(logicalParts))
		for _, part := range logicalParts {
			if part.Number > partNumberMarker {
				eligible = append(eligible, part)
			}
		}
		pageCount := len(eligible)
		if pageCount > maxParts {
			pageCount = maxParts
		}
		if len(eligible) > pageCount {
			parts.IsTruncated = true
			if pageCount > 0 {
				parts.NextPartNumberMarker = eligible[pageCount-1].Number
			}
		}
		if hasAdditionalChecksum {
			parts.Parts = make([]GetObjectAttributesPart, 0, pageCount)
			for _, part := range eligible[:pageCount] {
				item := GetObjectAttributesPart{
					PartNumber: part.Number,
					Size:       objectAttributesPartSize(objInfo, part),
				}
				if digest, ok := partDigests[part.Number]; ok {
					setObjectAttributesPartChecksum(&item, checksumMeta.Algorithm, digest)
				}
				parts.Parts = append(parts.Parts, item)
			}
		}
		response.ObjectParts = parts
	}
	return response, nil
}

var errObjectAttributesChecksumMismatch = errors.New("checksum metadata does not match part checksum state")
