/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017 MinIO, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package s3api

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	amzObjectAttributes = "X-Amz-Object-Attributes"
	amzMaxParts         = "X-Amz-Max-Parts"
	amzPartNumberMarker = "X-Amz-Part-Number-Marker"
)

// Returns a hexadecimal representation of time at the
// time response is sent to the client.
func (s3 *Handler) mustGetRequestID(t time.Time) string {
	return fmt.Sprintf("%X", t.UnixNano())
}

// Write http common headers
func (s3 *Handler) setCommonHeaders(w http.ResponseWriter) {
	// Set the "Server" http header.
	w.Header().Set(xhttp.ServerInfo, "OpenStor")
	if s3.conditionalWritesSupported() {
		w.Header().Set(conditionalWritesHeader, "v1")
	}
	if s3.conditionalMatchWritesSupported() {
		w.Header().Set(conditionalMatchWritesHeader, "v1")
	}
	if s3.conditionalCopyWritesSupported() {
		w.Header().Set(conditionalCopyWritesHeader, "v1")
	}
	if s3.conditionalDeleteSupported() {
		w.Header().Set(conditionalDeleteHeader, "v1")
	}

	// Set `x-amz-bucket-region` only if region is set on the server
	// by default openstor uses an empty region.
	if region := s3.Config.ServerRegion; region != "" {
		w.Header().Set(xhttp.AmzBucketRegion, region)
	}
	w.Header().Set(xhttp.AcceptRanges, "bytes")

	// Remove sensitive information
	crypto.RemoveSensitiveHeaders(w.Header())
}

// Encodes the response headers into XML format.
func (s3 *Handler) encodeResponse(response interface{}) []byte {
	var bytesBuffer bytes.Buffer
	bytesBuffer.WriteString(xml.Header)
	e := xml.NewEncoder(&bytesBuffer)
	e.Encode(response)
	return bytesBuffer.Bytes()
}

// Encodes the response headers into JSON format.
func (s3 *Handler) encodeResponseJSON(response interface{}) []byte {
	var bytesBuffer bytes.Buffer
	e := json.NewEncoder(&bytesBuffer)
	e.Encode(response)
	return bytesBuffer.Bytes()
}

// Write parts count
func (s3 *Handler) setPartsCountHeaders(w http.ResponseWriter, objInfo types.ObjectInfo) {
	if strings.Contains(objInfo.ETag, "-") && len(objInfo.Parts) > 0 {
		w.Header()[xhttp.AmzMpPartsCount] = []string{strconv.Itoa(len(objInfo.Parts))}
	}
}

func (s3 *Handler) consoleVersionAuthorizationSupported() bool {
	return s3.newObjectLayerFn() != nil && s3.Capabilities.ConsoleVersionAuthorization()
}

func parseChecksumMode(header http.Header) (enabled bool, valid bool) {
	values := checksumHeaderValues(header, "x-amz-checksum-mode")
	if len(values) == 0 {
		return false, true
	}
	if len(values) != 1 || !strings.EqualFold(values[0], "ENABLED") {
		return false, false
	}
	return true, true
}

func invalidChecksumModeError() APIError {
	return invalidS3Argument("Value for x-amz-checksum-mode is invalid.")
}

func readObjectChecksumMetadata(objInfo types.ObjectInfo) (checksum.ChecksumMetadata, bool, error) {
	encoded := types.MetadataValueFold(objInfo.UserDefined, checksum.ChecksumMetadataKey)
	if encoded == "" {
		return checksum.ChecksumMetadata{}, false, nil
	}
	metadata, err := checksum.DecodeChecksumMetadata(encoded)
	if err != nil {
		return checksum.ChecksumMetadata{}, false, err
	}
	return metadata, true, nil
}

func decodeObjectPartState(objInfo types.ObjectInfo) (raw string, state checksum.PartState, has bool, err error) {
	raw = types.MetadataValueFold(objInfo.UserDefined, checksum.PartStateMetadataKey)
	if raw == "" {
		return "", checksum.PartState{}, false, nil
	}
	state, err = checksum.DecodePartState(raw)
	if err != nil {
		return "", checksum.PartState{}, false, err
	}
	return raw, state, true, nil
}

func validateLogicalPartStateBinding(objInfo types.ObjectInfo, rawPartState string, state checksum.PartState, hasState bool) error {
	marker := types.MetadataValueFold(objInfo.UserDefined, checksum.LogicalPartStateMetadataKey)
	if marker == "" {
		return nil
	}
	if !hasState || rawPartState == "" || marker != checksum.LogicalPartStateMarker(rawPartState) {
		return errObjectAttributesChecksumMismatch
	}
	if len(state.Parts) > 1 {
		encodedIdentity := types.MetadataValueFold(objInfo.UserDefined, checksum.UploadIdentityMetadataKey)
		if encodedIdentity == "" {
			return errObjectAttributesChecksumMismatch
		}
		identity, err := checksum.DecodeUploadIdentity(encodedIdentity)
		if err != nil || !identity.Completed || identity.Bucket != objInfo.Bucket || identity.Object != objInfo.Name {
			return errObjectAttributesChecksumMismatch
		}
	}
	return nil
}

func validateChecksumStatePartSequence(parts []checksum.PartChecksum) error {
	if len(parts) == 0 {
		return errObjectAttributesChecksumMismatch
	}
	for index, part := range parts {
		if part.Number != index+1 {
			return errObjectAttributesChecksumMismatch
		}
	}
	return nil
}

func validateChecksumStateDigestAndSequence(metadata checksum.ChecksumMetadata, state checksum.PartState) error {
	if state.Algorithm != metadata.Algorithm || state.Type != metadata.Type {
		return errObjectAttributesChecksumMismatch
	}
	if err := validateChecksumStatePartSequence(state.Parts); err != nil {
		return err
	}
	var (
		computed string
		err      error
	)
	switch metadata.Type {
	case checksum.COMPOSITE:
		computed, err = metadata.Algorithm.Composite(state.Parts)
	case checksum.FULL_OBJECT:
		computed, err = metadata.Algorithm.FullObject(state.Parts)
	default:
		return errObjectAttributesChecksumMismatch
	}
	if err != nil || computed != metadata.Digest {
		return errObjectAttributesChecksumMismatch
	}
	return nil
}

func validateChecksumStateLogicalSize(state checksum.PartState, logicalSize int64) error {
	if logicalSize < 0 {
		return errObjectAttributesChecksumMismatch
	}
	var total int64
	for _, part := range state.Parts {
		if part.Size < 0 || part.Size > logicalSize-total {
			return errObjectAttributesChecksumMismatch
		}
		total += part.Size
	}
	if total != logicalSize {
		return errObjectAttributesChecksumMismatch
	}
	return nil
}

// validateListingObjectChecksum validates authoritative stored checksum metadata
// without projecting listing-specific ObjectInfo.Parts shapes onto full state.
func validateListingObjectChecksum(objInfo types.ObjectInfo) (checksum.ChecksumMetadata, bool, error) {
	metadata, hasMetadata, err := readObjectChecksumMetadata(objInfo)
	if err != nil {
		return checksum.ChecksumMetadata{}, false, err
	}
	rawState, state, hasState, err := decodeObjectPartState(objInfo)
	if err != nil {
		return checksum.ChecksumMetadata{}, false, err
	}
	marker := types.MetadataValueFold(objInfo.UserDefined, checksum.LogicalPartStateMetadataKey)
	if !hasMetadata {
		if hasState || marker != "" {
			return checksum.ChecksumMetadata{}, false, errObjectAttributesChecksumMismatch
		}
		return checksum.ChecksumMetadata{}, false, nil
	}
	if err := validateLogicalPartStateBinding(objInfo, rawState, state, hasState); err != nil {
		return checksum.ChecksumMetadata{}, false, err
	}
	switch metadata.Type {
	case checksum.COMPOSITE:
		if !hasState {
			return checksum.ChecksumMetadata{}, false, errObjectAttributesChecksumMismatch
		}
		if err := validateChecksumStateDigestAndSequence(metadata, state); err != nil {
			return checksum.ChecksumMetadata{}, false, err
		}
		if err := validateChecksumStateLogicalSize(state, objInfo.Size); err != nil {
			return checksum.ChecksumMetadata{}, false, err
		}
	case checksum.FULL_OBJECT:
		if hasState {
			if err := validateChecksumStateDigestAndSequence(metadata, state); err != nil {
				return checksum.ChecksumMetadata{}, false, err
			}
			if err := validateChecksumStateLogicalSize(state, objInfo.Size); err != nil {
				return checksum.ChecksumMetadata{}, false, err
			}
		} else if marker != "" || (metadata.Algorithm.SupportsFullObject() &&
			types.MetadataValueFold(objInfo.UserDefined, checksum.UploadIdentityMetadataKey) != "") {
			return checksum.ChecksumMetadata{}, false, errObjectAttributesChecksumMismatch
		}
	default:
		return checksum.ChecksumMetadata{}, false, errObjectAttributesChecksumMismatch
	}
	return metadata, true, nil
}

func validateGetPartChecksumState(objInfo types.ObjectInfo, completed bool) (state checksum.PartState, hasState bool, err error) {
	rawState, state, hasState, err := decodeObjectPartState(objInfo)
	if err != nil {
		return checksum.PartState{}, false, err
	}
	metadata, hasMetadata, err := readObjectChecksumMetadata(objInfo)
	if err != nil {
		return checksum.PartState{}, false, err
	}
	marker := types.MetadataValueFold(objInfo.UserDefined, checksum.LogicalPartStateMetadataKey)
	if !hasMetadata {
		if marker != "" || (completed && hasState) {
			return checksum.PartState{}, false, errObjectAttributesChecksumMismatch
		}
		return state, hasState, nil
	}
	if err := validateLogicalPartStateBinding(objInfo, rawState, state, hasState); err != nil {
		return checksum.PartState{}, false, err
	}
	switch metadata.Type {
	case checksum.COMPOSITE:
		if !hasState {
			return checksum.PartState{}, false, errObjectAttributesChecksumMismatch
		}
		if err := validateChecksumStateDigestAndSequence(metadata, state); err != nil {
			return checksum.PartState{}, false, err
		}
	case checksum.FULL_OBJECT:
		if hasState {
			if err := validateChecksumStateDigestAndSequence(metadata, state); err != nil {
				return checksum.PartState{}, false, err
			}
		} else if metadata.Algorithm.SupportsFullObject() &&
			types.MetadataValueFold(objInfo.UserDefined, checksum.UploadIdentityMetadataKey) != "" {
			return checksum.PartState{}, false, errObjectAttributesChecksumMismatch
		}
	default:
		return checksum.PartState{}, false, errObjectAttributesChecksumMismatch
	}
	return state, hasState, nil
}

func resolveObjectPartialChecksum(objInfo types.ObjectInfo, metadata checksum.ChecksumMetadata, partDigests map[int]string, logicalParts []types.ObjectPartInfo, rs *types.HTTPRangeSpec, partNumber int) (checksum.ChecksumMetadata, bool, error) {
	if partNumber > 0 {
		if len(logicalParts) == 0 {
			if partNumber == 1 && metadata.Type == checksum.FULL_OBJECT {
				return metadata, true, nil
			}
			return checksum.ChecksumMetadata{}, false, nil
		}
		for _, part := range logicalParts {
			if part.Number != partNumber {
				continue
			}
			if metadata.Type == checksum.COMPOSITE {
				if digest, ok := partDigests[part.Number]; ok {
					return checksum.ChecksumMetadata{Algorithm: metadata.Algorithm, Type: metadata.Type, Digest: digest}, true, nil
				}
				return checksum.ChecksumMetadata{}, false, nil
			}
			if len(logicalParts) == 1 && part.Number == 1 && metadata.Type == checksum.FULL_OBJECT {
				return metadata, true, nil
			}
			return checksum.ChecksumMetadata{}, false, nil
		}
		return checksum.ChecksumMetadata{}, false, nil
	}
	totalSize, err := crypto.GetActualSize(objInfo)
	if err != nil {
		return checksum.ChecksumMetadata{}, false, err
	}
	start, length, err := rs.GetOffsetLength(totalSize)
	if err != nil {
		return checksum.ChecksumMetadata{}, false, err
	}
	if start == 0 && length == totalSize {
		return metadata, true, nil
	}
	if len(logicalParts) == 0 {
		return checksum.ChecksumMetadata{}, false, nil
	}
	var offset int64
	for _, part := range logicalParts {
		partSize := objectAttributesPartSize(objInfo, part)
		if partSize < 0 {
			return checksum.ChecksumMetadata{}, false, errObjectAttributesChecksumMismatch
		}
		if partSize > 0 && start == offset && length == partSize {
			if metadata.Type == checksum.COMPOSITE {
				if digest, ok := partDigests[part.Number]; ok {
					return checksum.ChecksumMetadata{Algorithm: metadata.Algorithm, Type: metadata.Type, Digest: digest}, true, nil
				}
				return checksum.ChecksumMetadata{}, false, nil
			}
			if len(logicalParts) == 1 && metadata.Type == checksum.FULL_OBJECT {
				return metadata, true, nil
			}
			return checksum.ChecksumMetadata{}, false, nil
		}
		offset += partSize
	}
	return checksum.ChecksumMetadata{}, false, nil
}

func readObjectChecksumHeaders(objInfo types.ObjectInfo, rs *types.HTTPRangeSpec, partNumber int) (map[string]string, error) {
	metadata, hasMetadata, err := readObjectChecksumMetadata(objInfo)
	if err != nil {
		return nil, err
	}
	rawState, state, hasState, err := decodeObjectPartState(objInfo)
	if err != nil {
		return nil, err
	}
	marker := types.MetadataValueFold(objInfo.UserDefined, checksum.LogicalPartStateMetadataKey)
	if !hasMetadata {
		if hasState || marker != "" {
			return nil, errObjectAttributesChecksumMismatch
		}
		return nil, nil
	}
	partDigests, logicalParts, err := objectAttributesChecksumState(objInfo, rawState, metadata, state, hasState)
	if err != nil {
		return nil, err
	}
	resolved := metadata
	if rs != nil || partNumber > 0 {
		var ok bool
		resolved, ok, err = resolveObjectPartialChecksum(objInfo, metadata, partDigests, logicalParts, rs, partNumber)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
	}
	return map[string]string{
		resolved.Algorithm.Header(): resolved.Digest,
		amzChecksumType:             resolved.Type.String(),
		amzChecksumAlgorithm:        resolved.Algorithm.String(),
	}, nil
}

// Write object header
func (s3 *Handler) setObjectHeaders(w http.ResponseWriter, objInfo types.ObjectInfo, rs *types.HTTPRangeSpec, opts types.ObjectOptions) (err error) {
	// set common headers
	s3.setCommonHeaders(w)

	// Set last modified time.
	lastModified := objInfo.ModTime.UTC().Format(http.TimeFormat)
	w.Header().Set(xhttp.LastModified, lastModified)

	// Set Etag if available.
	if objInfo.ETag != "" {
		formattedETag, formatErr := formatStrongETag(objInfo.ETag)
		if formatErr != nil {
			return formatErr
		}
		w.Header()[xhttp.ETag] = []string{formattedETag}
	}

	if objInfo.ContentType != "" {
		w.Header().Set(xhttp.ContentType, objInfo.ContentType)
	}

	if objInfo.ContentEncoding != "" {
		w.Header().Set(xhttp.ContentEncoding, objInfo.ContentEncoding)
	}

	if !objInfo.Expires.IsZero() {
		w.Header().Set(xhttp.Expires, objInfo.Expires.UTC().Format(http.TimeFormat))
	}

	// Set tag count if object has tags
	if len(objInfo.UserTags) > 0 {
		tags, _ := url.ParseQuery(objInfo.UserTags)
		if len(tags) > 0 {
			w.Header()[xhttp.AmzTagCount] = []string{strconv.Itoa(len(tags))}
		}
	}

	// Set all other user defined metadata.
	for k, v := range objInfo.UserDefined {
		if s3.hasReservedMetadataPrefix(k) {
			// Do not send any internal or legacy wrapped metadata to clients.
			continue
		}

		// https://github.com/google/security-research/security/advisories/GHSA-76wf-9vgp-pj7w
		if types.Equals(k, xhttp.AmzMetaUnencryptedContentLength, xhttp.AmzMetaUnencryptedContentMD5) {
			continue
		}

		var isSet bool
		for _, userMetadataPrefix := range userMetadataKeyPrefixes {
			if !strings.HasPrefix(strings.ToLower(k), strings.ToLower(userMetadataPrefix)) {
				continue
			}
			w.Header()[strings.ToLower(k)] = []string{v}
			isSet = true
			break
		}

		if !isSet {
			w.Header().Set(k, v)
		}
	}

	var start, rangeLen int64
	totalObjectSize, err := crypto.GetActualSize(objInfo)
	if err != nil {
		return err
	}

	if rs == nil && opts.PartNumber > 0 {
		rs = s3.partNumberToRangeSpec(objInfo, opts.PartNumber)
	}

	// For providing ranged content
	start, rangeLen, err = rs.GetOffsetLength(totalObjectSize)
	if err != nil {
		return err
	}

	// Set content length.
	w.Header().Set(xhttp.ContentLength, strconv.FormatInt(rangeLen, 10))
	if rs != nil {
		contentRange := fmt.Sprintf("bytes %d-%d/%d", start, start+rangeLen-1, totalObjectSize)
		w.Header().Set(xhttp.ContentRange, contentRange)
	}

	// Set the relevant version ID as part of the response header.
	if objInfo.VersionID != "" {
		w.Header()[xhttp.AmzVersionID] = []string{objInfo.VersionID}
	}

	if objInfo.ReplicationStatus.String() != "" {
		w.Header()[xhttp.AmzBucketReplicationStatus] = []string{objInfo.ReplicationStatus.String()}
	}

	if lc, err := s3.Bucket.Lifecycle.Get(objInfo.Bucket); err == nil {
		if opts.VersionID == "" {
			if ruleID, expiryTime := lc.PredictExpiryTime(lifecycle.ObjectOpts{
				Name:             objInfo.Name,
				UserTags:         objInfo.UserTags,
				VersionID:        objInfo.VersionID,
				ModTime:          objInfo.ModTime,
				IsLatest:         objInfo.IsLatest,
				DeleteMarker:     objInfo.DeleteMarker,
				SuccessorModTime: objInfo.SuccessorModTime,
			}); !expiryTime.IsZero() {
				w.Header()[xhttp.AmzExpiration] = []string{
					fmt.Sprintf(`expiry-date="%s", rule-id="%s"`, expiryTime.Format(http.TimeFormat), ruleID),
				}
			}
		}
	}
	// A persisted tier survives the rule that originally selected it.
	if objInfo.TransitionStatus == lifecycle.TransitionComplete {
		w.Header().Set(xhttp.AmzStorageClass, objInfo.StorageClass)
	}

	// Only emit after storage and policy authorization have succeeded. Console
	// clients require this response capability before exposing version bytes.
	if s3.consoleVersionAuthorizationSupported() {
		w.Header().Set("X-OpenStor-Version-Authorization", "v1")
	}
	return nil
}
