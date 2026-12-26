/*
 * MinIO Cloud Storage, (C) 2017-2020 MinIO, Inc.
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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/openstor/openstor-sdk/v8/pkg/encrypt"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	iampolicy "github.com/openstor/openstor/pkg/iam/policy"
)

// SECURITY: trust boundary for fork-private replication headers.
//
// The X-OpenStor-Source-* headers below are how OpenStor's replication peers
// communicate persistent metadata (mtime, etag, delete-marker state, version
// purge intent) about an object that is being replicated from another site.
// They are *not* part of the public S3 contract — a regular S3 client has no
// reason to set them. If they are accepted unconditionally, any caller with
// s3:PutObject / s3:DeleteObject can ride a normal SigV4 PUT/DELETE while
// smuggling these headers and silently:
//
//   - rewrite an object's mtime (bypass mtime-based retention / pollute audit
//     timelines),
//   - poison an object's etag (break content-integrity reconciliation),
//   - flip a PUT into a delete-marker creation,
//   - force VersionPurgeStatus = Complete on a DELETE (potentially evading
//     versioning / object-lock protection).
//
// To close that gap, every request that carries any of these headers must
// also carry s3:ReplicateObject authority. We reuse isPutActionAllowed as
// the policy evaluator because it already correctly handles the five caller
// shapes that hit this codepath (anonymous via bucket policy, SigV4, SigV2,
// streaming-signed, JWT). On rejection we surface a sentinel error which
// toAPIErrorCode maps to ErrAccessDeniedReplicationHeader (HTTP 403, S3 code
// "AccessDenied") so handlers do not need any special-casing.
//
// X-OpenStor-Source-Proxy-Request is intentionally NOT in this set: it only
// influences whether bucket-replication.go takes the active-active GET proxy
// branch and never persists to object metadata; misusing it cannot corrupt
// data, only make a request fail to proxy.
var openstorSourceHeaderKeys = []string{
	xhttp.OpenStorSourceMTime,
	xhttp.OpenStorSourceETag,
	xhttp.OpenStorSourceDeleteMarker,
	xhttp.OpenStorSourceDeleteMarkerDelete,
	xhttp.OpenStorSourceReplicationRequest,
}

// errAccessDeniedReplicationHeader is the sentinel returned by getOpts /
// putOpts / delOpts when the IAM gate rejects a caller that tried to set one
// of the openstorSourceHeaderKeys. toAPIErrorCode translates it to
// ErrAccessDeniedReplicationHeader (403 / "AccessDenied") at the handler
// boundary, which lets every existing call site keep its `error` return
// shape unchanged.
var errAccessDeniedReplicationHeader = errors.New("caller is not authorized to send X-OpenStor-Source-* replication headers")

// hasAnyOpenStorSourceHeader reports whether the request carries any of the
// IAM-gated source headers. It is the cheap pre-check that lets ordinary S3
// traffic skip the IAM evaluation entirely.
//
// Subtleties worth pinning here:
//
//  1. Presence vs value. cmd/handler-utils.go:259 and cmd/notification.go:1429
//     treat OpenStorSourceReplicationRequest as a *boolean flag whose value is
//     irrelevant* - the key alone, even with an empty string value, suppresses
//     replica-creation notifications. So the gate must trigger on *presence*,
//     not on a non-empty value, otherwise an attacker could set
//     `X-OpenStor-Source-Replication-Request:` (empty) and silently mute the
//     audit channel.
//
//  2. Case folding. The OpenStorSource* constants in cmd/http/headers.go are
//     spelled lower-case while http.Header maps populated by net/http's parser
//     are in canonical MIME-header form. On a real request the lookup just
//     works because http.Header.Values canonicalises before reading. To stay
//     robust against fixtures or middleware that bypassed canonicalisation
//     (e.g. directly assigning to the underlying map), we additionally walk
//     the map with a case-insensitive comparison. The set of OpenStor source
//     keys is small and fixed so this stays O(headers).
func (s3 *Handler) hasAnyOpenStorSourceHeader(h http.Header) bool {
	if len(h) == 0 {
		return false
	}
	for _, key := range openstorSourceHeaderKeys {
		if _, ok := h[key]; ok {
			return true
		}
		if _, ok := h[http.CanonicalHeaderKey(key)]; ok {
			return true
		}
	}
	for k := range h {
		canonical := strings.ToLower(k)
		for _, key := range openstorSourceHeaderKeys {
			if canonical == strings.ToLower(key) {
				return true
			}
		}
	}
	return false
}

// enforceSourceHeaderIAM gates X-OpenStor-Source-* replication headers on
// s3:ReplicateObject. It returns nil for the common case (no source header
// present) and for callers that hold the action; otherwise it returns
// errAccessDeniedReplicationHeader. The IAM evaluation is delegated to
// isPutActionAllowed because that helper already handles anonymous (bucket
// policy), SigV4, SigV2, streaming-signed and JWT callers in one place.
func (s3 *Handler) enforceSourceHeaderIAM(ctx context.Context, r *http.Request, bucket, object string) error {
	if !s3.hasAnyOpenStorSourceHeader(r.Header) {
		return nil
	}
	if s3Err := s3.isPutActionAllowed(ctx, s3.getRequestAuthType(r), bucket, object, r, iampolicy.ReplicateObjectAction); s3Err != ErrNone {
		return errAccessDeniedReplicationHeader
	}
	return nil
}

// set encryption options for pass through to the backend with UserDefined metadata
func (s3 *Handler) getDefaultOpts(header http.Header, copySource bool, metadata map[string]string) (opts types.ObjectOptions, err error) {
	var clientKey [32]byte
	var sse encrypt.ServerSide

	opts = types.ObjectOptions{UserDefined: metadata}
	if copySource {
		if crypto.SSECopy.IsRequested(header) {
			clientKey, err = crypto.SSECopy.ParseHTTP(header)
			if err != nil {
				return
			}
			if sse, err = encrypt.NewSSEC(clientKey[:]); err != nil {
				return
			}
			opts.ServerSideEncryption = encrypt.SSECopy(sse)
			return
		}
		return
	}

	if crypto.SSEC.IsRequested(header) {
		clientKey, err = crypto.SSEC.ParseHTTP(header)
		if err != nil {
			return
		}
		if sse, err = encrypt.NewSSEC(clientKey[:]); err != nil {
			return
		}
		opts.ServerSideEncryption = sse
		return
	}
	if crypto.S3.IsRequested(header) || (metadata != nil && crypto.S3.IsEncrypted(metadata)) {
		opts.ServerSideEncryption = encrypt.NewSSE()
	}
	if v, ok := header[xhttp.OpenStorSourceProxyRequest]; ok {
		opts.ProxyHeaderSet = true
		opts.ProxyRequest = strings.Join(v, "") == "true"
	}
	return
}

// get ObjectOptions for GET calls from encryption headers
// getObjectVersionID is the authoritative version reference used for both
// storage lookup and authorization. Whitespace-only values select the current
// object, exactly as getOpts has always interpreted them.
func (s3 *Handler) getObjectVersionID(r *http.Request) string {
	return strings.TrimSpace(r.URL.Query().Get(xhttp.VersionID))
}

// getCopySource returns the same source path and normalized version reference
// for storage lookup and authorization. The destination URL is not a source.
func (s3 *Handler) getCopySource(r *http.Request) (sourcePath, versionID string) {
	sourcePath = r.Header.Get(xhttp.AmzCopySource)
	if u, err := url.Parse(sourcePath); err == nil {
		sourcePath = u.Path
		versionID = strings.TrimSpace(u.Query().Get(xhttp.VersionID))
	}
	return sourcePath, versionID
}

func (s3 *Handler) getOpts(ctx context.Context, r *http.Request, bucket, object string) (types.ObjectOptions, error) {
	var opts types.ObjectOptions

	if err := s3.enforceSourceHeaderIAM(ctx, r, bucket, object); err != nil {
		return opts, err
	}

	var partNumber int
	var err error
	if pn := r.URL.Query().Get(xhttp.PartNumber); pn != "" {
		partNumber, err = strconv.Atoi(pn)
		if err != nil {
			return opts, err
		}
		if partNumber <= 0 {
			return opts, types.ErrInvalidArgument
		}
	}

	vid := s3.getObjectVersionID(r)
	if vid != "" && vid != types.NullVersionID {
		_, err := uuid.Parse(vid)
		if err != nil {
			s3.Logger.LogIf(ctx, err)
			return opts, types.InvalidVersionID{
				Bucket:    bucket,
				Object:    object,
				VersionID: vid,
			}
		}
	}

	// default case of passing encryption headers to backend
	opts, err = s3.getDefaultOpts(r.Header, false, nil)
	if err != nil {
		return opts, err
	}
	opts.PartNumber = partNumber
	opts.VersionID = vid
	delMarker := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceDeleteMarker))
	if delMarker != "" {
		switch delMarker {
		case "true":
			opts.DeleteMarker = true
		case "false":
		default:
			err = fmt.Errorf("Unable to parse %s, failed with %w", xhttp.OpenStorSourceDeleteMarker, fmt.Errorf("DeleteMarker should be true or false"))
			s3.Logger.LogIf(ctx, err)
			return opts, types.InvalidArgument{
				Bucket: bucket,
				Object: object,
				Err:    err,
			}
		}

	}
	return opts, nil
}

func (s3 *Handler) delOpts(ctx context.Context, r *http.Request, bucket, object string) (opts types.ObjectOptions, err error) {
	// Belt-and-suspenders: getOpts (called below) also runs this check, but
	// keeping a direct gate at the top of delOpts makes the trust boundary
	// obvious to readers and decouples delOpts' guarantees from getOpts'
	// internals (so a future refactor that reshuffles getOpts cannot
	// silently widen the DELETE attack surface).
	if err = s3.enforceSourceHeaderIAM(ctx, r, bucket, object); err != nil {
		return opts, err
	}
	versioned := s3.Bucket.Versioning.Enabled(bucket)
	opts, err = s3.getOpts(ctx, r, bucket, object)
	if err != nil {
		return opts, err
	}
	opts.Versioned = versioned
	opts.VersionSuspended = s3.Bucket.Versioning.Suspended(bucket)
	delMarker := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceDeleteMarker))
	if delMarker != "" {
		switch delMarker {
		case "true":
			opts.DeleteMarker = true
		case "false":
		default:
			err = fmt.Errorf("Unable to parse %s, failed with %w", xhttp.OpenStorSourceDeleteMarker, fmt.Errorf("DeleteMarker should be true or false"))
			s3.Logger.LogIf(ctx, err)
			return opts, types.InvalidArgument{
				Bucket: bucket,
				Object: object,
				Err:    err,
			}
		}
	}

	purgeVersion := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceDeleteMarkerDelete))
	if purgeVersion != "" {
		switch purgeVersion {
		case "true":
			opts.VersionPurgeStatus = types.Complete
		case "false":
		default:
			err = fmt.Errorf("Unable to parse %s, failed with %w", xhttp.OpenStorSourceDeleteMarkerDelete, fmt.Errorf("DeleteMarkerPurge should be true or false"))
			s3.Logger.LogIf(ctx, err)
			return opts, types.InvalidArgument{
				Bucket: bucket,
				Object: object,
				Err:    err,
			}
		}
	}

	mtime := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceMTime))
	if mtime != "" {
		opts.MTime, err = time.Parse(time.RFC3339Nano, mtime)
		if err != nil {
			return opts, types.InvalidArgument{
				Bucket: bucket,
				Object: object,
				Err:    fmt.Errorf("Unable to parse %s, failed with %w", xhttp.OpenStorSourceMTime, err),
			}
		}
	} else {
		opts.MTime = types.UTCNow()
	}
	return opts, nil
}

// get ObjectOptions for PUT calls from encryption headers and metadata
func (s3 *Handler) putOpts(ctx context.Context, r *http.Request, bucket, object string, metadata map[string]string) (opts types.ObjectOptions, err error) {
	if err = s3.enforceSourceHeaderIAM(ctx, r, bucket, object); err != nil {
		return opts, err
	}
	versioned := s3.Bucket.Versioning.Enabled(bucket)
	vid := strings.TrimSpace(r.URL.Query().Get(xhttp.VersionID))
	if vid != "" && vid != types.NullVersionID {
		_, err := uuid.Parse(vid)
		if err != nil {
			s3.Logger.LogIf(ctx, err)
			return opts, types.InvalidVersionID{
				Bucket:    bucket,
				Object:    object,
				VersionID: vid,
			}
		}
		if !versioned {
			return opts, types.InvalidArgument{
				Bucket: bucket,
				Object: object,
				Err:    fmt.Errorf("VersionID specified %s, but versioning not enabled on  %s", opts.VersionID, bucket),
			}
		}
	}
	mtimeStr := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceMTime))
	var mtime time.Time
	if mtimeStr != "" {
		mtime, err = time.Parse(time.RFC3339Nano, mtimeStr)
		if err != nil {
			return opts, types.InvalidArgument{
				Bucket: bucket,
				Object: object,
				Err:    fmt.Errorf("Unable to parse %s, failed with %w", xhttp.OpenStorSourceMTime, err),
			}
		}
	}
	etag := strings.TrimSpace(r.Header.Get(xhttp.OpenStorSourceETag))
	if etag != "" {
		if metadata == nil {
			metadata = make(map[string]string, 1)
		}
		metadata["etag"] = etag
	}

	// In the case of multipart custom format, the metadata needs to be checked in addition to header to see if it
	// is SSE-S3 encrypted, primarily because S3 protocol does not require SSE-S3 headers in PutObjectPart calls
	// default case of passing encryption headers and UserDefined metadata to backend
	opts, err = s3.getDefaultOpts(r.Header, false, metadata)
	if err != nil {
		return opts, err
	}
	opts.VersionID = vid
	opts.Versioned = versioned
	opts.VersionSuspended = s3.Bucket.Versioning.Suspended(bucket)
	opts.MTime = mtime
	return opts, nil
}

// get ObjectOptions for Copy calls with encryption headers provided on the target side and source side metadata
func (s3 *Handler) copyDstOpts(ctx context.Context, r *http.Request, bucket, object string, metadata map[string]string) (opts types.ObjectOptions, err error) {
	return s3.putOpts(ctx, r, bucket, object, metadata)
}

// get ObjectOptions for Copy calls with encryption headers provided on the source side
func (s3 *Handler) copySrcOpts(_ context.Context, r *http.Request, bucket, object string) (types.ObjectOptions, error) {
	var opts types.ObjectOptions

	// default case of passing encryption headers to backend
	opts, err := s3.getDefaultOpts(r.Header, false, nil)
	if err != nil {
		return opts, err
	}
	return opts, nil
}
