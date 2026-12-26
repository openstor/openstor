// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func objectAttributesPartDigest(number int) []byte {
	digest := make([]byte, checksum.SHA256.RawSize())
	binary.BigEndian.PutUint32(digest[:4], uint32(number))
	for i := 4; i < len(digest); i++ {
		digest[i] = byte(number + i)
	}
	return digest
}

func objectAttributesPartsInfo(parts []types.ObjectPartInfo, withChecksum bool) types.ObjectInfo {
	info := types.ObjectInfo{
		Bucket: "bucket", Name: "object", ETag: "parts-etag", StorageClass: "STANDARD",
		ModTime: time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC),
		Parts:   parts, UserDefined: map[string]string{},
	}
	var logicalSize int64
	for _, part := range parts {
		logicalSize += part.ActualSize
	}
	info.Size = logicalSize
	if !withChecksum {
		return info
	}
	stateParts := make([]checksum.PartChecksum, len(parts))
	for i, part := range parts {
		stateParts[i] = checksum.PartChecksum{Number: part.Number, Size: part.ActualSize, Digest: objectAttributesPartDigest(part.Number)}
	}
	state := checksum.PartState{Algorithm: checksum.SHA256, Type: checksum.COMPOSITE, Parts: stateParts}
	encodedState, err := checksum.EncodePartState(state)
	if err != nil {
		panic(err)
	}
	final := checksum.ChecksumMetadata{
		Algorithm: checksum.SHA256,
		Type:      checksum.COMPOSITE,
		Digest:    base64.StdEncoding.EncodeToString(objectAttributesPartDigest(parts[0].Number)) + "-" + strconv.Itoa(len(parts)),
	}
	encodedChecksum, err := checksum.EncodeChecksumMetadata(final)
	if err != nil {
		panic(err)
	}
	info.UserDefined[checksum.PartStateMetadataKey] = encodedState
	info.UserDefined[checksum.ChecksumMetadataKey] = encodedChecksum
	return info
}

func objectAttributesPartsRequest(t *testing.T, router http.Handler, bucket, key string, credentials auth.Credentials, attributes string, maxParts, marker string) *httptest.ResponseRecorder {
	headers := objectAttributesHeaders(attributes)
	if maxParts != "" {
		headers.Set(maxPartsHeaderName, maxParts)
	}
	if marker != "" {
		headers.Set(partMarkerHeaderName, marker)
	}
	return serveObjectAttributes(t, router, objectAttributesRequest(t,
		objectAttributesTarget(bucket, key, objectAttributesQuery(key, "")), credentials, headers))
}

func TestGetObjectAttributesPaginationDefaultsClampAndWalk(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		const key = "paginated-parts"
		parts := make([]types.ObjectPartInfo, 1005)
		for i := range parts {
			number := i + 1
			parts[i] = types.ObjectPartInfo{Number: number, Size: int64(100 + number), ActualSize: int64(10 + number)}
		}
		info := objectAttributesPartsInfo(parts, true)
		layer := &objectAttributesStubLayer{
			ObjectLayer: obj,
			getObjectInfo: func(_ context.Context, requestBucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
				if requestBucket == bucket && object == key {
					return info.Clone(), nil
				}
				return types.ObjectInfo{}, types.ObjectNotFound{Bucket: requestBucket, Object: object}
			},
		}
		useObjectAttributesLayer(t, layer)

		t.Run(backend+"/default-page", func(t *testing.T) {
			response := objectAttributesPartsRequest(t, router, bucket, key, credentials, "ObjectParts,Checksum", "", "")
			wire := decodeObjectAttributesWire(t, response)
			if wire.ObjectParts == nil {
				t.Fatal("missing ObjectParts")
			}
			summary := wire.ObjectParts
			if summary.PartsCount != 1005 || summary.MaxParts != 1000 || summary.PartNumberMarker != 0 ||
				summary.NextPartNumberMarker != 1000 || !summary.IsTruncated || len(summary.Parts) != 1000 {
				t.Fatalf("default page summary = %+v parts=%d", *summary, len(summary.Parts))
			}
			if summary.Parts[0].PartNumber != 1 || summary.Parts[0].Size != 11 ||
				summary.Parts[len(summary.Parts)-1].PartNumber != 1000 || summary.Parts[len(summary.Parts)-1].Size != 1010 {
				t.Fatalf("default page first/last = %+v / %+v", summary.Parts[0], summary.Parts[len(summary.Parts)-1])
			}
			wantPartChecksum := base64.StdEncoding.EncodeToString(objectAttributesPartDigest(1))
			if summary.Parts[0].ChecksumSHA256 != wantPartChecksum {
				t.Fatalf("part checksum = %q, want %q", summary.Parts[0].ChecksumSHA256, wantPartChecksum)
			}
			if wire.Checksum == nil || wire.Checksum.ChecksumType != "COMPOSITE" ||
				wire.Checksum.ChecksumSHA256 != base64.StdEncoding.EncodeToString(objectAttributesPartDigest(1)) {
				t.Fatalf("root checksum = %+v", wire.Checksum)
			}
		})

		t.Run(backend+"/terminal-page", func(t *testing.T) {
			response := objectAttributesPartsRequest(t, router, bucket, key, credentials, "ObjectParts", "", "1000")
			wire := decodeObjectAttributesWire(t, response)
			summary := wire.ObjectParts
			if summary == nil || summary.PartsCount != 1005 || summary.MaxParts != 1000 || summary.PartNumberMarker != 1000 ||
				summary.NextPartNumberMarker != 0 || summary.IsTruncated || len(summary.Parts) != 5 {
				t.Fatalf("terminal page = %+v", summary)
			}
			if summary.Parts[0].PartNumber != 1001 || summary.Parts[4].PartNumber != 1005 {
				t.Fatalf("terminal part range = %d..%d", summary.Parts[0].PartNumber, summary.Parts[4].PartNumber)
			}
		})

		for _, requestedMax := range []string{"1001", "10000", "0"} {
			t.Run(backend+"/max-"+requestedMax+"/clamps-or-defaults", func(t *testing.T) {
				response := objectAttributesPartsRequest(t, router, bucket, key, credentials, "ObjectParts", requestedMax, "")
				wire := decodeObjectAttributesWire(t, response)
				summary := wire.ObjectParts
				if summary == nil || summary.MaxParts != 1000 || len(summary.Parts) != 1000 ||
					!summary.IsTruncated || summary.NextPartNumberMarker != 1000 {
					t.Fatalf("max %s page = %+v parts=%d", requestedMax, summary, len(summary.Parts))
				}
			})
		}

		for _, tc := range []struct {
			name, maxParts, marker string
		}{
			{name: "negative-max", maxParts: "-1"},
			{name: "non-numeric-max", maxParts: "nope"},
			{name: "decimal-max", maxParts: "1.5"},
			{name: "overflow-max", maxParts: "9223372036854775808"},
			{name: "negative-marker", marker: "-1"},
			{name: "non-numeric-marker", marker: "nope"},
			{name: "decimal-marker", marker: "1.5"},
			{name: "marker-above-limit", marker: "10001"},
			{name: "overflow-marker", marker: "9223372036854775808"},
		} {
			t.Run(backend+"/invalid/"+tc.name, func(t *testing.T) {
				response := objectAttributesPartsRequest(t, router, bucket, key, credentials, "ObjectParts", tc.maxParts, tc.marker)
				if response.Code != http.StatusBadRequest || objectAttributesErrorCode(t, response) != "InvalidArgument" {
					t.Fatalf("status/code = %d/%s: %s", response.Code,
						objectAttributesErrorCode(t, response), response.Body.String())
				}
				if got := objectAttributesHeaderValue(response.Header(), "ETag"); got != "" {
					t.Fatalf("pagination validation emitted HTTP ETag %q", got)
				}
			})
		}

		t.Run(backend+"/marker-upper-bound-terminal", func(t *testing.T) {
			response := objectAttributesPartsRequest(t, router, bucket, key, credentials, "ObjectParts", "10", "10000")
			wire := decodeObjectAttributesWire(t, response)
			summary := wire.ObjectParts
			if summary == nil || summary.PartNumberMarker != 10000 || summary.MaxParts != 10 ||
				summary.PartsCount != 1005 || summary.NextPartNumberMarker != 0 || summary.IsTruncated || len(summary.Parts) != 0 {
				t.Fatalf("marker 10000 page = %+v", summary)
			}
		})
	}, nil)
}

func TestGetObjectAttributesPaginationSparseExactFullAndNoChecksumParts(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, credentials auth.Credentials, t *testing.T) {
		sparseKey := "sparse-parts"
		sparseParts := []types.ObjectPartInfo{
			{Number: 2, Size: 20, ActualSize: 7},
			{Number: 5, Size: 50, ActualSize: 11},
			{Number: 9, Size: 90, ActualSize: 13},
		}
		noChecksumKey := "no-checksum-parts"
		noChecksumParts := []types.ObjectPartInfo{
			{Number: 1, Size: 101, ActualSize: 9},
			{Number: 2, Size: 202, ActualSize: 17},
		}
		exactKey := "exact-two-parts"
		exactParts := []types.ObjectPartInfo{
			{Number: 1, Size: 10, ActualSize: 3},
			{Number: 2, Size: 20, ActualSize: 5},
		}
		sparseInfo := objectAttributesPartsInfo(sparseParts, true)
		noChecksumInfo := objectAttributesPartsInfo(noChecksumParts, false)
		exactInfo := objectAttributesPartsInfo(exactParts, true)
		layer := &objectAttributesStubLayer{
			ObjectLayer: obj,
			getObjectInfo: func(_ context.Context, requestBucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
				if requestBucket != bucket {
					return types.ObjectInfo{}, types.ObjectNotFound{Bucket: requestBucket, Object: object}
				}
				switch object {
				case sparseKey:
					return sparseInfo.Clone(), nil
				case noChecksumKey:
					return noChecksumInfo.Clone(), nil
				case exactKey:
					return exactInfo.Clone(), nil
				}
				return types.ObjectInfo{}, types.ObjectNotFound{Bucket: requestBucket, Object: object}
			},
		}
		useObjectAttributesLayer(t, layer)

		walk := func(t *testing.T, key, maxParts string, wantNumbers []int, wantTruncated bool, wantNext int, wantMarker int, wantCount int) {
			t.Helper()
			response := objectAttributesPartsRequest(t, router, bucket, key, credentials, "ObjectParts", maxParts, "")
			wire := decodeObjectAttributesWire(t, response)
			summary := wire.ObjectParts
			if summary == nil {
				t.Fatal("missing ObjectParts")
			}
			numbers := make([]int, len(summary.Parts))
			for i, part := range summary.Parts {
				numbers[i] = part.PartNumber
			}
			if fmt.Sprint(numbers) != fmt.Sprint(wantNumbers) {
				t.Fatalf("parts = %v, want %v", numbers, wantNumbers)
			}
			if summary.PartsCount != wantCount || summary.IsTruncated != wantTruncated ||
				summary.NextPartNumberMarker != wantNext || summary.PartNumberMarker != wantMarker ||
				summary.MaxParts != mustAtoi(t, maxParts) {
				t.Fatalf("summary = %+v, want count=%d truncated=%t next=%d marker=%d max=%s",
					*summary, wantCount, wantTruncated, wantNext, wantMarker, maxParts)
			}
		}

		t.Run(backend+"/sparse-page-walk", func(t *testing.T) {
			for _, step := range []struct {
				marker      string
				wantNumbers []int
				truncated   bool
				next        int
			}{
				{marker: "1", wantNumbers: []int{2, 5}, truncated: true, next: 5},
				{marker: "5", wantNumbers: []int{9}, truncated: false, next: 0},
				{marker: "9", wantNumbers: nil, truncated: false, next: 0},
				{marker: "0", wantNumbers: []int{2, 5}, truncated: true, next: 5},
				{marker: "6", wantNumbers: []int{9}, truncated: false, next: 0},
			} {
				t.Run("marker-"+step.marker, func(t *testing.T) {
					headers := objectAttributesHeaders("ObjectParts")
					headers.Set(maxPartsHeaderName, "2")
					if step.marker != "0" {
						headers.Set(partMarkerHeaderName, step.marker)
					}
					response := serveObjectAttributes(t, router, objectAttributesRequest(t,
						objectAttributesTarget(bucket, sparseKey, objectAttributesQuery(sparseKey, "")), credentials, headers))
					wire := decodeObjectAttributesWire(t, response)
					summary := wire.ObjectParts
					numbers := make([]int, len(summary.Parts))
					for i, part := range summary.Parts {
						numbers[i] = part.PartNumber
					}
					if fmt.Sprint(numbers) != fmt.Sprint(step.wantNumbers) || summary.IsTruncated != step.truncated ||
						summary.NextPartNumberMarker != step.next || summary.PartsCount != 3 ||
						summary.PartNumberMarker != mustAtoi(t, step.marker) || summary.MaxParts != 2 {
						t.Fatalf("marker %s summary = %+v numbers=%v", step.marker, *summary, numbers)
					}
				})
			}
		})

		t.Run(backend+"/sparse-walk-max-one", func(t *testing.T) {
			headers := objectAttributesHeaders("ObjectParts")
			headers.Set(maxPartsHeaderName, "1")
			marker := ""
			var got []int
			for page := 0; page < 4; page++ {
				if marker != "" {
					headers.Set(partMarkerHeaderName, marker)
				}
				response := serveObjectAttributes(t, router, objectAttributesRequest(t,
					objectAttributesTarget(bucket, sparseKey, objectAttributesQuery(sparseKey, "")), credentials, headers))
				wire := decodeObjectAttributesWire(t, response)
				summary := wire.ObjectParts
				for _, part := range summary.Parts {
					got = append(got, part.PartNumber)
				}
				if !summary.IsTruncated {
					if summary.NextPartNumberMarker != 0 || summary.PartsCount != 3 {
						t.Fatalf("terminal page = %+v", *summary)
					}
					break
				}
				if summary.NextPartNumberMarker != summary.Parts[len(summary.Parts)-1].PartNumber {
					t.Fatalf("next marker = %d, last part = %d", summary.NextPartNumberMarker, summary.Parts[len(summary.Parts)-1].PartNumber)
				}
				marker = strconv.Itoa(summary.NextPartNumberMarker)
			}
			if fmt.Sprint(got) != fmt.Sprint([]int{2, 5, 9}) {
				t.Fatalf("walked parts = %v, want [2 5 9]", got)
			}
		})

		t.Run(backend+"/exact-full-terminal", func(t *testing.T) {
			walk(t, exactKey, "2", []int{1, 2}, false, 0, 0, 2)
			walk(t, sparseKey, "3", []int{2, 5, 9}, false, 0, 0, 3)
		})

		t.Run(backend+"/no-additional-checksum-omits-part-elements", func(t *testing.T) {
			response := objectAttributesPartsRequest(t, router, bucket, noChecksumKey, credentials, "ObjectParts,Checksum,ObjectSize", "2", "")
			wire := decodeObjectAttributesWire(t, response)
			if wire.Checksum != nil {
				t.Fatalf("absent checksum should be omitted: %+v", wire.Checksum)
			}
			summary := wire.ObjectParts
			if summary == nil || summary.PartsCount != 2 || summary.MaxParts != 2 ||
				summary.PartNumberMarker != 0 || summary.NextPartNumberMarker != 0 || summary.IsTruncated ||
				len(summary.Parts) != 0 {
				t.Fatalf("no-checksum ObjectParts = %+v", summary)
			}
			body := response.Body.String()
			if strings.Contains(body, "<Part>") || strings.Contains(body, "<Checksum>") {
				t.Fatalf("no-additional-checksum response returned Part/Checksum elements: %s", body)
			}
			if wire.ObjectSize == nil || *wire.ObjectSize != 26 {
				t.Fatalf("logical ObjectSize = %v, want 26", wire.ObjectSize)
			}
		})

		t.Run(backend+"/logical-part-sizes-and-selected-checksum", func(t *testing.T) {
			response := objectAttributesPartsRequest(t, router, bucket, sparseKey, credentials, "ObjectParts,ObjectSize", "10", "")
			wire := decodeObjectAttributesWire(t, response)
			summary := wire.ObjectParts
			if summary == nil || len(summary.Parts) != 3 {
				t.Fatalf("logical parts = %+v", summary)
			}
			for i, wantSize := range []int64{7, 11, 13} {
				if summary.Parts[i].Size != wantSize {
					t.Fatalf("part %d size = %d, want logical %d", summary.Parts[i].PartNumber, summary.Parts[i].Size, wantSize)
				}
				wantChecksum := base64.StdEncoding.EncodeToString(objectAttributesPartDigest(summary.Parts[i].PartNumber))
				if summary.Parts[i].ChecksumSHA256 != wantChecksum {
					t.Fatalf("part %d checksum = %q, want %q", summary.Parts[i].PartNumber, summary.Parts[i].ChecksumSHA256, wantChecksum)
				}
				if summary.Parts[i].ChecksumCRC32 != "" || summary.Parts[i].ChecksumSHA1 != "" {
					t.Fatalf("part %d exposed unselected checksum algorithms: %+v", summary.Parts[i].PartNumber, summary.Parts[i])
				}
			}
			if wire.ObjectSize == nil || *wire.ObjectSize != 31 {
				t.Fatalf("logical ObjectSize = %v, want 31", wire.ObjectSize)
			}
		})
	}, nil)
}

func mustAtoi(t *testing.T, value string) int {
	t.Helper()
	parsed, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
