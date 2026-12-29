package s3api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	bucketpkg "github.com/openstor/openstor/internal/bucket"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

func rfixUnversionedBucket(t *testing.T, obj types.ObjectLayer, bucket string) {
	t.Helper()
	ctx := context.Background()
	if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	meta := bucketpkg.NewBucketMetadata(bucket)
	if err := meta.Save(ctx, obj); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
}

func rfixIdentityJSON(t *testing.T, bucket, object, versionID string, now time.Time, encryption map[string]string) (checksum.UploadIdentity, string) {
	t.Helper()
	identity := checksum.UploadIdentity{
		UploadID: "99999999-9999-9999-9999-999999999999", Bucket: bucket, Object: object,
		VersionID: versionID, NullVersion: versionID == types.NullVersionID,
		Initiated: now, StorageClass: "STANDARD", Encryption: encryption, Completed: true,
	}
	encoded, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	return identity, encoded
}

func rfixReplicaHeaders(identityJSON, versionID, etag, mtime, eventHold string) http.Header {
	headers := make(http.Header)
	headers.Set(retSourceReplicationMark, "true")
	headers.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
	if versionID != "" {
		headers.Set(retSourceVersionHeader, versionID)
	}
	if etag != "" {
		headers.Set("X-OpenStor-Source-Etag", etag)
	}
	if mtime != "" {
		headers.Set("X-OpenStor-Source-Mtime", mtime)
	}
	if identityJSON != "" {
		headers.Set(retSourceUploadIDHeader, identityJSON)
	}
	if eventHold != "" {
		headers.Set(retSourceEventHoldHeader, eventHold)
	}
	return headers
}

func TestReplicationCopyObjectReplicaStatusRequiresReplicateObject(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-copy-spoof-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		if _, err := obj.PutObject(ctx, bucket, "seed", ifMatchBackendReader(t, "copy payload"), types.ObjectOptions{UserDefined: map[string]string{"content-type": "text/plain"}}); err != nil {
			t.Fatal(err)
		}
		putOnly := retReplicationUser(t, obj, "copy-spoof-put-"+bucket, bucket, "s3:PutObject", "s3:GetObject")
		replica := retReplicationUser(t, obj, "copy-spoof-replica-"+bucket, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
		copyHeaders := func() http.Header {
			h := make(http.Header)
			h.Set(xhttp.AmzCopySource, "/"+bucket+"/seed")
			h.Set(xhttp.AmzMetadataDirective, "REPLACE")
			h.Set("X-Amz-Meta-Copied", "yes")
			h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
			return h
		}
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/spoofed", "", putOnly, copyHeaders()))
		if resp.Code != http.StatusForbidden {
			t.Fatalf("PutObject-only CopyObject REPLICA got %d, want 403: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "spoofed", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("denied REPLICA CopyObject created object: %v", err)
		}
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/authorized", "", replica, copyHeaders()))
		if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
			t.Fatalf("authorized replica CopyObject = %d: %s", resp.Code, resp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "authorized", "")
		if info.UserDefined[xhttp.AmzBucketReplicationStatus] != "REPLICA" || types.MetadataValueFold(info.UserDefined, "x-amz-meta-copied") != "yes" {
			t.Fatalf("authorized replica CopyObject metadata = %+v", info)
		}
	}, nil)
}

func TestReplicationMultipartUnversionedIdentityFSAndXL(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, root auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-unversioned-multipart-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		replica := retReplicationUser(t, obj, "multi-unversioned-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		now := time.Date(2026, 12, 27, 3, 4, 5, 0, time.UTC)
		identity, identityJSON := rfixIdentityJSON(t, "source-bucket", "source-key", "", now, map[string]string{
			"X-OpenStor-Internal-Encrypted-Multipart": "",
			"X-Amz-Server-Side-Encryption":            "AES256",
		})
		_ = identity
		baseHeaders := rfixReplicaHeaders(identityJSON, "", "source-multipart-etag", now.Format(time.RFC3339Nano), "")
		baseHeaders.Set(retSourceChecksumAlgo, "SHA256")
		baseHeaders.Set(retSourceChecksumType, "COMPOSITE")

		initResp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/unversioned-multipart?uploads=", "", replica, baseHeaders))
		if initResp.Code != http.StatusOK {
			t.Fatalf("unversioned multipart initiation = %d: %s", initResp.Code, initResp.Body.String())
		}
		if got := initResp.Header().Get(xhttp.AmzVersionID); got != "" {
			t.Fatalf("unversioned multipart initiation version header = %q, want empty", got)
		}
		var initResult struct {
			UploadID string `xml:"UploadId"`
		}
		if err := xml.Unmarshal(initResp.Body.Bytes(), &initResult); err != nil || initResult.UploadID == "" {
			t.Fatalf("decode initiate response: %v %q", err, initResp.Body.String())
		}
		body := []byte("unversioned multipart payload")
		sum := sha256.Sum256(body)
		digest := base64.StdEncoding.EncodeToString(sum[:])
		partHeaders := baseHeaders.Clone()
		partHeaders.Set("X-Amz-Checksum-Sha256", digest)
		partURL := "http://openstor.test/" + bucket + "/unversioned-multipart?partNumber=1&uploadId=" + url.QueryEscape(initResult.UploadID)
		partResp := retServe(t, router, retRequest(t, http.MethodPut, partURL, string(body), replica, partHeaders))
		if partResp.Code != http.StatusOK {
			t.Fatalf("unversioned multipart part = %d: %s", partResp.Code, partResp.Body.String())
		}
		partETag := retResponseETag(partResp)
		completeBody := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"%s"</ETag><ChecksumSHA256>%s</ChecksumSHA256></Part></CompleteMultipartUpload>`, partETag, digest)
		completeURL := "http://openstor.test/" + bucket + "/unversioned-multipart?uploadId=" + url.QueryEscape(initResult.UploadID)
		completeResp := retServe(t, router, retRequest(t, http.MethodPost, completeURL, completeBody, replica, baseHeaders))
		if completeResp.Code != http.StatusOK {
			t.Fatalf("unversioned multipart completion = %d: %s", completeResp.Code, completeResp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "unversioned-multipart", "")
		if info.VersionID != "" {
			t.Fatalf("unversioned object version = %q, want empty", info.VersionID)
		}
		if info.ETag != "source-multipart-etag" || info.UserDefined[xhttp.AmzBucketReplicationStatus] != "REPLICA" {
			t.Fatalf("unversioned completion state = etag %q status %q", info.ETag, info.UserDefined[xhttp.AmzBucketReplicationStatus])
		}
		checksumMeta, ok, err := readObjectChecksumMetadata(info)
		wantComposite, _ := checksum.SHA256.Composite([]checksum.PartChecksum{{Number: 1, Size: int64(len(body)), Digest: sum[:]}})
		if err != nil || !ok || checksumMeta.Algorithm != checksum.SHA256 || checksumMeta.Type != checksum.COMPOSITE || checksumMeta.Digest != wantComposite {
			t.Fatalf("unversioned completion checksum = %+v ok=%v err=%v", checksumMeta, ok, err)
		}
		decodedIdentity, err := checksum.DecodeUploadIdentity(types.MetadataValueFold(info.UserDefined, checksum.UploadIdentityMetadataKey))
		if err != nil {
			t.Fatalf("decode stored unversioned identity: %v", err)
		}
		if decodedIdentity.UploadID != identity.UploadID || decodedIdentity.VersionID != "" || decodedIdentity.NullVersion || !decodedIdentity.Completed || decodedIdentity.Bucket != bucket || decodedIdentity.Object != "unversioned-multipart" {
			t.Fatalf("stored unversioned identity = %+v", decodedIdentity)
		}
		fresh := retStoredObject(t, obj, bucket, "unversioned-multipart", "")
		if fresh.ETag != info.ETag || types.MetadataValueFold(fresh.UserDefined, checksum.UploadIdentityMetadataKey) != types.MetadataValueFold(info.UserDefined, checksum.UploadIdentityMetadataKey) {
			t.Fatalf("fresh read changed unversioned completion state")
		}
		if backend == FSTestStr {
			gr, err := obj.GetObjectPart(ctx, bucket, "unversioned-multipart", initResult.UploadID, 1, nil, types.ObjectOptions{})
			if err != nil {
				t.Fatalf("FS completed upload ledger lookup failed: %v", err)
			}
			partBytes, readErr := io.ReadAll(gr)
			_ = gr.Close()
			if readErr != nil || !bytes.Equal(partBytes, body) {
				t.Fatalf("FS completed part bytes = %q err=%v, want %q", partBytes, readErr, body)
			}
		}
		// Authenticated replication HEAD exposes bounded state fingerprints.
		headHeaders := http.Header{xhttp.OpenStorSourceReplicationRequest: {"true"}, "X-Amz-Checksum-Mode": {"ENABLED"}}
		headReq := retRequest(t, http.MethodHead, "http://openstor.test/"+bucket+"/unversioned-multipart", "", replica, headHeaders)
		headResp := retServe(t, router, headReq)
		if headResp.Code != http.StatusOK {
			t.Fatalf("replication metadata HEAD = %d", headResp.Code)
		}
		partStateDecoded, err := checksum.DecodePartState(types.MetadataValueFold(info.UserDefined, checksum.PartStateMetadataKey))
		if err != nil {
			t.Fatal(err)
		}
		wantPartFP, _ := checksum.PartStateFingerprint(&partStateDecoded)
		if got := headResp.Header().Get(xhttp.OpenStorReplicationPartStateFingerprint); got != wantPartFP {
			t.Fatalf("HEAD part fingerprint = %q, want %q", got, wantPartFP)
		}
		wantIdentityFP, _ := checksum.UploadIdentityFingerprint(&decodedIdentity)
		if got := headResp.Header().Get(xhttp.OpenStorReplicationUploadIdentityFingerprint); got != wantIdentityFP {
			t.Fatalf("HEAD identity fingerprint = %q, want %q", got, wantIdentityFP)
		}
		_ = root
	}, nil)
}

func TestReplicationCopyObjectMetadataRepairsState(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, root auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-copy-repair-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		body := []byte("metadata repair payload")
		h := checksum.CRC64NVME.New()
		_, _ = h.Write(body)
		rawDigest := append([]byte(nil), h.Sum(nil)...)
		finalEncoded, err := checksum.EncodeChecksumMetadata(checksum.ChecksumMetadata{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Digest: base64.StdEncoding.EncodeToString(rawDigest)})
		if err != nil {
			t.Fatal(err)
		}
		stalePartState, err := checksum.EncodePartState(checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT, Parts: []checksum.PartChecksum{{Number: 1, Size: int64(len(body)) + 7, Digest: rawDigest}}})
		if err != nil {
			t.Fatal(err)
		}
		staleIdentity, _ := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
			UploadID: "old-upload", Bucket: bucket, Object: "repair", Initiated: time.Now().UTC().Add(-time.Hour), Completed: true,
		})
		seedInfo, err := obj.PutObject(ctx, bucket, "repair", ifMatchBackendReader(t, string(body)), types.ObjectOptions{
			UserDefined: map[string]string{
				"content-type":                     "text/plain",
				"x-amz-meta-keep":                  "yes",
				checksum.ChecksumMetadataKey:       finalEncoded,
				checksum.PartStateMetadataKey:      stalePartState,
				checksum.UploadIdentityMetadataKey: staleIdentity,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		newIdentity, newIdentityJSON := rfixIdentityJSON(t, "source-bucket", "source-key", "", now, nil)
		headers := rfixReplicaHeaders(newIdentityJSON, "", seedInfo.ETag, seedInfo.ModTime.Format(time.RFC3339Nano), "")
		headers.Set(retSourceChecksumAlgo, "CRC64NVME")
		headers.Set(retSourceChecksumType, "FULL_OBJECT")
		headers.Set(xhttp.AmzCopySource, "/"+bucket+"/repair")
		headers.Set(xhttp.AmzMetadataDirective, "REPLACE")
		headers.Set("X-Amz-Meta-Repaired", "yes")
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/repair", "", root, headers))
		if resp.Code != http.StatusOK || strings.Contains(resp.Body.String(), "<Error>") {
			t.Fatalf("metadata repair CopyObject = %d: %s", resp.Code, resp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "repair", "")
		if info.ETag != seedInfo.ETag {
			t.Fatalf("metadata repair changed ETag: %q -> %q", seedInfo.ETag, info.ETag)
		}
		decodedIdentity, err := checksum.DecodeUploadIdentity(types.MetadataValueFold(info.UserDefined, checksum.UploadIdentityMetadataKey))
		if err != nil || decodedIdentity.UploadID != newIdentity.UploadID || decodedIdentity.VersionID != "" || decodedIdentity.NullVersion || !decodedIdentity.Completed {
			t.Fatalf("repaired identity = %+v err=%v", decodedIdentity, err)
		}
		partState, err := checksum.DecodePartState(types.MetadataValueFold(info.UserDefined, checksum.PartStateMetadataKey))
		if err != nil || partState.Algorithm != checksum.CRC64NVME || partState.Type != checksum.FULL_OBJECT || len(partState.Parts) != 1 ||
			partState.Parts[0].Size != int64(len(body)) || !bytes.Equal(partState.Parts[0].Digest, rawDigest) {
			t.Fatalf("repaired part state = %+v err=%v", partState, err)
		}
		if marker := types.MetadataValueFold(info.UserDefined, checksum.LogicalPartStateMetadataKey); marker != "" {
			t.Fatalf("repaired single-part state kept stale logical marker %q", marker)
		}
		if types.MetadataValueFold(info.UserDefined, "x-amz-meta-repaired") != "yes" {
			t.Fatalf("repaired user metadata = %#v", info.UserDefined)
		}
	}, nil)
}

func TestReplicationIdentityVersionBindingRejectsCrossVersion(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-identity-binding-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		replica := retReplicationUser(t, obj, "identity-binding-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		now := time.Now().UTC()
		versionA := "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		versionB := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

		_, staleVersionIdentity := rfixIdentityJSON(t, "source-bucket", "key", versionA, now, nil)
		headers := rfixReplicaHeaders(staleVersionIdentity, "", "etag", now.Format(time.RFC3339Nano), "")
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/stale-empty-source", "payload", replica, headers))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("empty source version with versioned identity = %d, want 400: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "stale-empty-source", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("rejected identity created object: %v", err)
		}

		_, nullIdentity := rfixIdentityJSON(t, "source-bucket", "key", types.NullVersionID, now, nil)
		headers = rfixReplicaHeaders(nullIdentity, types.NullVersionID, "etag", now.Format(time.RFC3339Nano), "")
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/null-to-unversioned", "payload", replica, headers))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("null identity to unversioned dest = %d, want 400: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "null-to-unversioned", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("null identity mismatch created object: %v", err)
		}

		validIdentity, validIdentityJSON := rfixIdentityJSON(t, "source-bucket", "key", "", now, map[string]string{"X-Amz-Server-Side-Encryption": "AES256"})
		headers = rfixReplicaHeaders(validIdentityJSON, "", "valid-etag", now.Format(time.RFC3339Nano), "")
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/valid-unversioned", "payload", replica, headers))
		if resp.Code != http.StatusOK {
			t.Fatalf("valid unversioned identity = %d: %s", resp.Code, resp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "valid-unversioned", "")
		decoded, err := checksum.DecodeUploadIdentity(types.MetadataValueFold(info.UserDefined, checksum.UploadIdentityMetadataKey))
		if err != nil || decoded.UploadID != validIdentity.UploadID || decoded.VersionID != "" || decoded.NullVersion {
			t.Fatalf("valid unversioned stored identity = %+v err=%v", decoded, err)
		}

		if backend != FSTestStr {
			versionedBucket := "replication-identity-binding-versioned-" + strings.ToLower(backend)
			retEnableBucket(t, obj, backend, versionedBucket)
			replicaV := retReplicationUser(t, obj, "identity-binding-v-"+versionedBucket, versionedBucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
			_, identityB := rfixIdentityJSON(t, "source-bucket", "key", versionB, now, nil)
			headers = rfixReplicaHeaders(identityB, versionA, "etag", now.Format(time.RFC3339Nano), "")
			resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+versionedBucket+"/mismatch", "payload", replicaV, headers))
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("mismatched source/identity versions = %d, want 400: %s", resp.Code, resp.Body.String())
			}
			_, identityEmpty := rfixIdentityJSON(t, "source-bucket", "key", "", now, nil)
			headers = rfixReplicaHeaders(identityEmpty, "", "etag", now.Format(time.RFC3339Nano), "")
			resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+versionedBucket+"/empty-into-versioned", "payload", replicaV, headers))
			if resp.Code != http.StatusBadRequest {
				t.Fatalf("empty identity into versioned destination = %d, want 400: %s", resp.Code, resp.Body.String())
			}
			_, identityA := rfixIdentityJSON(t, "source-bucket", "key", versionA, now, nil)
			headers = rfixReplicaHeaders(identityA, versionA, "version-a-etag", now.Format(time.RFC3339Nano), "")
			resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+versionedBucket+"/version-a", "payload", replicaV, headers))
			if resp.Code != http.StatusOK {
				t.Fatalf("matching versioned identity = %d: %s", resp.Code, resp.Body.String())
			}
			stored := retStoredObject(t, obj, versionedBucket, "version-a", versionA)
			storedIdentity, err := checksum.DecodeUploadIdentity(types.MetadataValueFold(stored.UserDefined, checksum.UploadIdentityMetadataKey))
			if err != nil || storedIdentity.VersionID != versionA || storedIdentity.NullVersion {
				t.Fatalf("versioned stored identity = %+v err=%v", storedIdentity, err)
			}
		}

		// CompleteMultipartUpload rejects a stale identity version and leaves the upload intact.
		_, unversionedIdentityJSON := rfixIdentityJSON(t, "source-bucket", "key", "", now, nil)
		initHeaders := rfixReplicaHeaders(unversionedIdentityJSON, "", "etag", now.Format(time.RFC3339Nano), "")
		initHeaders.Set(retSourceChecksumAlgo, "SHA256")
		initHeaders.Set(retSourceChecksumType, "COMPOSITE")
		initResp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/stale-complete?uploads=", "", replica, initHeaders))
		if initResp.Code != http.StatusOK {
			t.Fatalf("initiate stale-complete = %d: %s", initResp.Code, initResp.Body.String())
		}
		var initResult struct {
			UploadID string `xml:"UploadId"`
		}
		_ = xml.Unmarshal(initResp.Body.Bytes(), &initResult)
		partBody := []byte("part")
		partSum := sha256.Sum256(partBody)
		partHeaders := initHeaders.Clone()
		partHeaders.Set("X-Amz-Checksum-Sha256", base64.StdEncoding.EncodeToString(partSum[:]))
		partResp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/stale-complete?partNumber=1&uploadId="+url.QueryEscape(initResult.UploadID), string(partBody), replica, partHeaders))
		if partResp.Code != http.StatusOK {
			t.Fatalf("part for stale-complete = %d: %s", partResp.Code, partResp.Body.String())
		}
		completeBody := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"%s"</ETag><ChecksumSHA256>%s</ChecksumSHA256></Part></CompleteMultipartUpload>`, retResponseETag(partResp), base64.StdEncoding.EncodeToString(partSum[:]))
		_, staleCompleteIdentity := rfixIdentityJSON(t, "source-bucket", "key", versionA, now, nil)
		completeHeaders := initHeaders.Clone()
		completeHeaders.Set(retSourceUploadIDHeader, staleCompleteIdentity)
		completeResp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/stale-complete?uploadId="+url.QueryEscape(initResult.UploadID), completeBody, replica, completeHeaders))
		if completeResp.Code != http.StatusBadRequest {
			t.Fatalf("completion with stale identity version = %d, want 400: %s", completeResp.Code, completeResp.Body.String())
		}
		if _, err := obj.GetMultipartInfo(ctx, bucket, "stale-complete", initResult.UploadID, types.ObjectOptions{}); err != nil {
			t.Fatalf("rejected completion damaged upload: %v", err)
		}
	}, nil)
}

func TestReplicationEventHoldDestinationTimeAndONFloors(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		bucket := "replication-event-destination-time-" + strings.ToLower(backend)
		retEnableBucket(t, obj, backend, bucket)
		replica := retReplicationUser(t, obj, "event-time-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")
		now := time.Now().UTC().Truncate(time.Second)
		versionCounter := 0
		putState := func(key string, state objectlock.EventHoldState) types.ObjectInfo {
			t.Helper()
			versionCounter++
			versionID := fmt.Sprintf("77777777-7777-7777-7777-%012d", versionCounter)
			if backend == FSTestStr {
				versionID = ""
			}
			encoded := retEncodedEventState(t, state)
			headers := rfixReplicaHeaders("", versionID, key+"-etag", now.Format(time.RFC3339Nano), encoded)
			resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+key, "event payload", replica, headers))
			if resp.Code != http.StatusOK {
				t.Fatalf("event PUT %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			return retStoredObject(t, obj, bucket, key, versionID)
		}
		duration := func(days uint64) objectlock.EventHoldDuration { return objectlock.EventHoldDuration{Days: &days} }

		offState := objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff, Duration: duration(3),
			ExplicitMin: now.Add(time.Hour), HighWater: now.Add(30 * 24 * time.Hour), ReleasedAt: now.Add(-5 * 24 * time.Hour),
		}
		before := time.Now().UTC()
		stored := putState("released-destination-time", offState)
		after := time.Now().UTC()
		released, present := retEventStateMeta(t, stored)
		if !present || released.State != objectlock.EventHoldOff || released.Duration.Days == nil || *released.Duration.Days != 3 {
			t.Fatalf("released state = %+v present=%v", released, present)
		}
		if released.HighWater.After(after.Add(3*24*time.Hour+time.Minute)) || released.HighWater.Before(before.Add(3*24*time.Hour-time.Minute)) {
			t.Fatalf("released destination final date reused source high-water: %s", released.HighWater)
		}
		if released.ReleasedAt.Before(before.Add(-time.Second)) || released.ReleasedAt.After(after.Add(time.Second)) {
			t.Fatalf("released time = %s, want destination now", released.ReleasedAt)
		}

		offFloor := offState
		offFloor.ExplicitMin = now.Add(10 * 24 * time.Hour)
		stored = putState("released-explicit-floor", offFloor)
		released, _ = retEventStateMeta(t, stored)
		if released.HighWater.Before(offFloor.ExplicitMin.Add(-time.Second)) || released.HighWater.After(offFloor.ExplicitMin.Add(time.Minute)) {
			t.Fatalf("released explicit floor = %s, want %s", released.HighWater, offFloor.ExplicitMin)
		}

		onState := objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(2),
			ExplicitMin: now.Add(time.Hour), HighWater: now.Add(20 * 24 * time.Hour),
		}
		before = time.Now().UTC()
		stored = putState("on-destination-time", onState)
		after = time.Now().UTC()
		active, present := retEventStateMeta(t, stored)
		if !present || active.State != objectlock.EventHoldOn || active.Duration.Days == nil || *active.Duration.Days != 2 {
			t.Fatalf("active state = %+v present=%v", active, present)
		}
		if active.HighWater.After(after.Add(2*24*time.Hour+time.Minute)) || active.HighWater.Before(before.Add(2*24*time.Hour-time.Minute)) {
			t.Fatalf("ON destination high-water preserved stale source high-water: %s", active.HighWater)
		}

		onFloor := onState
		onFloor.ExplicitMin = now.Add(8 * 24 * time.Hour)
		stored = putState("on-explicit-floor", onFloor)
		active, _ = retEventStateMeta(t, stored)
		if active.HighWater.Before(onFloor.ExplicitMin.Add(-time.Second)) || active.HighWater.After(onFloor.ExplicitMin.Add(time.Minute)) {
			t.Fatalf("ON explicit floor = %s, want %s", active.HighWater, onFloor.ExplicitMin)
		}

		// Dedicated retention update ON must ignore stale incoming high-water and preserve destination floors.
		existing := putState("retention-on-existing", objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(5),
			HighWater: time.Now().UTC().Add(5 * 24 * time.Hour),
		})
		existingState, _ := retEventStateMeta(t, existing)
		staleIncoming := objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(1),
			HighWater: time.Now().UTC().Add(50 * 24 * time.Hour),
		}
		updateHeaders := rfixReplicaHeaders("", existing.VersionID, existing.ETag, existing.ModTime.Format(time.RFC3339Nano), retEncodedEventState(t, staleIncoming))
		target := "http://openstor.test/" + bucket + "/retention-on-existing?" + retReplicationRetentionQ + "=&versionId=" + url.QueryEscape(existing.VersionID)
		resp := retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, updateHeaders))
		if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
			t.Fatalf("ON retention update = %d: %s", resp.Code, resp.Body.String())
		}
		updated := retStoredObject(t, obj, bucket, "retention-on-existing", existing.VersionID)
		updatedState, _ := retEventStateMeta(t, updated)
		if updatedState.Duration.Days == nil || *updatedState.Duration.Days != 1 {
			t.Fatalf("ON retention update duration = %+v", updatedState.Duration)
		}
		if updatedState.HighWater.After(existingState.HighWater.Add(time.Minute)) || updatedState.HighWater.Before(existingState.HighWater.Add(-time.Minute)) {
			t.Fatalf("ON retention update changed destination high-water floor: before=%s after=%s", existingState.HighWater, updatedState.HighWater)
		}
		if updatedState.HighWater.After(time.Now().UTC().Add(10 * 24 * time.Hour)) {
			t.Fatalf("ON retention update used stale incoming high-water: %s", updatedState.HighWater)
		}

		plainInfo, err := obj.PutObject(context.Background(), bucket, "retention-on-plain", ifMatchBackendReader(t, "plain event payload"), types.ObjectOptions{Versioned: backend != FSTestStr, UserDefined: map[string]string{"x-amz-meta-keep": "yes"}})
		if err != nil {
			t.Fatal(err)
		}
		freshHeaders := rfixReplicaHeaders("", plainInfo.VersionID, plainInfo.ETag, plainInfo.ModTime.Format(time.RFC3339Nano), retEncodedEventState(t, objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration(2),
			HighWater: time.Now().UTC().Add(50 * 24 * time.Hour),
		}))
		target = "http://openstor.test/" + bucket + "/retention-on-plain?" + retReplicationRetentionQ + "=&versionId=" + url.QueryEscape(plainInfo.VersionID)
		start := time.Now().UTC()
		resp = retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, freshHeaders))
		if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
			t.Fatalf("fresh ON retention update = %d: %s", resp.Code, resp.Body.String())
		}
		plainUpdated := retStoredObject(t, obj, bucket, "retention-on-plain", plainInfo.VersionID)
		plainState, present := retEventStateMeta(t, plainUpdated)
		if !present || plainState.HighWater.After(start.Add(2*24*time.Hour+time.Minute)) || plainState.HighWater.Before(start.Add(2*24*time.Hour-time.Minute)) {
			t.Fatalf("fresh ON retention update preserved stale incoming high-water: %+v", plainState)
		}
		if plainUpdated.UserDefined["x-amz-meta-keep"] != "yes" {
			t.Fatalf("ON retention update lost unrelated metadata: %#v", plainUpdated.UserDefined)
		}
	}, nil)
}

func TestReplicationRetentionFSPaths(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if backend != FSTestStr {
			return
		}
		bucket := "replication-fs-retention"
		if err := obj.MakeBucketWithLocation(context.Background(), bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		meta := bucketpkg.NewBucketMetadata(bucket)
		// A distinct XML representation keeps FS unversioned while enabling lock metadata.
		meta.ObjectLockConfigXML = []byte(eventHoldEnabledConfig + "\n")
		if err := meta.Save(context.Background(), obj); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Set(bucket, meta)
		replica := retReplicationUser(t, obj, "fs-retention-replica", bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject", "s3:PutObjectRetention")
		now := time.Now().UTC().Truncate(time.Second)
		duration := objectlock.EventHoldDuration{Days: func() *uint64 { d := uint64(2); return &d }()}
		onState := objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOn, Duration: duration,
			ExplicitMin: now.Add(time.Hour), HighWater: now.Add(2 * 24 * time.Hour),
		}
		headers := rfixReplicaHeaders("", "", "fs-seed-etag", now.Format(time.RFC3339Nano), retEncodedEventState(t, onState))
		headers.Set("X-Amz-Meta-Keep", "yes")
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/fs-object", "fs payload", replica, headers))
		if resp.Code != http.StatusOK {
			t.Fatalf("FS seeded PUT = %d: %s", resp.Code, resp.Body.String())
		}
		beforeObj := retStoredObject(t, obj, bucket, "fs-object", "")
		beforeState, present := retEventStateMeta(t, beforeObj)
		if !present || beforeState.State != objectlock.EventHoldOn {
			t.Fatalf("FS seeded event state = %+v present=%v", beforeState, present)
		}
		offState := objectlock.EventHoldState{
			Mode: objectlock.RetGovernance, State: objectlock.EventHoldOff, Duration: duration,
			ExplicitMin: now.Add(time.Hour), HighWater: now.Add(40 * 24 * time.Hour), ReleasedAt: now.Add(-24 * time.Hour),
		}
		updateHeaders := rfixReplicaHeaders("", "", beforeObj.ETag, beforeObj.ModTime.Format(time.RFC3339Nano), retEncodedEventState(t, offState))
		target := "http://openstor.test/" + bucket + "/fs-object?" + retReplicationRetentionQ + "="
		start := time.Now().UTC()
		resp = retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, updateHeaders))
		if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
			t.Fatalf("FS retention release = %d: %s", resp.Code, resp.Body.String())
		}
		releasedInfo := retStoredObject(t, obj, bucket, "fs-object", "")
		released, present := retEventStateMeta(t, releasedInfo)
		if !present || released.State != objectlock.EventHoldOff {
			t.Fatalf("FS release state = %+v present=%v", released, present)
		}
		if released.HighWater.After(start.Add(2*24*time.Hour+time.Minute)) || released.HighWater.Before(start.Add(2*24*time.Hour-time.Minute)) {
			t.Fatalf("FS release reused source high-water: %s", released.HighWater)
		}
		if releasedInfo.ETag != beforeObj.ETag || !releasedInfo.ModTime.Equal(beforeObj.ModTime) || types.MetadataValueFold(releasedInfo.UserDefined, "x-amz-meta-keep") != "yes" {
			t.Fatalf("FS release changed object metadata: before=%+v after=%+v", beforeObj, releasedInfo)
		}
		firstHighWater := released.HighWater
		resp = retServe(t, router, retRequest(t, http.MethodPut, target, "", replica, updateHeaders))
		if resp.Code != http.StatusNoContent && resp.Code != http.StatusOK {
			t.Fatalf("FS release retry = %d: %s", resp.Code, resp.Body.String())
		}
		retryInfo := retStoredObject(t, obj, bucket, "fs-object", "")
		retryState, _ := retEventStateMeta(t, retryInfo)
		if !retryState.HighWater.Equal(firstHighWater) {
			t.Fatalf("FS release retry changed final date: %s -> %s", firstHighWater, retryState.HighWater)
		}
	}, nil)
}

func TestReplicationMultipartPreservesInitiationETagWhenStateAbsent(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		bucket := "replication-legacy-etag-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		replica := retReplicationUser(t, obj, "legacy-etag-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		completeObject := func(key, initETag, completeETag string) types.ObjectInfo {
			t.Helper()
			initHeaders := make(http.Header)
			initHeaders.Set("X-OpenStor-Source-Etag", initETag)
			resp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/"+key+"?uploads=", "", replica, initHeaders))
			if resp.Code != http.StatusOK {
				t.Fatalf("initiate %s = %d: %s", key, resp.Code, resp.Body.String())
			}
			var initResult struct {
				UploadID string `xml:"UploadId"`
			}
			_ = xml.Unmarshal(resp.Body.Bytes(), &initResult)
			body := []byte("legacy etag payload")
			h := checksum.CRC64NVME.New()
			_, _ = h.Write(body)
			digest := base64.StdEncoding.EncodeToString(h.Sum(nil))
			partHeaders := make(http.Header)
			partHeaders.Set("X-Amz-Checksum-Crc64nvme", digest)
			partResp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/"+key+"?partNumber=1&uploadId="+url.QueryEscape(initResult.UploadID), string(body), replica, partHeaders))
			if partResp.Code != http.StatusOK {
				t.Fatalf("part %s = %d: %s", key, partResp.Code, partResp.Body.String())
			}
			completeBody := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"%s"</ETag><ChecksumCRC64NVME>%s</ChecksumCRC64NVME></Part></CompleteMultipartUpload>`, retResponseETag(partResp), digest)
			completeHeaders := make(http.Header)
			if completeETag != "" {
				completeHeaders.Set("X-OpenStor-Source-Etag", completeETag)
			}
			completeResp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/"+key+"?uploadId="+url.QueryEscape(initResult.UploadID), completeBody, replica, completeHeaders))
			if completeResp.Code != http.StatusOK {
				t.Fatalf("complete %s = %d: %s", key, completeResp.Code, completeResp.Body.String())
			}
			return retStoredObject(t, obj, bucket, key, "")
		}
		preserved := completeObject("preserved", "initiation-source-etag", "")
		if preserved.ETag != "initiation-source-etag" {
			t.Fatalf("completion overwrote initiation ETag: %q", preserved.ETag)
		}
		override := completeObject("override", "initiation-source-etag", "authoritative-override-etag")
		if override.ETag != "authoritative-override-etag" {
			t.Fatalf("completion did not apply authoritative ETag override: %q", override.ETag)
		}
	}, nil)
}

func TestReplicationOversizedStateHeadersRejectedBeforeMutation(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-state-limits-" + strings.ToLower(backend)
		rfixUnversionedBucket(t, obj, bucket)
		replica := retReplicationUser(t, obj, "state-limits-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		now := time.Now().UTC()
		largeEncryption := map[string]string{"X-Amz-Server-Side-Encryption": strings.Repeat("a", maxReplicationUploadIdentityBytes+128)}
		_, hugeIdentity := rfixIdentityJSON(t, "source-bucket", "key", "", now, largeEncryption)
		if len(hugeIdentity) <= maxReplicationUploadIdentityBytes {
			t.Fatalf("test identity is not oversized: %d", len(hugeIdentity))
		}
		headers := rfixReplicaHeaders(hugeIdentity, "", "etag", now.Format(time.RFC3339Nano), "")
		resp := retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/huge-identity", "payload", replica, headers))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("oversized upload identity = %d, want 400: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "huge-identity", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("oversized identity created object: %v", err)
		}
		state, err := objectlock.NewEventHoldState(objectlock.RetGovernance, objectlock.EventHoldDuration{Days: func() *uint64 { d := uint64(3); return &d }()}, time.Time{}, now)
		if err != nil {
			t.Fatal(err)
		}
		encodedState := retEncodedEventState(t, state)
		hugeEventHold := "{" + strings.Repeat(`"Mode":"GOVERNANCE",`, maxReplicationEventHoldBytes/24+16) + encodedState[1:]
		if len(hugeEventHold) <= maxReplicationEventHoldBytes {
			t.Fatalf("test event hold is not oversized: %d", len(hugeEventHold))
		}
		headers = rfixReplicaHeaders("", "", "etag", now.Format(time.RFC3339Nano), hugeEventHold)
		resp = retServe(t, router, retRequest(t, http.MethodPut, "http://openstor.test/"+bucket+"/huge-event", "payload", replica, headers))
		if resp.Code != http.StatusBadRequest {
			t.Fatalf("oversized event hold = %d, want 400: %s", resp.Code, resp.Body.String())
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "huge-event", types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
			t.Fatalf("oversized event hold created object: %v", err)
		}
		// The same bounds apply to multipart initiation before upload creation.
		initHeaders := headers.Clone()
		initHeaders.Set(retSourceUploadIDHeader, hugeIdentity)
		initResp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/huge-multipart?uploads=", "", replica, initHeaders))
		if initResp.Code != http.StatusBadRequest {
			t.Fatalf("oversized multipart initiation = %d, want 400: %s", initResp.Code, initResp.Body.String())
		}
		_ = json.Valid
	}, nil)
}

func TestReplicationMultipartSuspendedNullIdentityFSAndXL(t *testing.T) {
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		bucket := "replication-suspended-multipart-" + strings.ToLower(backend)
		if err := obj.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
			t.Fatal(err)
		}
		meta := bucketpkg.NewBucketMetadata(bucket)
		meta.VersioningConfigXML = []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`)
		if err := meta.Save(ctx, obj); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Set(bucket, meta)
		replica := retReplicationUser(t, obj, "suspended-multipart-"+bucket, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:GetObject")
		now := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
		identity, identityJSON := rfixIdentityJSON(t, "source-bucket", "source-key", types.NullVersionID, now, nil)
		headers := rfixReplicaHeaders(identityJSON, types.NullVersionID, "suspended-source-etag", now.Format(time.RFC3339Nano), "")
		headers.Set(retSourceChecksumAlgo, "SHA256")
		headers.Set(retSourceChecksumType, "COMPOSITE")
		initResp := retServe(t, router, retRequest(t, http.MethodPost, "http://openstor.test/"+bucket+"/suspended-multipart?uploads=&versionId=null", "", replica, headers))
		if initResp.Code != http.StatusOK {
			t.Fatalf("suspended multipart initiation = %d: %s", initResp.Code, initResp.Body.String())
		}
		if got := initResp.Header().Get(xhttp.AmzVersionID); got != types.NullVersionID {
			t.Fatalf("suspended initiation version = %q, want null", got)
		}
		var initResult struct {
			UploadID string `xml:"UploadId"`
		}
		_ = xml.Unmarshal(initResp.Body.Bytes(), &initResult)
		body := []byte("suspended multipart payload")
		sum := sha256.Sum256(body)
		digest := base64.StdEncoding.EncodeToString(sum[:])
		partHeaders := headers.Clone()
		partHeaders.Set("X-Amz-Checksum-Sha256", digest)
		partURL := "http://openstor.test/" + bucket + "/suspended-multipart?partNumber=1&uploadId=" + url.QueryEscape(initResult.UploadID)
		partResp := retServe(t, router, retRequest(t, http.MethodPut, partURL, string(body), replica, partHeaders))
		if partResp.Code != http.StatusOK {
			t.Fatalf("suspended multipart part = %d: %s", partResp.Code, partResp.Body.String())
		}
		completeBody := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"%s"</ETag><ChecksumSHA256>%s</ChecksumSHA256></Part></CompleteMultipartUpload>`, retResponseETag(partResp), digest)
		completeURL := "http://openstor.test/" + bucket + "/suspended-multipart?uploadId=" + url.QueryEscape(initResult.UploadID) + "&versionId=null"
		completeResp := retServe(t, router, retRequest(t, http.MethodPost, completeURL, completeBody, replica, headers))
		if completeResp.Code != http.StatusOK {
			t.Fatalf("suspended multipart completion = %d: %s", completeResp.Code, completeResp.Body.String())
		}
		info := retStoredObject(t, obj, bucket, "suspended-multipart", types.NullVersionID)
		if info.VersionID != types.NullVersionID || info.ETag != "suspended-source-etag" {
			t.Fatalf("suspended completion info = version %q etag %q", info.VersionID, info.ETag)
		}
		decoded, err := checksum.DecodeUploadIdentity(types.MetadataValueFold(info.UserDefined, checksum.UploadIdentityMetadataKey))
		if err != nil || decoded.UploadID != identity.UploadID || decoded.VersionID != types.NullVersionID || !decoded.NullVersion || !decoded.Completed {
			t.Fatalf("suspended stored identity = %+v err=%v", decoded, err)
		}
		fresh := retStoredObject(t, obj, bucket, "suspended-multipart", types.NullVersionID)
		if fresh.VersionID != types.NullVersionID || fresh.ETag != info.ETag {
			t.Fatalf("suspended fresh read = version %q etag %q", fresh.VersionID, fresh.ETag)
		}
	}, nil)
}
