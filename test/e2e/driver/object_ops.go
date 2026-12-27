package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"sort"
	"strings"
	"time"

	openstor "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/encrypt"
	"github.com/openstor/openstor-sdk/v8/pkg/sse"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
)

func runObjectOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	if err := checkBasicObjectOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkObjectTaggingAndACL(ctx, env, cov); err != nil {
		return err
	}
	if err := checkMultipartOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkMultipleDelete(ctx, env, cov); err != nil {
		return err
	}
	if err := checkRestoreAndPostPolicy(ctx, env, cov); err != nil {
		return err
	}
	if err := checkObjectLockOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkVersionedObjectOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkExtractOperation(ctx, env, cov); err != nil {
		return err
	}
	if err := checkEncryptionOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkPresignedOperations(ctx, env, cov); err != nil {
		return err
	}
	if err := checkListenNotificationStreams(ctx, env, cov); err != nil {
		return err
	}
	if err := checkNegativeSecurity(ctx, env, cov); err != nil {
		return err
	}
	return nil
}

func checkBasicObjectOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	payload := patternData(1<<20+17, 5)
	if err := putBytes(ctx, client, bucketBasic, "persist.txt", payload, openstor.PutObjectOptions{
		ContentType:  "application/octet-stream",
		UserMetadata: map[string]string{"e2e-key": "e2e-value"},
		UserTags:     map[string]string{"e2e-tag": "tag-value"},
	}); err != nil {
		return fmt.Errorf("put persist object: %w", err)
	}
	cov.record("putobject")

	info, err := client.StatObject(ctx, bucketBasic, "persist.txt", openstor.StatObjectOptions{})
	if err != nil {
		return fmt.Errorf("head object: %w", err)
	}
	if info.Size != int64(len(payload)) || info.ContentType != "application/octet-stream" {
		return fmt.Errorf("head object metadata mismatch: size=%d type=%q", info.Size, info.ContentType)
	}
	if info.UserMetadata["E2e-Key"] != "e2e-value" && info.UserMetadata["e2e-key"] != "e2e-value" {
		return fmt.Errorf("user metadata missing: %v", info.UserMetadata)
	}
	cov.record("headobject")

	if err := expectBytes(ctx, client, bucketBasic, "persist.txt", payload, openstor.GetObjectOptions{}); err != nil {
		return err
	}
	cov.record("getobject")

	copySrc := openstor.CopySrcOptions{Bucket: bucketBasic, Object: "persist.txt"}
	copyDst := openstor.CopyDestOptions{Bucket: bucketBasic, Object: "copied.txt"}
	if _, err := client.CopyObject(ctx, copyDst, copySrc); err != nil {
		return fmt.Errorf("copy object: %w", err)
	}
	cov.record("copyobject")
	if err := expectBytes(ctx, client, bucketBasic, "copied.txt", payload, openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("copied object: %w", err)
	}

	if err := client.RemoveObject(ctx, bucketBasic, "copied.txt", openstor.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("delete object: %w", err)
	}
	cov.record("deleteobject")
	if _, err := client.StatObject(ctx, bucketBasic, "copied.txt", openstor.StatObjectOptions{}); err == nil {
		return fmt.Errorf("deleted object still present")
	}
	return nil
}

func checkObjectTaggingAndACL(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	objectTags, err := tags.MapToObjectTags(map[string]string{"e2e-tag": "updated"})
	if err != nil {
		return err
	}
	if err := client.PutObjectTagging(ctx, bucketBasic, "persist.txt", objectTags, openstor.PutObjectTaggingOptions{}); err != nil {
		return fmt.Errorf("put object tagging: %w", err)
	}
	cov.record("putobjecttagging")

	got, err := client.GetObjectTagging(ctx, bucketBasic, "persist.txt", openstor.GetObjectTaggingOptions{})
	if err != nil || got.ToMap()["e2e-tag"] != "updated" {
		return fmt.Errorf("get object tagging: %v err=%v", got, err)
	}
	cov.record("getobjecttagging")

	if err := client.RemoveObjectTagging(ctx, bucketBasic, "persist.txt", openstor.RemoveObjectTaggingOptions{}); err != nil {
		return fmt.Errorf("delete object tagging: %w", err)
	}
	cov.record("deleteobjecttagging")
	got, err = client.GetObjectTagging(ctx, bucketBasic, "persist.txt", openstor.GetObjectTaggingOptions{})
	if err != nil || got.ToMap()["e2e-tag"] != "" {
		return fmt.Errorf("object tagging survived delete: %v err=%v", got, err)
	}
	if err := client.PutObjectTagging(ctx, bucketBasic, "persist.txt", objectTags, openstor.PutObjectTaggingOptions{}); err != nil {
		return fmt.Errorf("restore object tagging: %w", err)
	}

	headers := http.Header{"X-Amz-Acl": []string{"private"}}
	status, _, body, err := env.raw.doSigned(ctx, http.MethodPut, "/"+bucketBasic+"/persist.txt", signedQuery("acl"), headers, nil)
	if err != nil {
		return fmt.Errorf("put object acl: %w", err)
	}
	if err := expectSuccess(status, body, "putobjectacl"); err != nil {
		return err
	}
	cov.record("putobjectacl")

	status, _, body, err = env.raw.doSigned(ctx, http.MethodGet, "/"+bucketBasic+"/persist.txt", signedQuery("acl"), nil, nil)
	if err != nil {
		return fmt.Errorf("get object acl: %w", err)
	}
	if err := expectSuccess(status, body, "getobjectacl"); err != nil {
		return err
	}
	if !strings.Contains(string(body), "AccessControlPolicy") {
		return fmt.Errorf("object acl response malformed: %s", string(body))
	}
	cov.record("getobjectacl")
	return nil
}

func checkMultipartOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	core := env.core
	part1Data := patternData(5<<20, 11)
	if err := putBytes(ctx, client, bucketBasic, "mp-source", part1Data, openstor.PutObjectOptions{ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("put multipart source: %w", err)
	}

	uploadID, err := core.NewMultipartUpload(ctx, bucketBasic, "mp-complete", openstor.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		return fmt.Errorf("new multipart upload: %w", err)
	}
	cov.record("newmultipartupload")

	if _, err := core.CopyObjectPart(ctx, bucketBasic, "mp-source", bucketBasic, "mp-complete", uploadID, 1, 0, int64(len(part1Data)), nil); err != nil {
		return fmt.Errorf("copy object part: %w", err)
	}
	cov.record("copyobjectpart")

	part2Data := patternData(1<<20+3, 17)
	if _, err := core.PutObjectPart(ctx, bucketBasic, "mp-complete", uploadID, 2, bytes.NewReader(part2Data), int64(len(part2Data)), openstor.PutObjectPartOptions{}); err != nil {
		return fmt.Errorf("put object part: %w", err)
	}
	cov.record("putobjectpart")

	parts, err := core.ListObjectParts(ctx, bucketBasic, "mp-complete", uploadID, 0, 1000)
	if err != nil || len(parts.ObjectParts) != 2 {
		return fmt.Errorf("list object parts: %+v err=%v", parts, err)
	}
	cov.record("listobjectparts")

	abortID, err := core.NewMultipartUpload(ctx, bucketBasic, "mp-abort", openstor.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		return fmt.Errorf("new abort multipart upload: %w", err)
	}
	if _, err := core.PutObjectPart(ctx, bucketBasic, "mp-abort", abortID, 1, bytes.NewReader([]byte("abort me")), 8, openstor.PutObjectPartOptions{}); err != nil {
		return fmt.Errorf("upload abort part: %w", err)
	}
	uploads, err := core.ListMultipartUploads(ctx, bucketBasic, "mp-abort", "", "", "", 1000)
	if err != nil {
		return fmt.Errorf("list multipart uploads: %w", err)
	}
	foundAbort := false
	for _, upload := range uploads.Uploads {
		if upload.Key == "mp-abort" && upload.UploadID == abortID {
			foundAbort = true
		}
	}
	if !foundAbort {
		return fmt.Errorf("list multipart uploads did not include mp-abort: %+v", uploads.Uploads)
	}
	cov.record("listmultipartuploads")

	if err := core.AbortMultipartUpload(ctx, bucketBasic, "mp-abort", abortID); err != nil {
		return fmt.Errorf("abort multipart upload: %w", err)
	}
	cov.record("abortmultipartupload")

	completeParts := make([]openstor.CompletePart, 0, len(parts.ObjectParts))
	for _, listedPart := range parts.ObjectParts {
		completeParts = append(completeParts, openstor.CompletePart{
			PartNumber:        listedPart.PartNumber,
			ETag:              listedPart.ETag,
			ChecksumCRC32:     listedPart.ChecksumCRC32,
			ChecksumCRC32C:    listedPart.ChecksumCRC32C,
			ChecksumSHA1:      listedPart.ChecksumSHA1,
			ChecksumSHA256:    listedPart.ChecksumSHA256,
			ChecksumCRC64NVME: listedPart.ChecksumCRC64NVME,
			ChecksumMD5:       listedPart.ChecksumMD5,
			ChecksumSHA512:    listedPart.ChecksumSHA512,
			ChecksumXXHash64:  listedPart.ChecksumXXHash64,
			ChecksumXXHash3:   listedPart.ChecksumXXHash3,
			ChecksumXXHash128: listedPart.ChecksumXXHash128,
		})
	}
	_, err = core.CompleteMultipartUpload(ctx, bucketBasic, "mp-complete", uploadID, completeParts,
		openstor.PutObjectOptions{ContentType: "application/octet-stream"})
	if err != nil {
		return fmt.Errorf("complete multipart upload: %w", err)
	}
	cov.record("completemutipartupload")

	want := append(append([]byte{}, part1Data...), part2Data...)
	if err := expectBytes(ctx, client, bucketBasic, "mp-complete", want, openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("multipart object: %w", err)
	}
	return nil
}

func checkMultipleDelete(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	for _, key := range []string{"bulk/one.txt", "bulk/two.txt"} {
		if err := putBytes(ctx, client, bucketBasic, key, []byte("delete "+key), openstor.PutObjectOptions{ContentType: "text/plain"}); err != nil {
			return fmt.Errorf("put bulk delete object %s: %w", key, err)
		}
	}
	body := []byte(`<Delete><Object><Key>bulk/one.txt</Key></Object><Object><Key>bulk/two.txt</Key></Object></Delete>`)
	sum := md5.Sum(body)
	headers := http.Header{
		"Content-Type": []string{"application/xml"},
		"Content-Md5":  []string{base64.StdEncoding.EncodeToString(sum[:])},
	}
	status, _, respBody, err := env.raw.doSigned(ctx, http.MethodPost, "/"+bucketBasic, signedQuery("delete"), headers, body)
	if err != nil {
		return fmt.Errorf("delete multiple objects: %w", err)
	}
	if err := expectSuccess(status, respBody, "deletemultipleobjects"); err != nil {
		return err
	}
	if !strings.Contains(string(respBody), "<Deleted>") {
		return fmt.Errorf("multi delete response missing Deleted: %s", string(respBody))
	}
	for _, key := range []string{"bulk/one.txt", "bulk/two.txt"} {
		if _, err := client.StatObject(ctx, bucketBasic, key, openstor.StatObjectOptions{}); err == nil {
			return fmt.Errorf("bulk deleted object %s still exists", key)
		}
	}
	cov.record("deletemultipleobjects")
	return nil
}

func checkRestoreAndPostPolicy(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	restoreBody := []byte(`<RestoreRequest><Days>1</Days></RestoreRequest>`)
	status, _, body, err := env.raw.doSigned(ctx, http.MethodPost, "/"+bucketBasic+"/persist.txt", signedQuery("restore"), http.Header{"Content-Type": []string{"application/xml"}}, restoreBody)
	if err != nil {
		return fmt.Errorf("restore object: %w", err)
	}
	if err := expectError(status, body, http.StatusForbidden, "InvalidObjectState", "restoreobject"); err != nil {
		return err
	}
	cov.record("restoreobject")

	policy := openstor.NewPostPolicy()
	policy.SetBucket(bucketBasic)
	policy.SetKey("policy-post.txt")
	policy.SetExpires(time.Now().UTC().Add(time.Hour))
	policy.SetContentType("text/plain")
	policy.SetContentLengthRange(1, 1<<20)
	postURL, formData, err := client.PresignedPostPolicy(ctx, policy)
	if err != nil {
		return fmt.Errorf("presign post policy: %w", err)
	}
	postPayload := []byte("posted via policy")
	var formBuf bytes.Buffer
	writer := multipart.NewWriter(&formBuf)
	for key, value := range formData {
		if err := writer.WriteField(key, value); err != nil {
			return err
		}
	}
	part, err := writer.CreateFormFile("file", "policy-post.txt")
	if err != nil {
		return err
	}
	if _, err := part.Write(postPayload); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL.String(), bytes.NewReader(formBuf.Bytes()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.ContentLength = int64(formBuf.Len())
	resp, err := env.http.Do(req)
	if err != nil {
		return fmt.Errorf("post policy request: %w", err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("postpolicybucket: %s", responseSummary(resp.StatusCode, respBody))
	}
	cov.record("postpolicybucket")
	if err := expectBytes(ctx, client, bucketBasic, "policy-post.txt", postPayload, openstor.GetObjectOptions{}); err != nil {
		return err
	}

	var badForm bytes.Buffer
	badWriter := multipart.NewWriter(&badForm)
	_ = badWriter.WriteField("key", "value")
	_ = badWriter.Close()
	badReq, err := http.NewRequestWithContext(ctx, http.MethodPost, env.raw.baseURL.String()+"/"+bucketBasic+"/not-allowed", bytes.NewReader(badForm.Bytes()))
	if err != nil {
		return err
	}
	badReq.Header.Set("Content-Type", badWriter.FormDataContentType())
	badReq.ContentLength = int64(badForm.Len())
	badResp, err := env.http.Do(badReq)
	if err != nil {
		return err
	}
	badBody, _ := io.ReadAll(badResp.Body)
	badResp.Body.Close()
	if err := expectError(badResp.StatusCode, badBody, http.StatusMethodNotAllowed, "MethodNotAllowed", "postpolicybucket object path"); err != nil {
		return err
	}
	cov.record("feature/postpolicy-object-path")
	return nil
}

func checkObjectLockOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	now := time.Now().UTC()
	retain1 := now.Add(2 * time.Hour)
	payload := []byte("locked payload")
	if err := putBytes(ctx, client, bucketLocked, "locked-object", payload, openstor.PutObjectOptions{
		ContentType:     "text/plain",
		Mode:            openstor.Governance,
		RetainUntilDate: retain1,
		LegalHold:       openstor.LegalHoldEnabled,
	}); err != nil {
		return fmt.Errorf("put locked object: %w", err)
	}

	mode, until, err := client.GetObjectRetention(ctx, bucketLocked, "locked-object", "")
	if err != nil || mode == nil || *mode != openstor.Governance || until == nil || !until.After(now) {
		return fmt.Errorf("get object retention: mode=%v until=%v err=%v", mode, until, err)
	}
	cov.record("getobjectretention")

	legalHold, err := client.GetObjectLegalHold(ctx, bucketLocked, "locked-object", openstor.GetObjectLegalHoldOptions{})
	if err != nil || legalHold == nil || *legalHold != openstor.LegalHoldEnabled {
		return fmt.Errorf("get object legal hold: %v err=%v", legalHold, err)
	}
	cov.record("getobjectlegalhold")

	retain2 := now.Add(3 * time.Hour)
	modeValue := openstor.Governance
	if err := client.PutObjectRetention(ctx, bucketLocked, "locked-object", openstor.PutObjectRetentionOptions{
		Mode:            &modeValue,
		RetainUntilDate: &retain2,
	}); err != nil {
		return fmt.Errorf("put object retention: %w", err)
	}
	cov.record("putobjectretention")
	_, until, err = client.GetObjectRetention(ctx, bucketLocked, "locked-object", "")
	if err != nil || until == nil || until.Before(retain1) {
		return fmt.Errorf("object retention not updated: until=%v err=%v", until, err)
	}

	off := openstor.LegalHoldDisabled
	if err := client.PutObjectLegalHold(ctx, bucketLocked, "locked-object", openstor.PutObjectLegalHoldOptions{Status: &off}); err != nil {
		return fmt.Errorf("put object legal hold off: %w", err)
	}
	on := openstor.LegalHoldEnabled
	if err := client.PutObjectLegalHold(ctx, bucketLocked, "locked-object", openstor.PutObjectLegalHoldOptions{Status: &on}); err != nil {
		return fmt.Errorf("put object legal hold on: %w", err)
	}
	cov.record("putobjectlegalhold")
	legalHold, err = client.GetObjectLegalHold(ctx, bucketLocked, "locked-object", openstor.GetObjectLegalHoldOptions{})
	if err != nil || legalHold == nil || *legalHold != openstor.LegalHoldEnabled {
		return fmt.Errorf("legal hold not restored: %v err=%v", legalHold, err)
	}
	return nil
}

func checkVersionedObjectOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	if err := putBytes(ctx, client, bucketVersioned, "ver-key", []byte("version-one"), openstor.PutObjectOptions{}); err != nil {
		return fmt.Errorf("put version one: %w", err)
	}
	if err := putBytes(ctx, client, bucketVersioned, "ver-key", []byte("version-two"), openstor.PutObjectOptions{}); err != nil {
		return fmt.Errorf("put version two: %w", err)
	}
	if err := client.RemoveObject(ctx, bucketVersioned, "ver-key", openstor.RemoveObjectOptions{}); err != nil {
		return fmt.Errorf("delete versioned object without version: %w", err)
	}

	status, _, body, err := env.raw.doSigned(ctx, http.MethodGet, "/"+bucketVersioned, signedQuery("versions"), nil, nil)
	if err != nil {
		return fmt.Errorf("list object versions: %w", err)
	}
	if err := expectSuccess(status, body, "listobjectversions"); err != nil {
		return err
	}
	if !strings.Contains(string(body), "<DeleteMarker>") || !strings.Contains(string(body), "ver-key") {
		return fmt.Errorf("version listing missing delete marker: %s", string(body))
	}
	cov.record("listobjectversions")

	var versionIDs []string
	var contents []string
	for version := range client.ListObjects(ctx, bucketVersioned, openstor.ListObjectsOptions{WithVersions: true, Recursive: true}) {
		if version.Err != nil {
			return fmt.Errorf("sdk list versions: %w", version.Err)
		}
		if version.Key != "ver-key" || version.IsDeleteMarker {
			continue
		}
		versionIDs = append(versionIDs, version.VersionID)
		data, err := readObject(ctx, client, bucketVersioned, "ver-key", openstor.GetObjectOptions{VersionID: version.VersionID})
		if err != nil {
			return fmt.Errorf("get version %s: %w", version.VersionID, err)
		}
		contents = append(contents, string(data))
	}
	if len(versionIDs) != 2 {
		return fmt.Errorf("expected 2 object versions, got %d", len(versionIDs))
	}
	sort.Strings(contents)
	if strings.Join(contents, ",") != "version-one,version-two" {
		return fmt.Errorf("versioned contents = %v", contents)
	}

	status, _, body, err = env.raw.doSigned(ctx, http.MethodGet, "/"+bucketBasic, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("list objects v1: %w", err)
	}
	if err := expectSuccess(status, body, "listobjectsv1"); err != nil {
		return err
	}
	if !strings.Contains(string(body), "persist.txt") {
		return fmt.Errorf("list v1 missing persist.txt: %s", string(body))
	}
	cov.record("listobjectsv1")

	status, _, body, err = env.raw.doSigned(ctx, http.MethodGet, "/"+bucketBasic, signedQuery("list-type", "2"), nil, nil)
	if err != nil {
		return fmt.Errorf("list objects v2: %w", err)
	}
	if err := expectSuccess(status, body, "listobjectsv2"); err != nil {
		return err
	}
	if !strings.Contains(string(body), "persist.txt") {
		return fmt.Errorf("list v2 missing persist.txt: %s", string(body))
	}
	cov.record("listobjectsv2")

	status, _, body, err = env.raw.doSigned(ctx, http.MethodGet, "/"+bucketBasic, signedQuery("list-type", "2", "metadata", "true"), nil, nil)
	if err != nil {
		return fmt.Errorf("list objects v2 metadata: %w", err)
	}
	if err := expectSuccess(status, body, "listobjectsv2M"); err != nil {
		return err
	}
	cov.record("listobjectsv2M")

	if err := client.SuspendVersioning(ctx, bucketVersioned); err != nil {
		return fmt.Errorf("suspend versioning: %w", err)
	}
	suspended, err := client.GetBucketVersioning(ctx, bucketVersioned)
	if err != nil || !suspended.Suspended() {
		return fmt.Errorf("versioning not suspended: %+v err=%v", suspended, err)
	}
	if err := putBytes(ctx, client, bucketVersioned, "susp-key", []byte("null-version"), openstor.PutObjectOptions{}); err != nil {
		return fmt.Errorf("put suspended version: %w", err)
	}
	if err := expectBytes(ctx, client, bucketVersioned, "susp-key", []byte("null-version"), openstor.GetObjectOptions{}); err != nil {
		return err
	}
	cov.record("feature/versioning-suspend")
	return nil
}

func checkExtractOperation(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tw := tar.NewWriter(gz)
	files := []struct {
		name string
		data []byte
	}{
		{"extract-e2e/one.txt", []byte("extracted one")},
		{"extract-e2e/two.txt", []byte("extracted two")},
	}
	for _, file := range files {
		header := &tar.Header{Name: file.name, Mode: 0o644, Size: int64(len(file.data)), Typeflag: tar.TypeReg, ModTime: time.Now().UTC()}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		if _, err := tw.Write(file.data); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	headers := http.Header{
		"X-Amz-Meta-Snowball-Auto-Extract": []string{"true"},
		"Content-Type":                     []string{"application/gzip"},
	}
	status, _, body, err := env.raw.doSigned(ctx, http.MethodPut, "/"+bucketBasic+"/extract-archive.tar.gz", nil, headers, archive.Bytes())
	if err != nil {
		return fmt.Errorf("put extract archive: %w", err)
	}
	if err := expectSuccess(status, body, "putobject extract"); err != nil {
		return err
	}
	for _, file := range files {
		if err := expectBytes(ctx, client, bucketBasic, file.name, file.data, openstor.GetObjectOptions{}); err != nil {
			return fmt.Errorf("extracted object %s: %w", file.name, err)
		}
	}
	cov.record("feature/putobject-extract")
	return nil
}

func checkEncryptionOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	ssec, err := encrypt.NewSSEC(ssecKey())
	if err != nil {
		return err
	}
	ssecPayload := []byte("ssec payload")
	if err := putBytes(ctx, client, bucketBasic, "ssec.txt", ssecPayload, openstor.PutObjectOptions{ServerSideEncryption: ssec, ContentType: "text/plain"}); err != nil {
		return fmt.Errorf("put ssec object: %w", err)
	}
	if err := expectBytes(ctx, client, bucketBasic, "ssec.txt", ssecPayload, openstor.GetObjectOptions{ServerSideEncryption: ssec}); err != nil {
		return fmt.Errorf("get ssec object: %w", err)
	}
	cov.record("feature/sse-c")

	ssePayload := []byte("sse-s3 payload")
	if err := putBytes(ctx, client, bucketBasic, "sse-s3.txt", ssePayload, openstor.PutObjectOptions{ServerSideEncryption: encrypt.NewSSE(), ContentType: "text/plain"}); err != nil {
		return fmt.Errorf("put sse-s3 object: %w", err)
	}
	if err := expectBytes(ctx, client, bucketBasic, "sse-s3.txt", ssePayload, openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("get sse-s3 object: %w", err)
	}
	cov.record("feature/sse-s3")
	return nil
}

func checkPresignedOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	payload := []byte("presigned payload")
	putURL, err := client.PresignedPutObject(ctx, bucketBasic, "presigned.txt", 15*time.Minute)
	if err != nil {
		return fmt.Errorf("presign put: %w", err)
	}
	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL.String(), bytes.NewReader(payload))
	if err != nil {
		return err
	}
	putReq.ContentLength = int64(len(payload))
	putResp, err := env.http.Do(putReq)
	if err != nil {
		return fmt.Errorf("presigned put: %w", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	putResp.Body.Close()
	if err := expectSuccess(putResp.StatusCode, putBody, "presigned put"); err != nil {
		return err
	}
	cov.record("feature/presigned-put")

	getURL, err := client.PresignedGetObject(ctx, bucketBasic, "presigned.txt", 15*time.Minute, nil)
	if err != nil {
		return fmt.Errorf("presign get: %w", err)
	}
	getResp, err := env.http.Get(getURL.String())
	if err != nil {
		return fmt.Errorf("presigned get: %w", err)
	}
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if err := expectSuccess(getResp.StatusCode, getBody, "presigned get"); err != nil {
		return err
	}
	if !bytes.Equal(getBody, payload) {
		return fmt.Errorf("presigned get content mismatch")
	}
	cov.record("feature/presigned-get")

	headURL, err := client.PresignedHeadObject(ctx, bucketBasic, "presigned.txt", 15*time.Minute, nil)
	if err != nil {
		return fmt.Errorf("presign head: %w", err)
	}
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, headURL.String(), nil)
	if err != nil {
		return err
	}
	headResp, err := env.http.Do(headReq)
	if err != nil {
		return fmt.Errorf("presigned head: %w", err)
	}
	_, _ = io.Copy(io.Discard, headResp.Body)
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		return fmt.Errorf("presigned head status %d", headResp.StatusCode)
	}
	cov.record("feature/presigned-head")

	deleteURL, err := client.Presign(ctx, http.MethodDelete, bucketBasic, "presigned.txt", 15*time.Minute, nil)
	if err != nil {
		return fmt.Errorf("presign delete: %w", err)
	}
	deleteReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, deleteURL.String(), nil)
	if err != nil {
		return err
	}
	deleteResp, err := env.http.Do(deleteReq)
	if err != nil {
		return fmt.Errorf("presigned delete: %w", err)
	}
	deleteBody, _ := io.ReadAll(deleteResp.Body)
	deleteResp.Body.Close()
	if deleteResp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("presigned delete: %s", responseSummary(deleteResp.StatusCode, deleteBody))
	}
	cov.record("feature/presigned-delete")
	return nil
}

func checkListenNotificationStreams(ctx context.Context, env *environment, cov *coverageRecorder) error {
	for _, path := range []string{"/" + bucketBasic, "/"} {
		streamCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := env.raw.streamSigned(streamCtx, http.MethodGet, path, signedQuery("events", "s3:ObjectCreated:*"))
		if err != nil {
			cancel()
			return fmt.Errorf("listen notification %s: %w", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			cancel()
			return fmt.Errorf("listen notification %s: %s", path, responseSummary(resp.StatusCode, body))
		}
		reader := bufio.NewReader(resp.Body)
		if _, err := reader.ReadByte(); err != nil {
			resp.Body.Close()
			cancel()
			return fmt.Errorf("listen notification %s stream read: %w", path, err)
		}
		cancel()
		resp.Body.Close()
	}
	cov.record("listennotification")
	return nil
}

func checkNegativeSecurity(ctx context.Context, env *environment, cov *coverageRecorder) error {
	anonymousURL := strings.TrimSuffix(env.raw.baseURL.String(), "/") + "/" + bucketBasic + "/persist.txt"
	// e2e-basic has no bucket policy at this point, so an anonymous read must fail.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, anonymousURL, nil)
	if err != nil {
		return err
	}
	resp, err := env.http.Do(req)
	if err != nil {
		return fmt.Errorf("anonymous request: %w", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		return fmt.Errorf("anonymous get: want 403, got %s", responseSummary(resp.StatusCode, body))
	}
	cov.record("feature/anonymous-denied")

	kmsHeaders := http.Header{"X-Amz-Server-Side-Encryption": []string{"aws:kms"}}
	status, _, body, err := env.raw.doSigned(ctx, http.MethodPut, "/"+bucketBasic+"/kms.txt", nil, kmsHeaders, []byte("reject me"))
	if err != nil {
		return fmt.Errorf("kms rejection request: %w", err)
	}
	if err := expectError(status, body, http.StatusNotImplemented, "NotImplemented", "sse-kms rejection"); err != nil {
		return err
	}
	cov.record("feature/sse-kms-rejected")

	if err := restorePersistentBucketConfig(ctx, env); err != nil {
		return err
	}
	return nil
}

func restorePersistentBucketConfig(ctx context.Context, env *environment) error {
	client := env.client
	if err := client.SetBucketEncryption(ctx, bucketBasic, sse.NewConfigurationSSES3()); err != nil {
		return fmt.Errorf("restore persistent bucket encryption: %w", err)
	}
	return nil
}
