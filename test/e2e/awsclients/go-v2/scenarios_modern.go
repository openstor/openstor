package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func scenarioSignedTrailer(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "trailer")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	payload := []byte("signed streaming trailer payload")
	key := "signed-trailer.txt"
	digest, err := signedStreamingTrailerPut(ctx, env, bucket, key, payload)
	if err != nil {
		return nil, nil, err
	}
	got, _, err := getObjectBytes(ctx, env.client, bucket, key, func(in *s3.GetObjectInput) {
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if err != nil {
		return nil, nil, fmt.Errorf("read signed trailer object: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return nil, nil, fmt.Errorf("signed trailer payload mismatch")
	}
	return []string{"trailer-signed"}, map[string]any{"checksum": digest}, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

func trailerSigningKey(secret, date, region string) []byte {
	dateKey := hmacSHA256([]byte("AWS4"+secret), date)
	regionKey := hmacSHA256(dateKey, region)
	serviceKey := hmacSHA256(regionKey, "s3")
	return hmacSHA256(serviceKey, "aws4_request")
}

func signedStreamingTrailerPut(ctx context.Context, env *environment, bucket, key string, payload []byte) (string, error) {
	baseURL, err := url.Parse(env.endpoint)
	if err != nil {
		return "", err
	}
	reqURL := *baseURL
	reqURL.Path = "/" + bucket + "/" + key
	requestTime := time.Now().UTC()
	amzDate := requestTime.Format("20060102T150405Z")
	shortDate := requestTime.Format("20060102")
	scope := shortDate + "/" + env.region + "/s3/aws4_request"
	marker := "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"
	checksumHeader := "x-amz-checksum-crc32c"
	crc := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	_, _ = crc.Write(payload)
	trailerValue := base64.StdEncoding.EncodeToString(crc.Sum(nil))

	canonicalHeaders := fmt.Sprintf("content-encoding:aws-chunked\nhost:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\nx-amz-decoded-content-length:%d\nx-amz-trailer:%s\n",
		reqURL.Host, marker, amzDate, len(payload), checksumHeader)
	signedHeaders := "content-encoding;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-trailer"
	canonicalRequest := strings.Join([]string{
		http.MethodPut,
		reqURL.EscapedPath(),
		"",
		canonicalHeaders,
		signedHeaders,
		marker,
	}, "\n")
	canonicalHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		hex.EncodeToString(canonicalHash[:]),
	}, "\n")
	signingKey := trailerSigningKey(env.secretKey, shortDate, env.region)
	seed := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	var body bytes.Buffer
	previous := seed
	chunkSize := 8
	for offset := 0; offset < len(payload); {
		end := offset + chunkSize
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[offset:end]
		chunkHash := sha256.Sum256(chunk)
		chunkStringToSign := strings.Join([]string{
			"AWS4-HMAC-SHA256-PAYLOAD",
			amzDate,
			scope,
			previous,
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			hex.EncodeToString(chunkHash[:]),
		}, "\n")
		previous = hex.EncodeToString(hmacSHA256(signingKey, chunkStringToSign))
		fmt.Fprintf(&body, "%x;chunk-signature=%s\r\n", len(chunk), previous)
		body.Write(chunk)
		body.WriteString("\r\n")
		offset = end
	}
	zeroStringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-PAYLOAD",
		amzDate,
		scope,
		previous,
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	}, "\n")
	previous = hex.EncodeToString(hmacSHA256(signingKey, zeroStringToSign))
	fmt.Fprintf(&body, "0;chunk-signature=%s\r\n", previous)
	canonicalTrailer := checksumHeader + ":" + trailerValue + "\n"
	trailerHash := sha256.Sum256([]byte(canonicalTrailer))
	finalStringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256-TRAILER",
		amzDate,
		scope,
		previous,
		hex.EncodeToString(trailerHash[:]),
	}, "\n")
	finalSignature := hex.EncodeToString(hmacSHA256(signingKey, finalStringToSign))
	body.WriteString(canonicalTrailer)
	body.WriteString("\r\n")
	body.WriteString("x-amz-trailer-signature:" + finalSignature + "\r\n\r\n")

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, reqURL.String(), bytes.NewReader(body.Bytes()))
	if err != nil {
		return "", err
	}
	req.ContentLength = int64(body.Len())
	req.Header.Set("Content-Encoding", "aws-chunked")
	req.Header.Set("X-Amz-Content-Sha256", marker)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Decoded-Content-Length", strconv.Itoa(len(payload)))
	req.Header.Set("X-Amz-Trailer", checksumHeader)
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		env.accessKey, scope, signedHeaders, seed))
	resp, err := env.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("signed streaming trailer request: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("signed streaming trailer status=%d body=%s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return trailerValue, nil
}

func scenarioConditionals(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "conditional")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	sourcePayload := []byte("conditional source data")
	put, err := putObjectBytes(ctx, env.client, bucket, "source", sourcePayload, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
	})
	if err != nil {
		return nil, nil, fmt.Errorf("conditional source put: %w", err)
	}
	sourceETag := aws.ToString(put.ETag)

	if _, err := env.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copy-target"), CopySource: aws.String(copySource(bucket, "source")),
		IfNoneMatch: aws.String("*"),
	}); err != nil {
		return nil, nil, fmt.Errorf("conditional copy create success path: %w", err)
	}
	if _, err := env.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copy-target"), CopySource: aws.String(copySource(bucket, "source")),
		IfNoneMatch: aws.String("*"),
	}); expectCode(err, "PreconditionFailed") != nil {
		return nil, nil, fmt.Errorf("conditional copy create-only failure: %v", err)
	}
	// Destination If-Match success and failure.
	headCopy, err := headObject(ctx, env.client, bucket, "copy-target")
	if err != nil {
		return nil, nil, err
	}
	if _, err := env.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copy-target"), CopySource: aws.String(copySource(bucket, "source")),
		IfMatch: headCopy.ETag,
	}); err != nil {
		return nil, nil, fmt.Errorf("conditional copy If-Match success path: %w", err)
	}
	if _, err := env.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("copy-target"), CopySource: aws.String(copySource(bucket, "source")),
		IfMatch: aws.String(`"wrong-etag"`),
	}); expectCode(err, "PreconditionFailed") != nil {
		return nil, nil, fmt.Errorf("conditional copy If-Match failure: %v", err)
	}

	// Conditional completion create-only and stale If-Match.
	part := []byte("conditional completion payload")
	startUpload := func(key string) (*s3.CreateMultipartUploadOutput, *s3.UploadPartOutput) {
		create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String(key), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			return nil, nil
		}
		up, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String(key), UploadId: create.UploadId, PartNumber: aws.Int32(1),
			Body: bytes.NewReader(part), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			return create, nil
		}
		return create, up
	}
	create1, up1 := startUpload("complete-target")
	if create1 == nil || up1 == nil {
		return nil, nil, fmt.Errorf("conditional completion fixture upload failed")
	}
	completePart := func(up *s3.UploadPartOutput) *types.CompletedMultipartUpload {
		return &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{
			PartNumber: aws.Int32(1), ETag: up.ETag, ChecksumSHA256: up.ChecksumSHA256,
		}}}
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("complete-target"), UploadId: create1.UploadId,
		MultipartUpload: completePart(up1), IfNoneMatch: aws.String("*"),
	}); err != nil {
		return nil, nil, fmt.Errorf("conditional completion create-only success path: %w", err)
	}
	headComplete, err := headObject(ctx, env.client, bucket, "complete-target")
	if err != nil {
		return nil, nil, err
	}
	create2, up2 := startUpload("complete-target")
	if create2 == nil || up2 == nil {
		return nil, nil, fmt.Errorf("conditional completion second fixture failed")
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("complete-target"), UploadId: create2.UploadId,
		MultipartUpload: completePart(up2), IfNoneMatch: aws.String("*"),
	}); expectCode(err, "PreconditionFailed") != nil {
		return nil, nil, fmt.Errorf("conditional completion create-only failure: %v", err)
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("complete-target"), UploadId: create2.UploadId,
		MultipartUpload: completePart(up2), IfMatch: aws.String(`"wrong-etag"`),
	}); expectCode(err, "PreconditionFailed") != nil {
		return nil, nil, fmt.Errorf("conditional completion If-Match failure: %v", err)
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("complete-target"), UploadId: create2.UploadId,
		MultipartUpload: completePart(up2), IfMatch: headComplete.ETag,
	}); err != nil {
		return nil, nil, fmt.Errorf("conditional completion If-Match success path: %w", err)
	}

	// Conditional delete success/failure and no-mutation proof.
	deletePayload := []byte("conditional delete payload")
	_, err = putObjectBytes(ctx, env.client, bucket, "delete-target", deletePayload, nil)
	if err != nil {
		return nil, nil, err
	}
	if _, err := env.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("delete-target"), IfMatch: aws.String(`"wrong-etag"`),
	}); expectCode(err, "PreconditionFailed") != nil {
		return nil, nil, fmt.Errorf("conditional delete wrong ETag: %v", err)
	}
	got, _, err := getObjectBytes(ctx, env.client, bucket, "delete-target", nil)
	if err != nil || !bytes.Equal(got, deletePayload) {
		return nil, nil, fmt.Errorf("failed conditional delete mutated object err=%v", err)
	}
	headDelete, err := headObject(ctx, env.client, bucket, "delete-target")
	if err != nil {
		return nil, nil, err
	}
	if _, err := env.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("delete-target"), IfMatch: headDelete.ETag,
	}); err != nil {
		return nil, nil, fmt.Errorf("conditional delete success path: %w", err)
	}
	if _, err := headObject(ctx, env.client, bucket, "delete-target"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("successful conditional delete left object: %v", err)
	}
	// Source object was not mutated by failed copy/delete attempts.
	got, _, err = getObjectBytes(ctx, env.client, bucket, "source", nil)
	if err != nil || !bytes.Equal(got, sourcePayload) {
		return nil, nil, fmt.Errorf("conditional operations mutated source err=%v", err)
	}
	_ = sourceETag
	return []string{"conditional-copy", "conditional-completion", "conditional-delete", "negative-no-mutation"}, map[string]any{
		"copyTarget":       "copy-target",
		"completeTarget":   "complete-target",
		"deleteTarget":     "delete-target",
		"sourceETag":       sourceETag,
		"currentETagAfter": aws.ToString(headComplete.ETag),
	}, nil
}

func scenarioMultipartVersionID(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "versionid")
	if env.topology == "fs" {
		if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
			return nil, nil, err
		}
		// FS explicitly rejects bucket versioning; multipart VersionId is
		// verified on the local single-pool topology.
		if _, err := env.client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket:                  aws.String(bucket),
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
		}); apiErrorCode(err) != "NotImplemented" {
			return nil, nil, fmt.Errorf("FS PutBucketVersioning expected NotImplemented, got %v", err)
		}
		payload := []byte("fs multipart without versioning")
		create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("fs-multipart"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("FS multipart create: %w", err)
		}
		up, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String("fs-multipart"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
			Body: bytes.NewReader(payload), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("FS multipart part: %w", err)
		}
		if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("fs-multipart"), UploadId: create.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{
				PartNumber: aws.Int32(1), ETag: up.ETag, ChecksumSHA256: up.ChecksumSHA256,
			}}},
		}); err != nil {
			return nil, nil, fmt.Errorf("FS multipart complete: %w", err)
		}
		got, _, err := getObjectBytes(ctx, env.client, bucket, "fs-multipart", nil)
		if err != nil || !bytes.Equal(got, payload) {
			return nil, nil, fmt.Errorf("FS multipart readback err=%v", err)
		}
		return nil, map[string]any{
			"versioning":    "NotImplemented",
			"verifiedOn":    "single-pool",
			"multipartRead": true,
		}, nil
	}
	if err := ensureBucket(ctx, env.client, bucket, true, false); err != nil {
		return nil, nil, err
	}
	payloadA := []byte("multipart version A")
	payloadB := []byte("multipart version B")
	createA, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("versioned-multipart"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create A: %w", err)
	}
	if aws.ToString(createA.VersionId) == "" {
		return nil, nil, fmt.Errorf("CreateMultipartUpload A returned empty VersionId")
	}
	time.Sleep(20 * time.Millisecond)
	createB, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("versioned-multipart"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create B: %w", err)
	}
	if aws.ToString(createB.VersionId) == "" || aws.ToString(createA.VersionId) == aws.ToString(createB.VersionId) {
		return nil, nil, fmt.Errorf("multipart VersionIds were not distinct: A=%q B=%q", aws.ToString(createA.VersionId), aws.ToString(createB.VersionId))
	}
	uploadAndComplete := func(create *s3.CreateMultipartUploadOutput, payload []byte) (*s3.CompleteMultipartUploadOutput, error) {
		up, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String("versioned-multipart"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
			Body: bytes.NewReader(payload), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		})
		if err != nil {
			return nil, err
		}
		return env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String("versioned-multipart"), UploadId: create.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{
				PartNumber: aws.Int32(1), ETag: up.ETag, ChecksumSHA256: up.ChecksumSHA256,
			}}},
		})
	}
	completeB, err := uploadAndComplete(createB, payloadB)
	if err != nil {
		return nil, nil, fmt.Errorf("complete B: %w", err)
	}
	if aws.ToString(completeB.VersionId) != aws.ToString(createB.VersionId) {
		return nil, nil, fmt.Errorf("complete B VersionId = %q, want initiation %q", aws.ToString(completeB.VersionId), aws.ToString(createB.VersionId))
	}
	completeA, err := uploadAndComplete(createA, payloadA)
	if err != nil {
		return nil, nil, fmt.Errorf("complete A: %w", err)
	}
	if aws.ToString(completeA.VersionId) != aws.ToString(createA.VersionId) {
		return nil, nil, fmt.Errorf("complete A VersionId = %q, want initiation %q", aws.ToString(completeA.VersionId), aws.ToString(createA.VersionId))
	}
	// Initiation-time ordering keeps B current even though A completed last.
	got, _, err := getObjectBytes(ctx, env.client, bucket, "versioned-multipart", nil)
	if err != nil || !bytes.Equal(got, payloadB) {
		return nil, nil, fmt.Errorf("current version after older completion = %q err=%v, want B", got, err)
	}
	gotA, _, err := getObjectBytes(ctx, env.client, bucket, "versioned-multipart", func(in *s3.GetObjectInput) {
		in.VersionId = createA.VersionId
	})
	if err != nil || !bytes.Equal(gotA, payloadA) {
		return nil, nil, fmt.Errorf("historical A version = %q err=%v", gotA, err)
	}
	versions, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String("versioned-multipart")})
	if err != nil {
		return nil, nil, err
	}
	if len(versions.Versions) != 2 {
		return nil, nil, fmt.Errorf("ListObjectVersions count = %d, want 2", len(versions.Versions))
	}
	return []string{"multipart-versionid"}, map[string]any{
		"versionAId": aws.ToString(createA.VersionId),
		"versionBId": aws.ToString(createB.VersionId),
	}, nil
}

func scenarioEventHold(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "eventhold")
	if err := ensureBucket(ctx, env.client, bucket, true, true); err != nil {
		return nil, nil, err
	}
	if _, err := env.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
		Bucket: aws.String(bucket),
		ObjectLockConfiguration: &types.ObjectLockConfiguration{
			ObjectLockEnabled: types.ObjectLockEnabledEnabled,
			Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{
				Mode:             types.ObjectLockRetentionModeGovernance,
				DefaultEventHold: &types.EventHoldDuration{Days: aws.Int32(7)},
			}},
		},
	}); err != nil {
		return nil, nil, fmt.Errorf("put event-hold bucket config: %w", err)
	}
	// Default inheritance.
	if _, err := putObjectBytes(ctx, env.client, bucket, "default-event", []byte("default event hold"), nil); err != nil {
		return nil, nil, fmt.Errorf("put default event object: %w", err)
	}
	defHead, err := headObject(ctx, env.client, bucket, "default-event")
	if err != nil {
		return nil, nil, fmt.Errorf("head default event object: %w", err)
	}
	if defHead.ObjectLockEventHold != types.ObjectLockEventHoldOn || aws.ToInt32(defHead.ObjectLockEventHoldDurationDays) != 7 {
		return nil, nil, fmt.Errorf("default event hold headers = %q/%d", defHead.ObjectLockEventHold, aws.ToInt32(defHead.ObjectLockEventHoldDurationDays))
	}
	// Explicit event hold with release and retention view.
	putOut, err := putObjectBytes(ctx, env.client, bucket, "explicit-event", []byte("explicit event hold"), func(in *s3.PutObjectInput) {
		in.ObjectLockMode = types.ObjectLockModeGovernance
		in.ObjectLockEventHold = types.ObjectLockEventHoldOn
		in.ObjectLockEventHoldDurationDays = aws.Int32(5)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("put explicit event object: %w", err)
	}
	ret, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("explicit-event"), VersionId: putOut.VersionId,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("get explicit event retention: %w", err)
	}
	if ret.Retention == nil || ret.Retention.EventHold != types.ObjectLockEventHoldOn ||
		ret.Retention.EventHoldDuration == nil || aws.ToInt32(ret.Retention.EventHoldDuration.Days) != 5 ||
		ret.Retention.RetainUntilDate == nil || !ret.Retention.RetainUntilDate.After(time.Now().Add(4*24*time.Hour)) {
		return nil, nil, fmt.Errorf("explicit event retention = %+v", ret.Retention)
	}
	headEvent, err := env.client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String("explicit-event"), VersionId: putOut.VersionId})
	if err != nil {
		return nil, nil, fmt.Errorf("head explicit event object: %w", err)
	}
	if headEvent.ObjectLockEventHold != types.ObjectLockEventHoldOn || headEvent.ObjectLockRetainUntilDate == nil {
		return nil, nil, fmt.Errorf("explicit event headers = %q/%v", headEvent.ObjectLockEventHold, headEvent.ObjectLockRetainUntilDate)
	}
	if _, err := env.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("explicit-event"), VersionId: putOut.VersionId,
		Retention: &types.ObjectLockRetention{EventHold: types.ObjectLockEventHoldOff},
	}); err != nil {
		return nil, nil, fmt.Errorf("release event hold OFF: %w", err)
	}
	released, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("explicit-event"), VersionId: putOut.VersionId,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("get released retention: %w", err)
	}
	if released.Retention == nil || released.Retention.EventHold != types.ObjectLockEventHoldOff || released.Retention.RetainUntilDate == nil {
		return nil, nil, fmt.Errorf("released retention = %+v", released.Retention)
	}
	// Reactivate ON with a new duration; state must clear OFF release marker.
	if _, err := env.client.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("explicit-event"), VersionId: putOut.VersionId,
		Retention: &types.ObjectLockRetention{
			Mode: types.ObjectLockRetentionModeCompliance, EventHold: types.ObjectLockEventHoldOn,
			EventHoldDuration: &types.EventHoldDuration{Days: aws.Int32(3)},
		},
	}); err != nil {
		return nil, nil, fmt.Errorf("reactivate event hold: %w", err)
	}
	reactivated, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(bucket), Key: aws.String("explicit-event"), VersionId: putOut.VersionId,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("get reactivated retention: %w", err)
	}
	if reactivated.Retention == nil || reactivated.Retention.EventHold != types.ObjectLockEventHoldOn ||
		reactivated.Retention.Mode != types.ObjectLockRetentionModeCompliance ||
		reactivated.Retention.EventHoldDuration == nil || aws.ToInt32(reactivated.Retention.EventHoldDuration.Days) != 3 {
		return nil, nil, fmt.Errorf("reactivated retention = %+v", reactivated.Retention)
	}
	return []string{"event-hold"}, map[string]any{
		"defaultDays":         7,
		"explicitDays":        5,
		"releasedRetainUntil": released.Retention.RetainUntilDate.UTC().Format(time.RFC3339),
	}, nil
}

func scenarioNegativeNoMutation(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "negative")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	wrongDigest := b64ZeroDigest(32)
	_, err := putObjectBytes(ctx, env.client, bucket, "bad-checksum", []byte("bad checksum payload"), func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
		in.ChecksumSHA256 = aws.String(wrongDigest)
	})
	if err := expectAPIError(err, "BadDigest"); err != nil {
		return nil, nil, fmt.Errorf("wrong checksum upload: %w", err)
	}
	if _, err := headObject(ctx, env.client, bucket, "bad-checksum"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("wrong checksum upload created object: %v", err)
	}
	_, err = putObjectBytes(ctx, env.client, bucket, "kms-object", []byte("reject kms"), func(in *s3.PutObjectInput) {
		in.ServerSideEncryption = types.ServerSideEncryptionAwsKms
	})
	if err := expectAPIError(err, "NotImplemented"); err != nil {
		return nil, nil, fmt.Errorf("KMS upload should be unsupported: %w", err)
	}
	if _, err := headObject(ctx, env.client, bucket, "kms-object"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("KMS-rejected upload created object: %v", err)
	}
	// SSE-C GetPart rejection: create SSE-C multipart upload with root and verify GetPart fails closed.
	keyBytes := bytes.Repeat([]byte{0x42}, 32)
	keyB64 := base64.StdEncoding.EncodeToString(keyBytes)
	md5Bytes := md5.Sum(keyBytes)
	md5B64 := base64.StdEncoding.EncodeToString(md5Bytes[:])
	create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("ssec-part"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String(keyB64), SSECustomerKeyMD5: aws.String(md5B64),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("create SSE-C upload: %w", err)
	}
	up, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("ssec-part"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
		Body: bytes.NewReader([]byte("ssec part payload")), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String(keyB64), SSECustomerKeyMD5: aws.String(md5B64),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("upload SSE-C part: %w", err)
	}
	_ = up
	if _, err := env.client.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(bucket), Key: aws.String("ssec-part"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
	}); expectCode(err, "InvalidArgument") != nil {
		return nil, nil, fmt.Errorf("SSE-C GetPart should fail closed with InvalidArgument: %v", err)
	}
	if env.topology == "fs" {
		// FS explicitly rejects event-hold bucket defaults with NotImplemented.
		_, err := env.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
			Bucket: aws.String(bucket),
			ObjectLockConfiguration: &types.ObjectLockConfiguration{
				ObjectLockEnabled: types.ObjectLockEnabledEnabled,
				Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{
					Mode:             types.ObjectLockRetentionModeGovernance,
					DefaultEventHold: &types.EventHoldDuration{Days: aws.Int32(5)},
				}},
			},
		})
		if expectCode(err, "NotImplemented") != nil {
			return nil, nil, fmt.Errorf("FS event-hold config expected NotImplemented: %v", err)
		}
	}
	return []string{"negative-no-mutation"}, map[string]any{
		"wrongChecksumCode": "BadDigest",
		"kmsCode":           "NotImplemented",
	}, nil
}

func scenarioRestartPrepare(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "restart")
	if err := ensureBucket(ctx, env.client, bucket, env.topology != "fs", false); err != nil {
		return nil, nil, err
	}
	defaultData := patternData(1<<20+31, 29)
	if _, err := putObjectBytes(ctx, env.client, bucket, "persist-default", defaultData, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
	}); err != nil {
		return nil, nil, fmt.Errorf("restart prepare default put: %w", err)
	}
	part1 := patternData(5<<20, 31)
	part2 := patternData(123, 33)
	all := append(append([]byte{}, part1...), part2...)
	create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("persist-multipart"), ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		return nil, nil, err
	}
	up1, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("persist-multipart"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
		Body: bytes.NewReader(part1), ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		return nil, nil, err
	}
	up2, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("persist-multipart"), UploadId: create.UploadId, PartNumber: aws.Int32(2),
		Body: bytes.NewReader(part2), ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("persist-multipart"), UploadId: create.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumCRC64NVME: up1.ChecksumCRC64NVME},
			{PartNumber: aws.Int32(2), ETag: up2.ETag, ChecksumCRC64NVME: up2.ChecksumCRC64NVME},
		}},
	}); err != nil {
		return nil, nil, err
	}
	if _, err := putObjectBytes(ctx, env.client, bucket, "persist-versioned", []byte("version-one"), nil); err != nil {
		return nil, nil, err
	}
	if env.topology != "fs" {
		if _, err := putObjectBytes(ctx, env.client, bucket, "persist-versioned", []byte("version-two"), nil); err != nil {
			return nil, nil, err
		}
	} else if _, err := putObjectBytes(ctx, env.client, bucket, "persist-versioned", []byte("version-two"), nil); err != nil {
		return nil, nil, err
	}
	_ = all
	if env.topology == "single-pool" {
		lockBucket := bucketName(env, "restart-lock")
		if err := ensureBucket(ctx, env.client, lockBucket, true, true); err != nil {
			return nil, nil, err
		}
		if _, err := putObjectBytes(ctx, env.client, lockBucket, "persist-event", []byte("persist event hold"), func(in *s3.PutObjectInput) {
			in.ObjectLockMode = types.ObjectLockModeGovernance
			in.ObjectLockEventHold = types.ObjectLockEventHoldOn
			in.ObjectLockEventHoldDurationDays = aws.Int32(5)
		}); err != nil {
			return nil, nil, fmt.Errorf("restart prepare event hold put: %w", err)
		}
	}
	return []string{"restart-persistence"}, map[string]any{"prepared": true}, nil
}

func scenarioRestartVerify(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "restart")
	defaultData := patternData(1<<20+31, 29)
	got, out, err := getObjectBytes(ctx, env.client, bucket, "persist-default", func(in *s3.GetObjectInput) {
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if err != nil || !bytes.Equal(got, defaultData) {
		return nil, nil, fmt.Errorf("persisted default object mismatch err=%v", err)
	}
	wantSHA := sha256.Sum256(defaultData)
	if gotDigest := getOutputChecksum(out, types.ChecksumAlgorithmSha256); gotDigest != base64.StdEncoding.EncodeToString(wantSHA[:]) {
		return nil, nil, fmt.Errorf("persisted default checksum = %q", gotDigest)
	}
	part1 := patternData(5<<20, 31)
	part2 := patternData(123, 33)
	all := append(append([]byte{}, part1...), part2...)
	const expectedMultipartDigest = "pQHJ3MrHkOE="
	mpGot, mpGetOut, err := getObjectBytes(ctx, env.client, bucket, "persist-multipart", func(in *s3.GetObjectInput) {
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if err != nil || !bytes.Equal(mpGot, all) {
		return nil, nil, fmt.Errorf("persisted multipart object mismatch err=%v", err)
	}
	if got := getOutputChecksum(mpGetOut, types.ChecksumAlgorithmCrc64nvme); got != expectedMultipartDigest {
		return nil, nil, fmt.Errorf("persisted multipart GetObject CRC64NVME = %q, want %q", got, expectedMultipartDigest)
	}
	attrs, err := env.client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("persist-multipart"),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts, types.ObjectAttributesObjectSize},
	})
	if err != nil {
		return nil, nil, err
	}
	if attrs.ObjectParts == nil || aws.ToInt32(attrs.ObjectParts.TotalPartsCount) != 2 || attrs.Checksum == nil || aws.ToString(attrs.Checksum.ChecksumCRC64NVME) != expectedMultipartDigest {
		return nil, nil, fmt.Errorf("persisted multipart attributes = %+v, want CRC64NVME %q", attrs, expectedMultipartDigest)
	}
	details := map[string]any{
		"defaultObject":         "persist-default",
		"multipartParts":        2,
		"multipartDigest":       expectedMultipartDigest,
		"multipartDigestSource": "independent-expected",
	}
	if env.topology != "fs" {
		versions, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String("persist-versioned")})
		if err != nil {
			return nil, nil, err
		}
		if len(versions.Versions) != 2 {
			return nil, nil, fmt.Errorf("persisted version count = %d, want 2", len(versions.Versions))
		}
		details["versions"] = len(versions.Versions)
	} else {
		if _, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String("persist-versioned")}); expectCode(err, "NotImplemented") != nil {
			return nil, nil, fmt.Errorf("FS persisted ListObjectVersions expected NotImplemented: %v", err)
		}
		details["versioning"] = "NotImplemented"
	}
	verGot, _, err := getObjectBytes(ctx, env.client, bucket, "persist-versioned", nil)
	if err != nil || string(verGot) != "version-two" {
		return nil, nil, fmt.Errorf("persisted current version = %q err=%v", verGot, err)
	}
	if env.topology == "single-pool" {
		lockBucket := bucketName(env, "restart-lock")
		ret, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{Bucket: aws.String(lockBucket), Key: aws.String("persist-event")})
		if err != nil {
			return nil, nil, fmt.Errorf("persisted event retention: %w", err)
		}
		if ret.Retention == nil || ret.Retention.EventHold != types.ObjectLockEventHoldOn ||
			ret.Retention.EventHoldDuration == nil || aws.ToInt32(ret.Retention.EventHoldDuration.Days) != 5 {
			return nil, nil, fmt.Errorf("persisted event retention = %+v", ret.Retention)
		}
	}
	return []string{"restart-persistence"}, details, nil
}

func scenarioTopologyUnsupported(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "topology")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	baseline := []byte("topology baseline")
	put, err := putObjectBytes(ctx, env.client, bucket, "baseline", baseline, nil)
	if err != nil {
		return nil, nil, err
	}
	if _, err := putObjectBytes(ctx, env.client, bucket, "conditional-new", []byte("new"), func(in *s3.PutObjectInput) {
		in.IfNoneMatch = aws.String("*")
	}); expectCode(err, "NotImplemented") != nil {
		return nil, nil, fmt.Errorf("conditional PUT on unsupported topology: %v", err)
	}
	if _, err := headObject(ctx, env.client, bucket, "conditional-new"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("rejected conditional PUT created object: %v", err)
	}
	if _, err := env.client.CopyObject(ctx, &s3.CopyObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("conditional-copy"), CopySource: aws.String(copySource(bucket, "baseline")),
		IfNoneMatch: aws.String("*"),
	}); expectCode(err, "NotImplemented") != nil {
		return nil, nil, fmt.Errorf("conditional copy on unsupported topology: %v", err)
	}
	if _, err := headObject(ctx, env.client, bucket, "conditional-copy"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("rejected conditional copy created object: %v", err)
	}
	create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("conditional-complete"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, err
	}
	up, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("conditional-complete"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
		Body: bytes.NewReader([]byte("part")), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("conditional-complete"), UploadId: create.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{{
			PartNumber: aws.Int32(1), ETag: up.ETag, ChecksumSHA256: up.ChecksumSHA256,
		}}},
		IfNoneMatch: aws.String("*"),
	}); expectCode(err, "NotImplemented") != nil {
		return nil, nil, fmt.Errorf("conditional completion on unsupported topology: %v", err)
	}
	if _, err := headObject(ctx, env.client, bucket, "conditional-complete"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("rejected conditional completion committed object: %v", err)
	}
	if _, err := env.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("baseline"), IfMatch: put.ETag,
	}); expectCode(err, "NotImplemented") != nil {
		return nil, nil, fmt.Errorf("conditional delete on unsupported topology: %v", err)
	}
	got, _, err := getObjectBytes(ctx, env.client, bucket, "baseline", nil)
	if err != nil || !bytes.Equal(got, baseline) {
		return nil, nil, fmt.Errorf("rejected conditional delete mutated object err=%v", err)
	}
	return []string{"topology-" + strings.ReplaceAll(env.topology, "-", "") + "-501"}, map[string]any{
		"conditionalPut":        "NotImplemented",
		"conditionalCopy":       "NotImplemented",
		"conditionalCompletion": "NotImplemented",
		"conditionalDelete":     "NotImplemented",
	}, nil
}
