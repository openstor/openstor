package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type deleteWireRecord struct {
	method   string
	path     string
	rawQuery string
	header   http.Header
	body     []byte
}

type deleteWireRecorder struct {
	next http.RoundTripper
	mu   sync.Mutex
	seen []deleteWireRecord
}

func (r *deleteWireRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		data, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(data))
		body = data
	}
	record := deleteWireRecord{
		method:   req.Method,
		path:     req.URL.Path,
		rawQuery: req.URL.RawQuery,
		header:   req.Header.Clone(),
		body:     body,
	}
	r.mu.Lock()
	r.seen = append(r.seen, record)
	r.mu.Unlock()
	return r.next.RoundTrip(req)
}

func (r *deleteWireRecorder) take() []deleteWireRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	records := append([]deleteWireRecord(nil), r.seen...)
	r.seen = nil
	return records
}

func newDeleteRecordingClient(env *environment) (*s3.Client, *deleteWireRecorder, error) {
	recorder := &deleteWireRecorder{next: env.httpClient.Transport}
	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion(env.region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(env.accessKey, env.secretKey, "")),
		config.WithHTTPClient(&http.Client{Transport: recorder}),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("load AWS config for recording client: %w", err)
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(env.endpoint)
		o.UsePathStyle = true
	})
	return client, recorder, nil
}

func callDeleteObjects(ctx context.Context, client *s3.Client, recorder *deleteWireRecorder, input *s3.DeleteObjectsInput) (*s3.DeleteObjectsOutput, []deleteWireRecord, error) {
	recorder.take()
	out, err := client.DeleteObjects(ctx, input)
	return out, recorder.take(), err
}

func verifyDeleteObjectsWire(records []deleteWireRecord) (string, string, error) {
	found := false
	for _, record := range records {
		if record.method != http.MethodPost || !strings.Contains(record.rawQuery, "delete") {
			continue
		}
		found = true
		var value string
		for name, values := range record.header {
			if !strings.EqualFold(name, "x-amz-checksum-crc32") {
				continue
			}
			if len(values) != 1 {
				return "", "", fmt.Errorf("x-amz-checksum-crc32 has %d values, want 1", len(values))
			}
			value = values[0]
		}
		if value == "" {
			return "", "", fmt.Errorf("DeleteObjects wire request omitted x-amz-checksum-crc32 (headers=%v)", record.header)
		}
		digest := crc32.NewIEEE()
		_, _ = digest.Write(record.body)
		want := base64.StdEncoding.EncodeToString(digest.Sum(nil))
		if value != want {
			return "", "", fmt.Errorf("DeleteObjects x-amz-checksum-crc32 = %q, want CRC32(body) %q", value, want)
		}
	}
	if !found {
		return "", "", fmt.Errorf("no DeleteObjects request was captured on the wire")
	}
	return "x-amz-checksum-crc32", "verified", nil
}

func deleteOutputDeletedKeys(out *s3.DeleteObjectsOutput) map[string]int {
	keys := map[string]int{}
	if out == nil {
		return keys
	}
	for _, item := range out.Deleted {
		keys[aws.ToString(item.Key)]++
	}
	return keys
}

func deleteOutputErrors(out *s3.DeleteObjectsOutput) map[string]string {
	errs := map[string]string{}
	if out == nil {
		return errs
	}
	for _, item := range out.Errors {
		errs[aws.ToString(item.Key)] = aws.ToString(item.Code)
	}
	return errs
}

func scenarioDeleteObjectsChecksumETag(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "deleteobjects")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	recordingClient, recorder, err := newDeleteRecordingClient(env)
	if err != nil {
		return nil, nil, err
	}
	put := func(key string, payload []byte) (*s3.PutObjectOutput, error) {
		return putObjectBytes(ctx, env.client, bucket, key, payload, nil)
	}
	checksumHeader := ""
	checksumValue := ""
	wireCalls := 0
	verifyWire := func(records []deleteWireRecord) error {
		name, value, err := verifyDeleteObjectsWire(records)
		if err != nil {
			return err
		}
		checksumHeader = name
		checksumValue = value
		wireCalls++
		return nil
	}

	// Conditional batch: matched item deletes, mismatched item reports
	// PreconditionFailed per item and leaves the object unchanged.
	matchedPayload := []byte("delete matched")
	mismatchPayload := []byte("keep mismatch")
	matchedPut, err := put("batch/matched", matchedPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("put matched object: %w", err)
	}
	mismatchPut, err := put("batch/mismatch", mismatchPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("put mismatch object: %w", err)
	}
	out, records, err := callDeleteObjects(ctx, recordingClient, recorder, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("batch/matched"), ETag: matchedPut.ETag},
			{Key: aws.String("batch/mismatch"), ETag: aws.String(`"wrong-etag"`)},
		}},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("conditional DeleteObjects request: %w", err)
	}
	if err := verifyWire(records); err != nil {
		return nil, nil, err
	}
	if deleted := deleteOutputDeletedKeys(out); len(deleted) != 1 || deleted["batch/matched"] != 1 {
		return nil, nil, fmt.Errorf("conditional DeleteObjects Deleted = %v", deleted)
	}
	if errs := deleteOutputErrors(out); len(errs) != 1 || errs["batch/mismatch"] != "PreconditionFailed" {
		return nil, nil, fmt.Errorf("conditional DeleteObjects Errors = %v", errs)
	}
	if _, err := headObject(ctx, env.client, bucket, "batch/matched"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("matched conditional DeleteObjects object remains: %v", err)
	}
	remaining, _, err := getObjectBytes(ctx, env.client, bucket, "batch/mismatch", nil)
	if err != nil || !bytes.Equal(remaining, mismatchPayload) {
		return nil, nil, fmt.Errorf("mismatched conditional DeleteObjects mutated object err=%v", err)
	}
	_ = mismatchPut

	// Exact duplicate conditional entries mirror both original indices and
	// delete the object once.
	duplicatePut, err := put("batch/duplicate", []byte("delete duplicate"))
	if err != nil {
		return nil, nil, fmt.Errorf("put duplicate object: %w", err)
	}
	duplicateInput := &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("batch/duplicate"), ETag: duplicatePut.ETag},
			{Key: aws.String("batch/duplicate"), ETag: duplicatePut.ETag},
		}},
	}
	out, records, err = callDeleteObjects(ctx, recordingClient, recorder, duplicateInput)
	if err != nil {
		return nil, nil, fmt.Errorf("duplicate DeleteObjects request: %w", err)
	}
	if err := verifyWire(records); err != nil {
		return nil, nil, err
	}
	if deleted := deleteOutputDeletedKeys(out); len(deleted) != 1 || deleted["batch/duplicate"] != 2 {
		return nil, nil, fmt.Errorf("duplicate DeleteObjects Deleted = %v, want two mirrored entries", deleted)
	}
	if errs := deleteOutputErrors(out); len(errs) != 0 {
		return nil, nil, fmt.Errorf("duplicate DeleteObjects Errors = %v", errs)
	}
	if _, err := headObject(ctx, env.client, bucket, "batch/duplicate"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("duplicate DeleteObjects object remains: %v", err)
	}

	// Conflicting duplicate conditions for the same key reject the whole
	// request before any mutation.
	conflictPayload := []byte("keep conflict")
	conflictPut, err := put("batch/conflict", conflictPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("put conflict object: %w", err)
	}
	_, records, err = callDeleteObjects(ctx, recordingClient, recorder, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("batch/conflict"), ETag: conflictPut.ETag},
			{Key: aws.String("batch/conflict"), ETag: aws.String(`"other-etag"`)},
		}},
	})
	if err := verifyWire(records); err != nil {
		return nil, nil, err
	}
	if expectCode(err, "InvalidRequest") != nil {
		return nil, nil, fmt.Errorf("conflicting duplicate DeleteObjects expected InvalidRequest: %v", err)
	}
	if got, _, err := getObjectBytes(ctx, env.client, bucket, "batch/conflict", nil); err != nil || !bytes.Equal(got, conflictPayload) {
		return nil, nil, fmt.Errorf("conflicting duplicate DeleteObjects mutated object err=%v", err)
	}

	// ETag combined with VersionId is rejected before mutation.
	etagVersionPayload := []byte("keep etag version")
	etagVersionPut, err := put("batch/etag-version", etagVersionPayload)
	if err != nil {
		return nil, nil, fmt.Errorf("put etag+version object: %w", err)
	}
	_, records, err = callDeleteObjects(ctx, recordingClient, recorder, &s3.DeleteObjectsInput{
		Bucket: aws.String(bucket),
		Delete: &types.Delete{Objects: []types.ObjectIdentifier{
			{Key: aws.String("batch/etag-version"), ETag: etagVersionPut.ETag, VersionId: aws.String("null")},
		}},
	})
	if err := verifyWire(records); err != nil {
		return nil, nil, err
	}
	if expectCode(err, "InvalidRequest") != nil {
		return nil, nil, fmt.Errorf("ETag+VersionId DeleteObjects expected InvalidRequest: %v", err)
	}
	if got, _, err := getObjectBytes(ctx, env.client, bucket, "batch/etag-version", nil); err != nil || !bytes.Equal(got, etagVersionPayload) {
		return nil, nil, fmt.Errorf("ETag+VersionId rejected DeleteObjects mutated object err=%v", err)
	}

	tags := []string{"deleteobjects-checksum", "deleteobjects-etag", "deleteobjects-duplicate-conflict", "negative-no-mutation"}
	details := map[string]any{
		"wireChecksumHeader":   checksumHeader,
		"wireChecksumValue":    checksumValue,
		"duplicateDeleted":     2,
		"conflictRejectedCode": "InvalidRequest",
		"etagVersionRejected":  "InvalidRequest",
	}
	if env.topology == "single-pool" {
		versionedBucket := bucketName(env, "deleteobjects-versioned")
		if err := ensureBucket(ctx, env.client, versionedBucket, true, false); err != nil {
			return nil, nil, err
		}
		putVersion := func(payload []byte) (*s3.PutObjectOutput, error) {
			return putObjectBytes(ctx, env.client, versionedBucket, "versioned-key", payload, nil)
		}
		first, err := putVersion([]byte("version one"))
		if err != nil {
			return nil, nil, fmt.Errorf("put first version: %w", err)
		}
		second, err := putVersion([]byte("version two"))
		if err != nil {
			return nil, nil, fmt.Errorf("put second version: %w", err)
		}
		if aws.ToString(first.VersionId) == "" || aws.ToString(second.VersionId) == "" || aws.ToString(first.VersionId) == aws.ToString(second.VersionId) {
			return nil, nil, fmt.Errorf("version ids not distinct: %q / %q", aws.ToString(first.VersionId), aws.ToString(second.VersionId))
		}
		// ETag+VersionId rejection on a real version preserves both versions.
		_, records, err = callDeleteObjects(ctx, recordingClient, recorder, &s3.DeleteObjectsInput{
			Bucket: aws.String(versionedBucket),
			Delete: &types.Delete{Objects: []types.ObjectIdentifier{
				{Key: aws.String("versioned-key"), ETag: second.ETag, VersionId: second.VersionId},
			}},
		})
		if err := verifyWire(records); err != nil {
			return nil, nil, err
		}
		if expectCode(err, "InvalidRequest") != nil {
			return nil, nil, fmt.Errorf("versioned ETag+VersionId DeleteObjects expected InvalidRequest: %v", err)
		}
		versionsBefore, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(versionedBucket), Prefix: aws.String("versioned-key")})
		if err != nil || len(versionsBefore.Versions) != 2 {
			return nil, nil, fmt.Errorf("versioned ETag+VersionId rejection changed history count=%d err=%v", len(versionsBefore.Versions), err)
		}
		out, records, err = callDeleteObjects(ctx, recordingClient, recorder, &s3.DeleteObjectsInput{
			Bucket: aws.String(versionedBucket),
			Delete: &types.Delete{Objects: []types.ObjectIdentifier{
				{Key: aws.String("versioned-key"), VersionId: first.VersionId},
			}},
		})
		if err != nil {
			return nil, nil, fmt.Errorf("versioned DeleteObjects request: %w", err)
		}
		if err := verifyWire(records); err != nil {
			return nil, nil, err
		}
		foundDeletedVersion := false
		if out != nil {
			for _, item := range out.Deleted {
				if aws.ToString(item.Key) == "versioned-key" && aws.ToString(item.VersionId) == aws.ToString(first.VersionId) {
					foundDeletedVersion = true
				}
			}
		}
		if !foundDeletedVersion {
			return nil, nil, fmt.Errorf("versioned DeleteObjects response omitted deleted VersionId %q: %+v", aws.ToString(first.VersionId), out)
		}
		got, _, err := getObjectBytes(ctx, env.client, versionedBucket, "versioned-key", nil)
		if err != nil || string(got) != "version two" {
			return nil, nil, fmt.Errorf("versioned DeleteObjects current version = %q err=%v, want version two", got, err)
		}
		versionsAfter, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(versionedBucket), Prefix: aws.String("versioned-key")})
		if err != nil || len(versionsAfter.Versions) != 1 || aws.ToString(versionsAfter.Versions[0].VersionId) != aws.ToString(second.VersionId) {
			return nil, nil, fmt.Errorf("versioned DeleteObjects remaining versions = %+v err=%v", versionsAfter, err)
		}
		tags = append(tags, "deleteobjects-version")
		details["versionedDeletedVersionId"] = aws.ToString(first.VersionId)
		details["versionedRemainingVersionId"] = aws.ToString(second.VersionId)
	}
	details["wireCallsChecked"] = wireCalls
	return tags, details, nil
}
