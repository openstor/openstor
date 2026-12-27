package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

const (
	replicationLargeKey   = "large-part-state.bin"
	replicationEventKey   = "event-release.txt"
	replicationSSECKey    = "ssec-excluded.txt"
	replicationControlKey = "ssec-control.txt"
	replicationPartCount  = 72
	replicationPartSize   = 5 << 20
)

func replicationBuckets(env *environment) (string, string, error) {
	if env.sourceBucket == "" || env.targetBucket == "" {
		return "", "", fmt.Errorf("E2E_REPLICATION_SOURCE_BUCKET and E2E_REPLICATION_TARGET_BUCKET are required")
	}
	return env.sourceBucket, env.targetBucket, nil
}

func scenarioReplicationSourceLarge(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket, _, err := replicationBuckets(env)
	if err != nil {
		return nil, nil, err
	}
	partData := patternData(replicationPartSize, 41)
	partHash := sha512.Sum512(partData)
	partDigest := base64.StdEncoding.EncodeToString(partHash[:])
	create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String(replicationLargeKey), ChecksumAlgorithm: types.ChecksumAlgorithmSha512,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("replication large create: %w", err)
	}
	completed := make([]types.CompletedPart, 0, replicationPartCount)
	for partNumber := 1; partNumber <= replicationPartCount; partNumber++ {
		up, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String(replicationLargeKey), UploadId: create.UploadId,
			PartNumber: aws.Int32(int32(partNumber)), Body: bytes.NewReader(partData),
			ChecksumAlgorithm: types.ChecksumAlgorithmSha512,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("replication large upload part %d: %w", partNumber, err)
		}
		completed = append(completed, types.CompletedPart{
			PartNumber: aws.Int32(int32(partNumber)), ETag: up.ETag, ChecksumSHA512: up.ChecksumSHA512,
		})
	}
	complete, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String(replicationLargeKey), UploadId: create.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: completed},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("replication large complete: %w", err)
	}
	if complete.ChecksumSHA512 == nil || !strings.HasSuffix(aws.ToString(complete.ChecksumSHA512), fmt.Sprintf("-%d", replicationPartCount)) {
		return nil, nil, fmt.Errorf("source multipart composite SHA512 = %q", aws.ToString(complete.ChecksumSHA512))
	}
	head, err := headObject(ctx, env.client, bucket, replicationLargeKey)
	if err != nil {
		return nil, nil, fmt.Errorf("source large head: %w", err)
	}
	attrs, err := env.client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String(replicationLargeKey),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag, types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts, types.ObjectAttributesObjectSize},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("source large attributes: %w", err)
	}
	if attrs.ObjectParts == nil || aws.ToInt32(attrs.ObjectParts.TotalPartsCount) != replicationPartCount ||
		aws.ToInt64(attrs.ObjectSize) != int64(replicationPartCount)*int64(replicationPartSize) ||
		attrs.Checksum == nil || aws.ToString(attrs.Checksum.ChecksumSHA512) == "" {
		return nil, nil, fmt.Errorf("source large attributes mismatch: %+v", attrs)
	}
	inspected, err := inspectSourcePartStateMetadata(env, bucket, replicationLargeKey)
	if err != nil {
		return nil, nil, err
	}
	if inspected[0].PartStateBytes <= 8*1024 {
		return nil, nil, fmt.Errorf("measured source part state metadata is only %d bytes, want >8KiB", inspected[0].PartStateBytes)
	}
	for _, item := range inspected {
		if item.PartStateBytes != inspected[0].PartStateBytes || item.PartCount != replicationPartCount ||
			item.Algorithm != "SHA512" || item.Type != "COMPOSITE" {
			return nil, nil, fmt.Errorf("source part state metadata mismatch on %s: %+v want bytes=%d parts=%d SHA512/COMPOSITE", item.DiskRoot, item, inspected[0].PartStateBytes, replicationPartCount)
		}
	}
	return []string{"replication-source-large-multipart"}, map[string]any{
		"uploadId":                 aws.ToString(create.UploadId),
		"sourceETag":               aws.ToString(head.ETag),
		"sourceVersionId":          aws.ToString(head.VersionId),
		"sourceDigest":             aws.ToString(attrs.Checksum.ChecksumSHA512),
		"completionDigest":         aws.ToString(complete.ChecksumSHA512),
		"partCount":                replicationPartCount,
		"logicalBytes":             int64(replicationPartCount) * int64(replicationPartSize),
		"partStateBytes":           inspected[0].PartStateBytes,
		"partStateSource":          "source-xl-meta",
		"partStateMetadataDisks":   len(inspected),
		"partStateMetadataPath":    inspected[0].MetadataPath,
		"partStateMetadataPartCnt": inspected[0].PartCount,
		"partDigest":               partDigest,
	}, nil
}

type inspectedObjectMetadata struct {
	DiskRoot       string `json:"diskRoot"`
	MetadataPath   string `json:"metadataPath"`
	PartStateBytes int    `json:"partStateBytes"`
	PartCount      int    `json:"partCount"`
	Algorithm      string `json:"algorithm"`
	Type           string `json:"type"`
}

func inspectSourcePartStateMetadata(env *environment, bucket, key string) ([]inspectedObjectMetadata, error) {
	if env.driverBin == "" {
		return nil, fmt.Errorf("E2E_DRIVER_BIN is required to inspect source storage metadata")
	}
	var roots []string
	for _, root := range strings.Split(env.sourceDiskDirs, ",") {
		if root = strings.TrimSpace(root); root != "" {
			roots = append(roots, root)
		}
	}
	if len(roots) == 0 {
		return nil, fmt.Errorf("E2E_REPLICATION_SOURCE_DISK_DIRS is required to inspect source storage metadata")
	}
	results := make([]inspectedObjectMetadata, 0, len(roots))
	for _, root := range roots {
		cmd := exec.Command(env.driverBin, "inspect-object-metadata", root, bucket, key)
		output, err := cmd.CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("inspect source metadata on %s: %w: %s", root, err, strings.TrimSpace(string(output)))
		}
		var item inspectedObjectMetadata
		if err := json.Unmarshal(output, &item); err != nil {
			return nil, fmt.Errorf("decode source metadata inspection on %s: %w: %s", root, err, strings.TrimSpace(string(output)))
		}
		results = append(results, item)
	}
	return results, nil
}

func scenarioReplicationSourceEvent(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket, _, err := replicationBuckets(env)
	if err != nil {
		return nil, nil, err
	}
	payload := []byte("event hold release replication payload")
	put, err := putObjectBytes(ctx, env.client, bucket, replicationEventKey, payload, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
		in.ObjectLockMode = types.ObjectLockModeGovernance
		in.ObjectLockEventHold = types.ObjectLockEventHoldOn
		in.ObjectLockEventHoldDurationDays = aws.Int32(5)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("source event hold put: %w", err)
	}
	head, err := headObject(ctx, env.client, bucket, replicationEventKey)
	if err != nil {
		return nil, nil, fmt.Errorf("source event hold head: %w", err)
	}
	if head.ObjectLockEventHold != types.ObjectLockEventHoldOn || aws.ToInt32(head.ObjectLockEventHoldDurationDays) != 5 {
		return nil, nil, fmt.Errorf("source event hold headers = %q/%d", head.ObjectLockEventHold, aws.ToInt32(head.ObjectLockEventHoldDurationDays))
	}
	return []string{"replication-source-event-hold"}, map[string]any{
		"sourceETag":      aws.ToString(put.ETag),
		"sourceVersionId": aws.ToString(put.VersionId),
		"sourceHeadETag":  aws.ToString(head.ETag),
	}, nil
}

func scenarioReplicationSourceSSEC(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket, _, err := replicationBuckets(env)
	if err != nil {
		return nil, nil, err
	}
	keyBytes := bytes.Repeat([]byte{0x5a}, 32)
	keyB64 := base64.StdEncoding.EncodeToString(keyBytes)
	md5sum := md5.Sum(keyBytes)
	md5B64 := base64.StdEncoding.EncodeToString(md5sum[:])
	payload := patternData(1024, 47)
	put, err := putObjectBytes(ctx, env.client, bucket, replicationSSECKey, payload, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
		in.SSECustomerAlgorithm = aws.String("AES256")
		in.SSECustomerKey = aws.String(keyB64)
		in.SSECustomerKeyMD5 = aws.String(md5B64)
	})
	if err != nil {
		return nil, nil, fmt.Errorf("source SSE-C put: %w", err)
	}
	got, _, err := getObjectBytes(ctx, env.client, bucket, replicationSSECKey, func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm = aws.String("AES256")
		in.SSECustomerKey = aws.String(keyB64)
		in.SSECustomerKeyMD5 = aws.String(md5B64)
	})
	if err != nil || !bytes.Equal(got, payload) {
		return nil, nil, fmt.Errorf("source SSE-C readback err=%v", err)
	}
	if _, err := putObjectBytes(ctx, env.client, bucket, replicationControlKey, []byte("ssec control object"), func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
	}); err != nil {
		return nil, nil, fmt.Errorf("source SSE-C control put: %w", err)
	}
	return []string{"replication-source-ssec"}, map[string]any{
		"sourceVersionId": aws.ToString(put.VersionId),
		"sourceETag":      aws.ToString(put.ETag),
	}, nil
}

func waitForHead(ctx context.Context, client *s3.Client, bucket, key string, timeout time.Duration) (*s3.HeadObjectOutput, error) {
	var out *s3.HeadObjectOutput
	err := retryUntil(ctx, timeout, func() (bool, error) {
		head, err := headObject(ctx, client, bucket, key)
		if err == nil {
			out = head
			return true, nil
		}
		if apiErrorCode(err) == "NotFound" || apiErrorCode(err) == "NoSuchKey" {
			return false, nil
		}
		return false, err
	})
	return out, err
}

func scenarioReplicationTargetLarge(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	_, targetBucket, err := replicationBuckets(env)
	if err != nil {
		return nil, nil, err
	}
	if env.sourceEndpoint == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_SOURCE_ENDPOINT is required")
	}
	sourceClient, err := s3ClientForEndpoint(env, env.sourceEndpoint)
	if err != nil {
		return nil, nil, err
	}
	targetHead, err := waitForHead(ctx, env.client, targetBucket, replicationLargeKey, 4*time.Minute)
	if err != nil {
		return nil, nil, fmt.Errorf("wait target large object: %w", err)
	}
	sourceHead, err := headObject(ctx, sourceClient, env.sourceBucket, replicationLargeKey)
	if err != nil {
		return nil, nil, fmt.Errorf("source large head: %w", err)
	}
	if aws.ToString(targetHead.ETag) != aws.ToString(sourceHead.ETag) {
		return nil, nil, fmt.Errorf("replicated ETag = %q, want source ETag %q", aws.ToString(targetHead.ETag), aws.ToString(sourceHead.ETag))
	}
	if aws.ToString(targetHead.VersionId) != aws.ToString(sourceHead.VersionId) {
		return nil, nil, fmt.Errorf("replicated VersionId = %q, want source %q", aws.ToString(targetHead.VersionId), aws.ToString(sourceHead.VersionId))
	}
	if env.expectedSourceETag == "" || env.expectedSourceVersionID == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_EXPECTED_SOURCE_ETAG and E2E_REPLICATION_EXPECTED_SOURCE_VERSION_ID are required")
	}
	if aws.ToString(sourceHead.ETag) != env.expectedSourceETag || aws.ToString(targetHead.ETag) != env.expectedSourceETag {
		return nil, nil, fmt.Errorf("post-replication ETags source=%q target=%q, want pre-replication source ETag %q", aws.ToString(sourceHead.ETag), aws.ToString(targetHead.ETag), env.expectedSourceETag)
	}
	if aws.ToString(sourceHead.VersionId) != env.expectedSourceVersionID || aws.ToString(targetHead.VersionId) != env.expectedSourceVersionID {
		return nil, nil, fmt.Errorf("post-replication VersionIds source=%q target=%q, want pre-replication source VersionId %q", aws.ToString(sourceHead.VersionId), aws.ToString(targetHead.VersionId), env.expectedSourceVersionID)
	}
	sourceAttrs, err := sourceClient.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(env.sourceBucket), Key: aws.String(replicationLargeKey),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag, types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts, types.ObjectAttributesObjectSize},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("source large attributes: %w", err)
	}
	targetAttrs, err := env.client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(targetBucket), Key: aws.String(replicationLargeKey),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag, types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts, types.ObjectAttributesObjectSize},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("target large attributes: %w", err)
	}
	if targetAttrs.ObjectParts == nil || aws.ToInt32(targetAttrs.ObjectParts.TotalPartsCount) != replicationPartCount ||
		aws.ToInt64(targetAttrs.ObjectSize) != int64(replicationPartCount)*int64(replicationPartSize) ||
		targetAttrs.Checksum == nil || aws.ToString(targetAttrs.Checksum.ChecksumSHA512) != aws.ToString(sourceAttrs.Checksum.ChecksumSHA512) {
		return nil, nil, fmt.Errorf("target large attributes mismatch: target=%+v source=%+v", targetAttrs, sourceAttrs)
	}
	uploadID := os.Getenv("E2E_REPLICATION_LARGE_UPLOAD_ID")
	if uploadID == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_LARGE_UPLOAD_ID is required for target GetPart verification")
	}
	part, err := env.client.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(targetBucket), Key: aws.String(replicationLargeKey), UploadId: aws.String(uploadID),
		PartNumber: aws.Int32(1), ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("target GetPart part1: %w", err)
	}
	data, err := readAllAndClose(part.Body)
	if err != nil || !bytes.Equal(data, patternData(replicationPartSize, 41)) {
		return nil, nil, fmt.Errorf("target GetPart part1 mismatch err=%v", err)
	}
	partHash := sha512.Sum512(patternData(replicationPartSize, 41))
	wantPartDigest := base64.StdEncoding.EncodeToString(partHash[:])
	if got := getPartOutputChecksum(part, types.ChecksumAlgorithmSha512); got != wantPartDigest {
		return nil, nil, fmt.Errorf("target GetPart part1 checksum = %q, want %q", got, wantPartDigest)
	}
	// Ensure a retried destination upload left no orphan multipart uploads.
	uploads, err := env.client.ListMultipartUploads(ctx, &s3.ListMultipartUploadsInput{
		Bucket: aws.String(targetBucket), Prefix: aws.String(replicationLargeKey),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("target list multipart uploads: %w", err)
	}
	if len(uploads.Uploads) != 0 {
		return nil, nil, fmt.Errorf("target retained %d orphan multipart uploads after retry", len(uploads.Uploads))
	}
	var sourceStatus types.ReplicationStatus
	if err := retryUntil(ctx, 60*time.Second, func() (bool, error) {
		head, err := headObject(ctx, sourceClient, env.sourceBucket, replicationLargeKey)
		if err != nil {
			return false, err
		}
		sourceStatus = head.ReplicationStatus
		return head.ReplicationStatus == types.ReplicationStatusCompleted, nil
	}); err != nil {
		return nil, nil, fmt.Errorf("source replication status did not complete: status=%q err=%v", sourceStatus, err)
	}
	faultCount := 0
	if env.faultLog != "" {
		data, err := os.ReadFile(env.faultLog)
		if err != nil {
			return nil, nil, fmt.Errorf("read fault proxy log: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, "FAULT") {
				faultCount++
			}
		}
		if faultCount == 0 {
			return nil, nil, fmt.Errorf("replication retry scenario did not observe an injected mid-transfer fault")
		}
	}
	return []string{"replication-target-large", "replication-cancel-retry"}, map[string]any{
		"sourceETag":                aws.ToString(sourceHead.ETag),
		"targetETag":                aws.ToString(targetHead.ETag),
		"expectedSourceETag":        env.expectedSourceETag,
		"sourceVersionId":           aws.ToString(sourceHead.VersionId),
		"targetVersionId":           aws.ToString(targetHead.VersionId),
		"expectedSourceVersionId":   env.expectedSourceVersionID,
		"preReplicationETagMatched": true,
		"sourceDigest":              aws.ToString(sourceAttrs.Checksum.ChecksumSHA512),
		"targetDigest":              aws.ToString(targetAttrs.Checksum.ChecksumSHA512),
		"parts":                     aws.ToInt32(targetAttrs.ObjectParts.TotalPartsCount),
		"sourceReplStatus":          string(sourceStatus),
		"faultInjected":             faultCount,
	}, nil
}

func scenarioReplicationEventRelease(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	_, targetBucket, err := replicationBuckets(env)
	if err != nil {
		return nil, nil, err
	}
	if env.sourceEndpoint == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_SOURCE_ENDPOINT is required")
	}
	sourceClient, err := s3ClientForEndpoint(env, env.sourceEndpoint)
	if err != nil {
		return nil, nil, err
	}
	targetHead, err := waitForHead(ctx, env.client, targetBucket, replicationEventKey, 2*time.Minute)
	if err != nil {
		return nil, nil, fmt.Errorf("wait target event object: %w", err)
	}
	sourceHead, err := headObject(ctx, sourceClient, env.sourceBucket, replicationEventKey)
	if err != nil {
		return nil, nil, fmt.Errorf("source event head: %w", err)
	}
	if aws.ToString(targetHead.ETag) != aws.ToString(sourceHead.ETag) || aws.ToString(targetHead.VersionId) != aws.ToString(sourceHead.VersionId) {
		return nil, nil, fmt.Errorf("event replication identity mismatch target=%s/%s source=%s/%s", aws.ToString(targetHead.ETag), aws.ToString(targetHead.VersionId), aws.ToString(sourceHead.ETag), aws.ToString(sourceHead.VersionId))
	}
	var targetOn *s3.GetObjectRetentionOutput
	if err := retryUntil(ctx, 60*time.Second, func() (bool, error) {
		out, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
			Bucket: aws.String(targetBucket), Key: aws.String(replicationEventKey),
		})
		if err != nil {
			return false, err
		}
		if out.Retention != nil && out.Retention.EventHold == types.ObjectLockEventHoldOn {
			targetOn = out
			return true, nil
		}
		return false, nil
	}); err != nil {
		return nil, nil, fmt.Errorf("wait target event hold ON: %w", err)
	}
	if targetOn.Retention.EventHoldDuration == nil || aws.ToInt32(targetOn.Retention.EventHoldDuration.Days) != 5 ||
		targetOn.Retention.RetainUntilDate == nil || !targetOn.Retention.RetainUntilDate.After(time.Now().Add(4*24*time.Hour)) {
		return nil, nil, fmt.Errorf("target event hold ON retention = %+v", targetOn.Retention)
	}
	targetOnDate := *targetOn.Retention.RetainUntilDate
	// Wait so the target ON placement precedes source release.
	time.Sleep(2 * time.Second)
	if err := retryUntil(ctx, 60*time.Second, func() (bool, error) {
		head, err := headObject(ctx, sourceClient, env.sourceBucket, replicationEventKey)
		if err != nil {
			return false, err
		}
		return head.ReplicationStatus == types.ReplicationStatusCompleted, nil
	}); err != nil {
		return nil, nil, fmt.Errorf("wait source event replication COMPLETED: %w", err)
	}
	if env.controlFile == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_CONTROL_FILE is required for controlled target release delay")
	}
	const controlledDelayMs = 3000
	if err := os.WriteFile(env.controlFile, []byte(fmt.Sprintf("delay_next_ms=%d\n", controlledDelayMs)), 0o644); err != nil {
		return nil, nil, fmt.Errorf("arm controlled target retention update delay: %w", err)
	}
	// Release on source via the AWS Go v2 client. The fault proxy holds the
	// next source-to-target request (the replication retention update) so the
	// destination finalization clock is observably later than source release.
	if _, err := sourceClient.PutObjectRetention(ctx, &s3.PutObjectRetentionInput{
		Bucket: aws.String(env.sourceBucket), Key: aws.String(replicationEventKey), VersionId: sourceHead.VersionId,
		Retention: &types.ObjectLockRetention{EventHold: types.ObjectLockEventHoldOff},
	}); err != nil {
		return nil, nil, fmt.Errorf("source release event hold: %w", err)
	}
	sourceReleased, err := sourceClient.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(env.sourceBucket), Key: aws.String(replicationEventKey), VersionId: sourceHead.VersionId,
	})
	if err != nil || sourceReleased.Retention == nil || sourceReleased.Retention.EventHold != types.ObjectLockEventHoldOff || sourceReleased.Retention.RetainUntilDate == nil {
		return nil, nil, fmt.Errorf("source released retention = %+v err=%v", sourceReleased, err)
	}
	releaseStarted := time.Now().UTC()
	sourceOffDate := sourceReleased.Retention.RetainUntilDate.UTC()
	var targetOff *s3.GetObjectRetentionOutput
	if err := retryUntil(ctx, 2*time.Minute, func() (bool, error) {
		out, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
			Bucket: aws.String(targetBucket), Key: aws.String(replicationEventKey),
		})
		if err != nil {
			return false, err
		}
		if out.Retention != nil && out.Retention.EventHold == types.ObjectLockEventHoldOff {
			targetOff = out
			return true, nil
		}
		return false, nil
	}); err != nil {
		return nil, nil, fmt.Errorf("wait target event hold OFF: %w", err)
	}
	if targetOff.Retention.RetainUntilDate == nil {
		return nil, nil, fmt.Errorf("target released retention missing final date")
	}
	targetOffDate := targetOff.Retention.RetainUntilDate.UTC()
	if !targetOffDate.After(targetOnDate) || targetOffDate.Before(releaseStarted.Add(4*24*time.Hour)) {
		return nil, nil, fmt.Errorf("target released final date %s not destination-time computed from %s/release %s", targetOffDate, targetOnDate, releaseStarted)
	}
	releaseClockDelta := targetOffDate.Sub(sourceOffDate)
	if !targetOffDate.After(sourceOffDate) || releaseClockDelta < 1500*time.Millisecond {
		return nil, nil, fmt.Errorf("target OFF retain-until %s is only %s after source OFF retain-until %s; destination clock computation was not proven", targetOffDate, releaseClockDelta, sourceOffDate)
	}
	if env.faultLog == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_FAULT_LOG is required to prove controlled delay injection")
	}
	logData, err := os.ReadFile(env.faultLog)
	if err != nil || !strings.Contains(string(logData), fmt.Sprintf("DELAY ms=%d", controlledDelayMs)) {
		return nil, nil, fmt.Errorf("fault proxy did not log controlled DELAY ms=%d err=%v log=%q", controlledDelayMs, err, strings.TrimSpace(string(logData)))
	}
	// Re-reading retention is side-effect free and preserves the exact final date.
	targetOffReread, err := env.client.GetObjectRetention(ctx, &s3.GetObjectRetentionInput{
		Bucket: aws.String(targetBucket), Key: aws.String(replicationEventKey),
	})
	if err != nil || targetOffReread.Retention == nil || targetOffReread.Retention.EventHold != types.ObjectLockEventHoldOff ||
		targetOffReread.Retention.RetainUntilDate == nil || !targetOffReread.Retention.RetainUntilDate.UTC().Equal(targetOffDate) {
		return nil, nil, fmt.Errorf("target OFF retention reread changed state: %+v err=%v", targetOffReread, err)
	}
	targetAfter, err := headObject(ctx, env.client, targetBucket, replicationEventKey)
	if err != nil || aws.ToString(targetAfter.ETag) != aws.ToString(sourceHead.ETag) || aws.ToString(targetAfter.VersionId) != aws.ToString(sourceHead.VersionId) {
		return nil, nil, fmt.Errorf("target event release mutated identity err=%v", err)
	}
	return []string{"replication-event-hold-release"}, map[string]any{
		"sourceVersionId":             aws.ToString(sourceHead.VersionId),
		"targetVersionId":             aws.ToString(targetAfter.VersionId),
		"targetOnRetainUntil":         targetOnDate.UTC().Format(time.RFC3339Nano),
		"sourceRetainUntil":           sourceOffDate.Format(time.RFC3339Nano),
		"targetOffRetainUntil":        targetOffDate.Format(time.RFC3339Nano),
		"targetOffMinusSourceSeconds": releaseClockDelta.Seconds(),
		"controlledDelayMs":           controlledDelayMs,
		"delayLogObserved":            true,
		"targetOffRetainedOnReread":   true,
		"sourceReleasedAt":            releaseStarted.Format(time.RFC3339Nano),
		"destinationTimeRelease":      true,
	}, nil
}

func scenarioReplicationTargetSSEC(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	_, targetBucket, err := replicationBuckets(env)
	if err != nil {
		return nil, nil, err
	}
	if env.sourceEndpoint == "" {
		return nil, nil, fmt.Errorf("E2E_REPLICATION_SOURCE_ENDPOINT is required")
	}
	sourceClient, err := s3ClientForEndpoint(env, env.sourceEndpoint)
	if err != nil {
		return nil, nil, err
	}
	if _, err := waitForHead(ctx, env.client, targetBucket, replicationControlKey, 2*time.Minute); err != nil {
		return nil, nil, fmt.Errorf("wait target SSE-C control object: %w", err)
	}
	if _, err := headObject(ctx, env.client, targetBucket, replicationSSECKey); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("SSE-C object unexpectedly replicated to target: %v", err)
	}
	keyBytes := bytes.Repeat([]byte{0x5a}, 32)
	keyB64 := base64.StdEncoding.EncodeToString(keyBytes)
	md5sum := md5.Sum(keyBytes)
	md5B64 := base64.StdEncoding.EncodeToString(md5sum[:])
	sourceHead, err := sourceClient.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(env.sourceBucket), Key: aws.String(replicationSSECKey),
		SSECustomerAlgorithm: aws.String("AES256"), SSECustomerKey: aws.String(keyB64), SSECustomerKeyMD5: aws.String(md5B64),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("source SSE-C head: %w", err)
	}
	if sourceHead.ReplicationStatus == types.ReplicationStatusCompleted {
		return nil, nil, fmt.Errorf("SSE-C source object was marked replication COMPLETED")
	}
	got, _, err := getObjectBytes(ctx, sourceClient, env.sourceBucket, replicationSSECKey, func(in *s3.GetObjectInput) {
		in.SSECustomerAlgorithm = aws.String("AES256")
		in.SSECustomerKey = aws.String(keyB64)
		in.SSECustomerKeyMD5 = aws.String(md5B64)
	})
	if err != nil || !bytes.Equal(got, patternData(1024, 47)) {
		return nil, nil, fmt.Errorf("source SSE-C object readback failed err=%v", err)
	}
	return []string{"replication-ssec-excluded"}, map[string]any{
		"sourceVersionId":        aws.ToString(sourceHead.VersionId),
		"sourceReplicationState": string(sourceHead.ReplicationStatus),
		"targetAbsent":           true,
	}, nil
}
