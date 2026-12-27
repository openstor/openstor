package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/s3/manager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

func scenarioDefaultPutGet(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "default")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	payload := patternData(1<<20+17, 3)
	put, err := putObjectBytes(ctx, env.client, bucket, "default.txt", payload, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("default PutObject: %w", err)
	}
	algo, digest := detectPutChecksum(put)
	if algo == "" || digest == "" {
		return nil, nil, fmt.Errorf("default PutObject returned no computed checksum: %+v", put)
	}
	got, _, err := getObjectBytes(ctx, env.client, bucket, "default.txt", nil)
	if err != nil {
		return nil, nil, fmt.Errorf("default GetObject: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return nil, nil, fmt.Errorf("default GetObject payload mismatch")
	}
	head, err := headObject(ctx, env.client, bucket, "default.txt")
	if err != nil {
		return nil, nil, fmt.Errorf("default HeadObject: %w", err)
	}
	if aws.ToInt64(head.ContentLength) != int64(len(payload)) {
		return nil, nil, fmt.Errorf("HeadObject length = %d, want %d", aws.ToInt64(head.ContentLength), len(payload))
	}
	tags := []string{"default-checksum", "ordinary-upload-download"}
	switch env.topology {
	case "fs":
		tags = append(tags, "topology-fs-success")
	case "single-pool":
		tags = append(tags, "topology-single-pool-success")
	}
	return tags, map[string]any{
		"defaultAlgorithm": string(algo),
		"defaultDigest":    digest,
	}, nil
}

func scenarioDefaultMultipart(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "default-mp")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	part1 := patternData(5<<20, 5)
	part2 := patternData(1<<20+3, 7)
	payload := append(append([]byte{}, part1...), part2...)
	uploader := manager.NewUploader(env.client, func(u *manager.Uploader) {
		u.PartSize = 5 << 20
		u.Concurrency = 1
	})
	out, err := uploader.Upload(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("default-multipart.bin"),
		Body:   bytes.NewReader(payload),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("default managed multipart upload: %w", err)
	}
	got, getOut, err := getObjectBytes(ctx, env.client, bucket, "default-multipart.bin", func(in *s3.GetObjectInput) {
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if err != nil {
		return nil, nil, fmt.Errorf("default multipart GetObject: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return nil, nil, fmt.Errorf("default multipart payload mismatch")
	}
	attr, err := env.client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket),
		Key:    aws.String("default-multipart.bin"),
		ObjectAttributes: []types.ObjectAttributes{
			types.ObjectAttributesEtag, types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts, types.ObjectAttributesObjectSize,
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("GetObjectAttributes after default multipart: %w", err)
	}
	if attr.ObjectParts == nil || aws.ToInt32(attr.ObjectParts.TotalPartsCount) != 2 {
		return nil, nil, fmt.Errorf("default multipart attributes parts = %+v", attr.ObjectParts)
	}
	if got := aws.ToString(getOut.ChecksumCRC32); got != defaultMultipartCRC32Digest {
		return nil, nil, fmt.Errorf("default multipart GetObject CRC32 = %q, want %q", got, defaultMultipartCRC32Digest)
	}
	if getOut.ChecksumType != types.ChecksumTypeComposite {
		return nil, nil, fmt.Errorf("default multipart GetObject checksum type = %q, want COMPOSITE", getOut.ChecksumType)
	}
	details := map[string]any{
		"uploadId":              out.UploadID,
		"checksumCRC32Response": aws.ToString(getOut.ChecksumCRC32),
		"checksumType":          string(getOut.ChecksumType),
		"expectedDigest":        defaultMultipartCRC32Digest,
	}
	return []string{"default-checksum", "multipart-upload-download"}, details, nil
}

func scenarioResponseValidation(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "validation")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	payload := patternData(2<<20+9, 11)
	put, err := putObjectBytes(ctx, env.client, bucket, "validate.bin", payload, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
	})
	if err != nil {
		return nil, nil, fmt.Errorf("validated PutObject: %w", err)
	}
	digest := putOutputChecksum(put, types.ChecksumAlgorithmSha256)
	if digest == "" {
		return nil, nil, fmt.Errorf("validated PutObject did not return SHA256 checksum")
	}
	got, getOut, err := getObjectBytes(ctx, env.client, bucket, "validate.bin", func(in *s3.GetObjectInput) {
		in.ChecksumMode = types.ChecksumModeEnabled
	})
	if err != nil {
		return nil, nil, fmt.Errorf("validated GetObject: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return nil, nil, fmt.Errorf("validated payload mismatch")
	}
	if gotDigest := getOutputChecksum(getOut, types.ChecksumAlgorithmSha256); gotDigest != digest {
		return nil, nil, fmt.Errorf("GetObject checksum = %q, want %q", gotDigest, digest)
	}
	if getOut.ChecksumType != types.ChecksumTypeFullObject {
		return nil, nil, fmt.Errorf("GetObject checksum type = %q, want FULL_OBJECT", getOut.ChecksumType)
	}
	head, err := env.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(bucket), Key: aws.String("validate.bin"), ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("validated HeadObject: %w", err)
	}
	if aws.ToString(head.ChecksumSHA256) != digest {
		return nil, nil, fmt.Errorf("HeadObject checksum = %q, want %q", aws.ToString(head.ChecksumSHA256), digest)
	}
	return []string{"response-validation", "default-checksum"}, map[string]any{
		"algorithm": "SHA256",
		"digest":    digest,
	}, nil
}

func scenarioListings(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "list")
	if err := ensureBucket(ctx, env.client, bucket, env.topology != "fs", false); err != nil {
		return nil, nil, err
	}
	for index, key := range []string{"list/a.txt", "list/b.txt"} {
		if _, err := putObjectBytes(ctx, env.client, bucket, key, patternData(1024+index, byte(index+1)), func(in *s3.PutObjectInput) {
			in.ChecksumAlgorithm = types.ChecksumAlgorithmCrc32
		}); err != nil {
			return nil, nil, fmt.Errorf("put listing fixture %s: %w", key, err)
		}
	}
	list, err := env.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucket), Prefix: aws.String("list/"), MaxKeys: aws.Int32(1),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("ListObjectsV2: %w", err)
	}
	if len(list.Contents) != 1 || !aws.ToBool(list.IsTruncated) || aws.ToString(list.NextContinuationToken) == "" {
		return nil, nil, fmt.Errorf("ListObjectsV2 page 1 = %+v", list)
	}
	allKeys := map[string]bool{}
	seenChecksum := false
	token := ""
	for pages := 0; pages < 5; pages++ {
		input := &s3.ListObjectsV2Input{
			Bucket: aws.String(bucket), Prefix: aws.String("list/"), MaxKeys: aws.Int32(1),
		}
		if token != "" {
			input.ContinuationToken = aws.String(token)
		}
		out, err := env.client.ListObjectsV2(ctx, input)
		if err != nil {
			return nil, nil, fmt.Errorf("ListObjectsV2 page: %w", err)
		}
		for _, obj := range out.Contents {
			allKeys[aws.ToString(obj.Key)] = true
			if len(obj.ChecksumAlgorithm) > 0 && obj.ChecksumType != "" {
				seenChecksum = true
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		token = aws.ToString(out.NextContinuationToken)
	}
	if len(allKeys) != 2 || !allKeys["list/a.txt"] || !allKeys["list/b.txt"] {
		return nil, nil, fmt.Errorf("ListObjectsV2 keys = %v", allKeys)
	}
	if !seenChecksum {
		return nil, nil, fmt.Errorf("ListObjectsV2 omitted checksum algorithm/type")
	}
	versionCount := 0
	if env.topology == "fs" {
		if _, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String("list/")}); apiErrorCode(err) != "NotImplemented" {
			return nil, nil, fmt.Errorf("FS ListObjectVersions expected NotImplemented, got %v", err)
		}
	} else {
		versions, err := env.client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: aws.String(bucket), Prefix: aws.String("list/")})
		if err != nil {
			return nil, nil, fmt.Errorf("ListObjectVersions: %w", err)
		}
		if len(versions.Versions) < 2 {
			return nil, nil, fmt.Errorf("ListObjectVersions versions = %d, want >=2", len(versions.Versions))
		}
		keys := make([]string, 0, len(versions.Versions))
		for _, v := range versions.Versions {
			keys = append(keys, aws.ToString(v.Key))
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "list/a.txt,list/b.txt" {
			return nil, nil, fmt.Errorf("ListObjectVersions keys = %v", keys)
		}
		versionCount = len(versions.Versions)
	}
	return []string{"listing", "listing-checksum"}, map[string]any{
		"objects":  len(allKeys),
		"versions": versionCount,
	}, nil
}

func scenarioAttributes(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "attributes")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	payload := []byte("123456789")
	put, err := putObjectBytes(ctx, env.client, bucket, "single.bin", payload, func(in *s3.PutObjectInput) {
		in.ChecksumAlgorithm = types.ChecksumAlgorithmSha256
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attributes put: %w", err)
	}
	wantDigest := putOutputChecksum(put, types.ChecksumAlgorithmSha256)
	if wantDigest == "" {
		return nil, nil, fmt.Errorf("attributes put missing SHA256 response")
	}
	attrs, err := env.client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("single.bin"),
		ObjectAttributes: []types.ObjectAttributes{
			types.ObjectAttributesEtag, types.ObjectAttributesChecksum, types.ObjectAttributesObjectSize, types.ObjectAttributesStorageClass,
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("GetObjectAttributes single: %w", err)
	}
	if attrs.ETag == nil || *attrs.ETag == "" || aws.ToInt64(attrs.ObjectSize) != int64(len(payload)) {
		return nil, nil, fmt.Errorf("single attributes = %+v", attrs)
	}
	if attrs.Checksum == nil || aws.ToString(attrs.Checksum.ChecksumSHA256) != wantDigest {
		return nil, nil, fmt.Errorf("single attributes checksum = %+v, want %s", attrs.Checksum, wantDigest)
	}

	part1 := patternData(5<<20, 13)
	part2 := patternData(17, 15)
	all := append(append([]byte{}, part1...), part2...)
	create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("multi.bin"), ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attributes multipart create: %w", err)
	}
	up1, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("multi.bin"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
		Body: bytes.NewReader(part1), ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attributes upload part1: %w", err)
	}
	up2, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("multi.bin"), UploadId: create.UploadId, PartNumber: aws.Int32(2),
		Body: bytes.NewReader(part2), ChecksumAlgorithm: types.ChecksumAlgorithmCrc64nvme,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attributes upload part2: %w", err)
	}
	complete, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("multi.bin"), UploadId: create.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumCRC64NVME: up1.ChecksumCRC64NVME},
			{PartNumber: aws.Int32(2), ETag: up2.ETag, ChecksumCRC64NVME: up2.ChecksumCRC64NVME},
		}},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("attributes multipart complete: %w", err)
	}
	got, _, err := getObjectBytes(ctx, env.client, bucket, "multi.bin", nil)
	if err != nil || !bytes.Equal(got, all) {
		return nil, nil, fmt.Errorf("attributes multipart content mismatch err=%v", err)
	}
	mattrs, err := env.client.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(bucket), Key: aws.String("multi.bin"),
		ObjectAttributes: []types.ObjectAttributes{
			types.ObjectAttributesEtag, types.ObjectAttributesChecksum, types.ObjectAttributesObjectParts, types.ObjectAttributesObjectSize,
		},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("GetObjectAttributes multipart: %w", err)
	}
	if mattrs.ObjectParts == nil || aws.ToInt32(mattrs.ObjectParts.TotalPartsCount) != 2 || len(mattrs.ObjectParts.Parts) != 2 {
		return nil, nil, fmt.Errorf("multipart attributes parts = %+v", mattrs.ObjectParts)
	}
	if aws.ToInt64(mattrs.ObjectSize) != int64(len(all)) || aws.ToString(mattrs.Checksum.ChecksumCRC64NVME) != aws.ToString(complete.ChecksumCRC64NVME) {
		return nil, nil, fmt.Errorf("multipart attributes = %+v want checksum %q", mattrs, aws.ToString(complete.ChecksumCRC64NVME))
	}
	if aws.ToInt64(mattrs.ObjectParts.Parts[0].Size) != int64(len(part1)) || aws.ToInt64(mattrs.ObjectParts.Parts[1].Size) != int64(len(part2)) {
		return nil, nil, fmt.Errorf("multipart attribute part sizes = %+v", mattrs.ObjectParts.Parts)
	}
	return []string{"attributes"}, map[string]any{
		"singleAlgorithm": "SHA256",
		"multipartParts":  2,
		"multipartDigest": aws.ToString(complete.ChecksumCRC64NVME),
	}, nil
}

func scenarioGetPart(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "getpart")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	part1 := patternData(5<<20, 21)
	part2 := patternData(23, 22)
	create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("getpart create: %w", err)
	}
	up1, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: create.UploadId, PartNumber: aws.Int32(1),
		Body: bytes.NewReader(part1), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("getpart upload part1: %w", err)
	}
	up2, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: create.UploadId, PartNumber: aws.Int32(2),
		Body: bytes.NewReader(part2), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("getpart upload part2: %w", err)
	}
	// In-progress GetPart must stream the selected part and its checksum.
	inProgress, err := env.client.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: create.UploadId,
		PartNumber: aws.Int32(1), ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("in-progress GetPart: %w", err)
	}
	inProgressData, err := io.ReadAll(inProgress.Body)
	if err != nil || !bytes.Equal(inProgressData, part1) {
		return nil, nil, fmt.Errorf("in-progress GetPart body mismatch err=%v", err)
	}
	if inProgress.MultipartUploadStatus != types.MultipartUploadStatusInProgress {
		return nil, nil, fmt.Errorf("in-progress GetPart status = %q", inProgress.MultipartUploadStatus)
	}
	if got := getPartOutputChecksum(inProgress, types.ChecksumAlgorithmSha256); got == "" || got != aws.ToString(up1.ChecksumSHA256) {
		return nil, nil, fmt.Errorf("in-progress GetPart checksum = %q, want %q", got, aws.ToString(up1.ChecksumSHA256))
	}
	if _, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: create.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{
			{PartNumber: aws.Int32(1), ETag: up1.ETag, ChecksumSHA256: up1.ChecksumSHA256},
			{PartNumber: aws.Int32(2), ETag: up2.ETag, ChecksumSHA256: up2.ChecksumSHA256},
		}},
	}); err != nil {
		return nil, nil, fmt.Errorf("getpart complete: %w", err)
	}
	completed, err := env.client.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: create.UploadId,
		PartNumber: aws.Int32(2), ChecksumMode: types.ChecksumModeEnabled,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("completed GetPart: %w", err)
	}
	completedData, err := io.ReadAll(completed.Body)
	if err != nil || !bytes.Equal(completedData, part2) {
		return nil, nil, fmt.Errorf("completed GetPart body mismatch err=%v", err)
	}
	if completed.MultipartUploadStatus != types.MultipartUploadStatusCompleted {
		return nil, nil, fmt.Errorf("completed GetPart status = %q", completed.MultipartUploadStatus)
	}
	if got := getPartOutputChecksum(completed, types.ChecksumAlgorithmSha256); got != aws.ToString(up2.ChecksumSHA256) {
		return nil, nil, fmt.Errorf("completed GetPart checksum = %q, want %q", got, aws.ToString(up2.ChecksumSHA256))
	}
	if _, err := env.client.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: create.UploadId, PartNumber: aws.Int32(9),
	}); expectCode(err, "NoSuchPart") != nil {
		return nil, nil, fmt.Errorf("missing GetPart error = %v", err)
	}
	if _, err := env.client.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(bucket), Key: aws.String("part-object"), UploadId: aws.String("00000000-0000-0000-0000-000000000001"), PartNumber: aws.Int32(1),
	}); expectCode(err, "NoSuchUpload") != nil {
		return nil, nil, fmt.Errorf("missing upload GetPart error = %v", err)
	}
	return []string{"getpart"}, map[string]any{
		"part1Bytes": len(part1),
		"part2Bytes": len(part2),
	}, nil
}

func scenarioAllTenAlgorithms(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	bucket := bucketName(env, "algorithms")
	if err := ensureBucket(ctx, env.client, bucket, false, false); err != nil {
		return nil, nil, err
	}
	payload := []byte("123456789")
	tags := []string{"all-ten-algorithms"}
	details := map[string]any{"ordinary": []string{}, "multipart": []string{}}
	for _, vector := range tenAlgorithms {
		algo := vector.algorithm
		key := "ordinary-" + strings.ToLower(string(algo))
		putInput := &s3.PutObjectInput{
			Bucket:            aws.String(bucket),
			Key:               aws.String(key),
			Body:              bytes.NewReader(payload),
			ChecksumAlgorithm: algo,
		}
		if !sdkChecksumComputed(algo) {
			putDigestField(putInput, algo, vector.digest)
		}
		putOut, err := env.client.PutObject(ctx, putInput)
		if err != nil {
			return nil, nil, fmt.Errorf("ordinary %s PutObject: %w", algo, err)
		}
		if got := putOutputChecksum(putOut, algo); got != vector.digest {
			return nil, nil, fmt.Errorf("ordinary %s PutObject checksum = %q, want %q", algo, got, vector.digest)
		}
		got, getOut, err := getObjectBytes(ctx, env.client, bucket, key, func(in *s3.GetObjectInput) {
			in.ChecksumMode = types.ChecksumModeEnabled
		})
		if err != nil {
			return nil, nil, fmt.Errorf("ordinary %s GetObject: %w", algo, err)
		}
		if !bytes.Equal(got, payload) {
			return nil, nil, fmt.Errorf("ordinary %s payload mismatch", algo)
		}
		if gotDigest := getOutputChecksum(getOut, algo); gotDigest != vector.digest {
			return nil, nil, fmt.Errorf("ordinary %s GetObject checksum = %q, want %q", algo, gotDigest, vector.digest)
		}
		tags = append(tags, "algo-ordinary:"+string(algo))
		details["ordinary"] = append(details["ordinary"].([]string), string(algo))

		mpKey := "multipart-" + strings.ToLower(string(algo))
		create, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String(mpKey), ChecksumAlgorithm: algo,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("multipart %s CreateMultipartUpload: %w", algo, err)
		}
		partInput := &s3.UploadPartInput{
			Bucket: aws.String(bucket), Key: aws.String(mpKey), UploadId: create.UploadId, PartNumber: aws.Int32(1),
			Body: bytes.NewReader(payload), ChecksumAlgorithm: algo,
		}
		if !sdkChecksumComputed(algo) {
			uploadPartDigestField(partInput, algo, vector.digest)
		}
		partOut, err := env.client.UploadPart(ctx, partInput)
		if err != nil {
			return nil, nil, fmt.Errorf("multipart %s UploadPart: %w", algo, err)
		}
		if got := uploadPartOutputChecksum(partOut, algo); got != vector.digest {
			return nil, nil, fmt.Errorf("multipart %s UploadPart checksum = %q, want %q", algo, got, vector.digest)
		}
		listed, err := env.client.ListParts(ctx, &s3.ListPartsInput{
			Bucket: aws.String(bucket), Key: aws.String(mpKey), UploadId: create.UploadId,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("multipart %s ListParts: %w", algo, err)
		}
		if len(listed.Parts) != 1 || listed.ChecksumAlgorithm != algo {
			return nil, nil, fmt.Errorf("multipart %s ListParts = %+v", algo, listed)
		}
		completedPart := types.CompletedPart{PartNumber: aws.Int32(1), ETag: partOut.ETag}
		completedPartDigestField(&completedPart, algo, vector.digest)
		complete, err := env.client.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
			Bucket: aws.String(bucket), Key: aws.String(mpKey), UploadId: create.UploadId,
			MultipartUpload: &types.CompletedMultipartUpload{Parts: []types.CompletedPart{completedPart}},
		})
		if err != nil {
			return nil, nil, fmt.Errorf("multipart %s CompleteMultipartUpload: %w", algo, err)
		}
		mpGot, mpGetOut, err := getObjectBytes(ctx, env.client, bucket, mpKey, func(in *s3.GetObjectInput) {
			in.ChecksumMode = types.ChecksumModeEnabled
		})
		if err != nil {
			return nil, nil, fmt.Errorf("multipart %s GetObject: %w", algo, err)
		}
		if !bytes.Equal(mpGot, payload) {
			return nil, nil, fmt.Errorf("multipart %s payload mismatch", algo)
		}
		mpDigest := getOutputChecksum(mpGetOut, algo)
		if got := completeOutputChecksum(complete, algo); got != vector.multipartDigest {
			return nil, nil, fmt.Errorf("multipart %s CompleteMultipartUpload checksum = %q, want %q", algo, got, vector.multipartDigest)
		}
		if mpDigest != vector.multipartDigest {
			return nil, nil, fmt.Errorf("multipart %s GetObject checksum = %q, want %q", algo, mpDigest, vector.multipartDigest)
		}
		tags = append(tags, "algo-multipart:"+string(algo))
		details["multipart"] = append(details["multipart"].([]string), string(algo))
	}
	return tags, details, nil
}
