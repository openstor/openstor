package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

type checksumVectors struct {
	algorithm       types.ChecksumAlgorithm
	digest          string
	multipartDigest string
}

const defaultMultipartCRC32Digest = "ePqHnQ==-2"

// Published Task 4 vectors for the independent payload "123456789" and the
// independently computed one-part multipart result type for each algorithm.
var tenAlgorithms = []checksumVectors{
	{types.ChecksumAlgorithmCrc32, "y/Q5Jg==", "7kxlUA==-1"},
	{types.ChecksumAlgorithmCrc32c, "4waSgw==", "pzJFoA==-1"},
	{types.ChecksumAlgorithmCrc64nvme, "rosUhgp5mIg=", "rosUhgp5mIg="},
	{types.ChecksumAlgorithmSha1, "98O8HYCOBHMq32eZZczDTKeuNEE=", "zGcEPHvP9e6lVmvZsfPHT9mlz10=-1"},
	{types.ChecksumAlgorithmSha256, "FeKw08M4keuw8e9gnsQZQgwg4yDOlMZfvIwzEkSOsiU=", "KSsNAHVmgy25S/rmic1w0at3KBH9RLn0nYVQ7p6mpJQ=-1"},
	{types.ChecksumAlgorithmSha512, "2eZ2LdHI6vbWGzxhkvxAjU1tXxF20MKRabwk5xw/J0rSf81YEbMT1oH35V7ALXPUmclUVba1u1A6z1dPuo/+hQ==", "BAhVESR8pFuv/S2pHMrDSxjHVgcYCwozEda98ahLvKJ8ll4B1SyOb7caBgdNEU6tpyb0mS26scvZwucvSD0i8A==-1"},
	{types.ChecksumAlgorithmMd5, "JfnnlDI7RTiF9RgfG2JNCw==", "WSfF1k2UpXhvkAA6om0BWQ==-1"},
	{types.ChecksumAlgorithmXxhash3, "ctyxi2ehff8=", "ksPmtVIgSbU=-1"},
	{types.ChecksumAlgorithmXxhash64, "jLhB20DmroM=", "aIYCMYPSWcc=-1"},
	{types.ChecksumAlgorithmXxhash128, "MxGUd+3l3NXpcWQnaB1YYA==", "qhtapxAN/tUuBHXli2H9nQ==-1"},
}

func sdkChecksumComputed(algo types.ChecksumAlgorithm) bool {
	switch algo {
	case types.ChecksumAlgorithmCrc32, types.ChecksumAlgorithmCrc32c, types.ChecksumAlgorithmCrc64nvme,
		types.ChecksumAlgorithmSha1, types.ChecksumAlgorithmSha256, types.ChecksumAlgorithmSha512:
		return true
	default:
		return false
	}
}

func apiErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		return apiErr.ErrorCode()
	}
	return ""
}

func expectAPIError(err error, wantCodes ...string) error {
	if err == nil {
		return fmt.Errorf("expected error %v, got success", wantCodes)
	}
	got := apiErrorCode(err)
	for _, want := range wantCodes {
		if got == want {
			return nil
		}
	}
	return fmt.Errorf("expected error code %v, got code=%q err=%v", wantCodes, got, err)
}

func expectNoError(err error, context string) error {
	if err != nil {
		return fmt.Errorf("%s: %w", context, err)
	}
	return nil
}

func patternData(size int, seed byte) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i*31 + int(seed)*17) % 251)
	}
	return data
}

func bucketName(env *environment, suffix string) string {
	name := strings.ToLower(env.prefix + "-" + suffix)
	name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	if len(name) > 63 {
		name = name[:63]
	}
	return strings.Trim(name, "-")
}

func ensureBucket(ctx context.Context, client *s3.Client, bucket string, versioned, lockEnabled bool) error {
	_, err := client.CreateBucket(ctx, &s3.CreateBucketInput{
		Bucket:                     aws.String(bucket),
		ObjectLockEnabledForBucket: aws.Bool(lockEnabled),
	})
	if err != nil && apiErrorCode(err) != "BucketAlreadyOwnedByYou" && apiErrorCode(err) != "BucketAlreadyExists" {
		return fmt.Errorf("create bucket %s: %w", bucket, err)
	}
	if versioned {
		if _, err := client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket: aws.String(bucket),
			VersioningConfiguration: &types.VersioningConfiguration{
				Status: types.BucketVersioningStatusEnabled,
			},
		}); err != nil {
			return fmt.Errorf("enable versioning %s: %w", bucket, err)
		}
	}
	return nil
}

func ensureBucketClean(ctx context.Context, client *s3.Client, bucket string, versioned, lockEnabled bool) error {
	if err := ensureBucket(ctx, client, bucket, versioned, lockEnabled); err != nil {
		return err
	}
	return nil
}

func putObjectBytes(ctx context.Context, client *s3.Client, bucket, key string, data []byte, mutate func(*s3.PutObjectInput)) (*s3.PutObjectOutput, error) {
	input := &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(data),
	}
	if mutate != nil {
		mutate(input)
	}
	return client.PutObject(ctx, input)
}

func getObjectBytes(ctx context.Context, client *s3.Client, bucket, key string, mutate func(*s3.GetObjectInput)) ([]byte, *s3.GetObjectOutput, error) {
	input := &s3.GetObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)}
	if mutate != nil {
		mutate(input)
	}
	out, err := client.GetObject(ctx, input)
	if err != nil {
		return nil, nil, err
	}
	defer out.Body.Close()
	data, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, out, err
	}
	return data, out, nil
}

func headObject(ctx context.Context, client *s3.Client, bucket, key string) (*s3.HeadObjectOutput, error) {
	return client.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
}

func putDigestField(input *s3.PutObjectInput, algo types.ChecksumAlgorithm, digest string) {
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		input.ChecksumCRC32 = aws.String(digest)
	case types.ChecksumAlgorithmCrc32c:
		input.ChecksumCRC32C = aws.String(digest)
	case types.ChecksumAlgorithmCrc64nvme:
		input.ChecksumCRC64NVME = aws.String(digest)
	case types.ChecksumAlgorithmSha1:
		input.ChecksumSHA1 = aws.String(digest)
	case types.ChecksumAlgorithmSha256:
		input.ChecksumSHA256 = aws.String(digest)
	case types.ChecksumAlgorithmSha512:
		input.ChecksumSHA512 = aws.String(digest)
	case types.ChecksumAlgorithmMd5:
		input.ChecksumMD5 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash3:
		input.ChecksumXXHASH3 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash64:
		input.ChecksumXXHASH64 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash128:
		input.ChecksumXXHASH128 = aws.String(digest)
	}
}

func uploadPartDigestField(input *s3.UploadPartInput, algo types.ChecksumAlgorithm, digest string) {
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		input.ChecksumCRC32 = aws.String(digest)
	case types.ChecksumAlgorithmCrc32c:
		input.ChecksumCRC32C = aws.String(digest)
	case types.ChecksumAlgorithmCrc64nvme:
		input.ChecksumCRC64NVME = aws.String(digest)
	case types.ChecksumAlgorithmSha1:
		input.ChecksumSHA1 = aws.String(digest)
	case types.ChecksumAlgorithmSha256:
		input.ChecksumSHA256 = aws.String(digest)
	case types.ChecksumAlgorithmSha512:
		input.ChecksumSHA512 = aws.String(digest)
	case types.ChecksumAlgorithmMd5:
		input.ChecksumMD5 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash3:
		input.ChecksumXXHASH3 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash64:
		input.ChecksumXXHASH64 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash128:
		input.ChecksumXXHASH128 = aws.String(digest)
	}
}

func completedPartDigestField(part *types.CompletedPart, algo types.ChecksumAlgorithm, digest string) {
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		part.ChecksumCRC32 = aws.String(digest)
	case types.ChecksumAlgorithmCrc32c:
		part.ChecksumCRC32C = aws.String(digest)
	case types.ChecksumAlgorithmCrc64nvme:
		part.ChecksumCRC64NVME = aws.String(digest)
	case types.ChecksumAlgorithmSha1:
		part.ChecksumSHA1 = aws.String(digest)
	case types.ChecksumAlgorithmSha256:
		part.ChecksumSHA256 = aws.String(digest)
	case types.ChecksumAlgorithmSha512:
		part.ChecksumSHA512 = aws.String(digest)
	case types.ChecksumAlgorithmMd5:
		part.ChecksumMD5 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash3:
		part.ChecksumXXHASH3 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash64:
		part.ChecksumXXHASH64 = aws.String(digest)
	case types.ChecksumAlgorithmXxhash128:
		part.ChecksumXXHASH128 = aws.String(digest)
	}
}

func completeOutputChecksum(out *s3.CompleteMultipartUploadOutput, algo types.ChecksumAlgorithm) string {
	if out == nil {
		return ""
	}
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return aws.ToString(out.ChecksumCRC32)
	case types.ChecksumAlgorithmCrc32c:
		return aws.ToString(out.ChecksumCRC32C)
	case types.ChecksumAlgorithmCrc64nvme:
		return aws.ToString(out.ChecksumCRC64NVME)
	case types.ChecksumAlgorithmSha1:
		return aws.ToString(out.ChecksumSHA1)
	case types.ChecksumAlgorithmSha256:
		return aws.ToString(out.ChecksumSHA256)
	case types.ChecksumAlgorithmSha512:
		return aws.ToString(out.ChecksumSHA512)
	case types.ChecksumAlgorithmMd5:
		return aws.ToString(out.ChecksumMD5)
	case types.ChecksumAlgorithmXxhash3:
		return aws.ToString(out.ChecksumXXHASH3)
	case types.ChecksumAlgorithmXxhash64:
		return aws.ToString(out.ChecksumXXHASH64)
	case types.ChecksumAlgorithmXxhash128:
		return aws.ToString(out.ChecksumXXHASH128)
	}
	return ""
}

func putOutputChecksum(out *s3.PutObjectOutput, algo types.ChecksumAlgorithm) string {
	if out == nil {
		return ""
	}
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return aws.ToString(out.ChecksumCRC32)
	case types.ChecksumAlgorithmCrc32c:
		return aws.ToString(out.ChecksumCRC32C)
	case types.ChecksumAlgorithmCrc64nvme:
		return aws.ToString(out.ChecksumCRC64NVME)
	case types.ChecksumAlgorithmSha1:
		return aws.ToString(out.ChecksumSHA1)
	case types.ChecksumAlgorithmSha256:
		return aws.ToString(out.ChecksumSHA256)
	case types.ChecksumAlgorithmSha512:
		return aws.ToString(out.ChecksumSHA512)
	case types.ChecksumAlgorithmMd5:
		return aws.ToString(out.ChecksumMD5)
	case types.ChecksumAlgorithmXxhash3:
		return aws.ToString(out.ChecksumXXHASH3)
	case types.ChecksumAlgorithmXxhash64:
		return aws.ToString(out.ChecksumXXHASH64)
	case types.ChecksumAlgorithmXxhash128:
		return aws.ToString(out.ChecksumXXHASH128)
	}
	return ""
}

func uploadPartOutputChecksum(out *s3.UploadPartOutput, algo types.ChecksumAlgorithm) string {
	if out == nil {
		return ""
	}
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return aws.ToString(out.ChecksumCRC32)
	case types.ChecksumAlgorithmCrc32c:
		return aws.ToString(out.ChecksumCRC32C)
	case types.ChecksumAlgorithmCrc64nvme:
		return aws.ToString(out.ChecksumCRC64NVME)
	case types.ChecksumAlgorithmSha1:
		return aws.ToString(out.ChecksumSHA1)
	case types.ChecksumAlgorithmSha256:
		return aws.ToString(out.ChecksumSHA256)
	case types.ChecksumAlgorithmSha512:
		return aws.ToString(out.ChecksumSHA512)
	case types.ChecksumAlgorithmMd5:
		return aws.ToString(out.ChecksumMD5)
	case types.ChecksumAlgorithmXxhash3:
		return aws.ToString(out.ChecksumXXHASH3)
	case types.ChecksumAlgorithmXxhash64:
		return aws.ToString(out.ChecksumXXHASH64)
	case types.ChecksumAlgorithmXxhash128:
		return aws.ToString(out.ChecksumXXHASH128)
	}
	return ""
}

func getOutputChecksum(out *s3.GetObjectOutput, algo types.ChecksumAlgorithm) string {
	if out == nil {
		return ""
	}
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return aws.ToString(out.ChecksumCRC32)
	case types.ChecksumAlgorithmCrc32c:
		return aws.ToString(out.ChecksumCRC32C)
	case types.ChecksumAlgorithmCrc64nvme:
		return aws.ToString(out.ChecksumCRC64NVME)
	case types.ChecksumAlgorithmSha1:
		return aws.ToString(out.ChecksumSHA1)
	case types.ChecksumAlgorithmSha256:
		return aws.ToString(out.ChecksumSHA256)
	case types.ChecksumAlgorithmSha512:
		return aws.ToString(out.ChecksumSHA512)
	case types.ChecksumAlgorithmMd5:
		return aws.ToString(out.ChecksumMD5)
	case types.ChecksumAlgorithmXxhash3:
		return aws.ToString(out.ChecksumXXHASH3)
	case types.ChecksumAlgorithmXxhash64:
		return aws.ToString(out.ChecksumXXHASH64)
	case types.ChecksumAlgorithmXxhash128:
		return aws.ToString(out.ChecksumXXHASH128)
	}
	return ""
}

func getPartOutputChecksum(out *s3.GetPartOutput, algo types.ChecksumAlgorithm) string {
	if out == nil {
		return ""
	}
	switch algo {
	case types.ChecksumAlgorithmCrc32:
		return aws.ToString(out.ChecksumCRC32)
	case types.ChecksumAlgorithmCrc32c:
		return aws.ToString(out.ChecksumCRC32C)
	case types.ChecksumAlgorithmCrc64nvme:
		return aws.ToString(out.ChecksumCRC64NVME)
	case types.ChecksumAlgorithmSha1:
		return aws.ToString(out.ChecksumSHA1)
	case types.ChecksumAlgorithmSha256:
		return aws.ToString(out.ChecksumSHA256)
	case types.ChecksumAlgorithmSha512:
		return aws.ToString(out.ChecksumSHA512)
	case types.ChecksumAlgorithmMd5:
		return aws.ToString(out.ChecksumMD5)
	case types.ChecksumAlgorithmXxhash3:
		return aws.ToString(out.ChecksumXXHASH3)
	case types.ChecksumAlgorithmXxhash64:
		return aws.ToString(out.ChecksumXXHASH64)
	case types.ChecksumAlgorithmXxhash128:
		return aws.ToString(out.ChecksumXXHASH128)
	}
	return ""
}

func uploadPartDigestValue(out *s3.UploadPartOutput, algo types.ChecksumAlgorithm) string {
	return uploadPartOutputChecksum(out, algo)
}

func stripETag(etag string) string {
	return strings.Trim(strings.TrimSpace(etag), `"`)
}

func copySource(bucket, key string) string {
	return "/" + bucket + "/" + key
}

func mustWritePolicy(env *environment, policy any) (string, error) {
	if env.driverBin == "" {
		return "", errors.New("E2E_DRIVER_BIN is required for non-root IAM policy setup")
	}
	if env.rootUser == "" || env.rootPass == "" {
		return "", errors.New("E2E_ROOT_USER and E2E_ROOT_PASSWORD are required for IAM setup")
	}
	if env.iamUser == "" || env.iamSecret == "" {
		return "", errors.New("E2E_IAM_USER and E2E_IAM_SECRET are required for IAM setup")
	}
	data, err := json.Marshal(policy)
	if err != nil {
		return "", err
	}
	file, err := os.CreateTemp("", "openstor-e2e-policy-*.json")
	if err != nil {
		return "", err
	}
	path := file.Name()
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(path)
		return "", err
	}
	if err := file.Close(); err != nil {
		os.Remove(path)
		return "", err
	}
	policyName := "e2e-modern-policy"
	cmd := exec.Command(env.driverBin, "iam-policy", env.endpoint, env.iamUser, env.iamSecret, policyName, path)
	cmd.Env = append(os.Environ(),
		"E2E_CACERT="+env.caCert,
		"E2E_ROOT_USER="+env.rootUser,
		"E2E_ROOT_PASSWORD="+env.rootPass,
	)
	out, err := cmd.CombinedOutput()
	os.Remove(path)
	if err != nil {
		return "", fmt.Errorf("apply IAM policy %s: %w: %s", policyName, err, strings.TrimSpace(string(out)))
	}
	return policyName, nil
}

func configLoad(env *environment, accessKey, secretKey string) (aws.Config, error) {
	return config.LoadDefaultConfig(context.Background(),
		config.WithRegion(env.region),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(accessKey, secretKey, "")),
		config.WithHTTPClient(env.httpClient),
	)
}

func s3ClientForEndpoint(env *environment, endpoint string) (*s3.Client, error) {
	cfg, err := configLoad(env, env.accessKey, env.secretKey)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(strings.TrimRight(endpoint, "/"))
		o.UsePathStyle = true
	}), nil
}

func withClient(env *environment, accessKey, secretKey string) (*s3.Client, error) {
	cfg, err := configLoad(env, accessKey, secretKey)
	if err != nil {
		return nil, err
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(env.endpoint)
		o.UsePathStyle = true
	}), nil
}

func expectCode(err error, code string) error {
	if apiErrorCode(err) != code {
		return fmt.Errorf("expected API error code %q, got %q (err=%v)", code, apiErrorCode(err), err)
	}
	return nil
}

func b64ZeroDigest(rawSize int) string {
	return base64.StdEncoding.EncodeToString(make([]byte, rawSize))
}

func retryUntil(ctx context.Context, timeout time.Duration, fn func() (bool, error)) error {
	deadline := time.Now().Add(timeout)
	for {
		ok, err := fn()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("condition not reached before timeout")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func detectPutChecksum(out *s3.PutObjectOutput) (types.ChecksumAlgorithm, string) {
	for _, item := range tenAlgorithms {
		if got := putOutputChecksum(out, item.algorithm); got != "" {
			return item.algorithm, got
		}
	}
	return "", ""
}
