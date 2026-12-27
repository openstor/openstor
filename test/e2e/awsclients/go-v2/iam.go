package main

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type iamStatement struct {
	Effect    string                    `json:"Effect"`
	Action    []string                  `json:"Action"`
	Resource  []string                  `json:"Resource"`
	Condition map[string]map[string]any `json:"Condition,omitempty"`
}

type iamPolicyDocument struct {
	Version   string         `json:"Version"`
	Statement []iamStatement `json:"Statement"`
}

func policyFor(actions []string, objects []string, condition map[string]map[string]any) iamPolicyDocument {
	return iamPolicyDocument{
		Version: "2012-10-17",
		Statement: []iamStatement{{
			Effect: "Allow", Action: actions, Resource: objects, Condition: condition,
		}},
	}
}

func policyDeny(actions []string, objects []string, condition map[string]map[string]any) iamPolicyDocument {
	return iamPolicyDocument{
		Version: "2012-10-17",
		Statement: []iamStatement{{
			Effect: "Deny", Action: actions, Resource: objects, Condition: condition,
		}},
	}
}

func addPolicy(env *environment, statements ...iamStatement) (iamPolicyDocument, error) {
	doc := iamPolicyDocument{Version: "2012-10-17", Statement: statements}
	if _, err := mustWritePolicy(env, doc); err != nil {
		return iamPolicyDocument{}, err
	}
	return doc, nil
}

func iamClient(env *environment) (*s3.Client, error) {
	return withClient(env, env.iamUser, env.iamSecret)
}

func scenarioIAMModernAllowDeny(ctx context.Context, env *environment) ([]string, map[string]any, error) {
	baseBucket := bucketName(env, "iam-base")
	versionedBucket := bucketName(env, "iam-versioned")
	lockBucket := bucketName(env, "iam-lock")
	if err := ensureBucket(ctx, env.client, baseBucket, false, false); err != nil {
		return nil, nil, err
	}
	if env.topology == "single-pool" {
		if err := ensureBucket(ctx, env.client, versionedBucket, true, false); err != nil {
			return nil, nil, err
		}
		if err := ensureBucket(ctx, env.client, lockBucket, true, true); err != nil {
			return nil, nil, err
		}
		if _, err := env.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
			Bucket:                  aws.String(lockBucket),
			ObjectLockConfiguration: &types.ObjectLockConfiguration{ObjectLockEnabled: types.ObjectLockEnabledEnabled},
		}); err != nil {
			return nil, nil, fmt.Errorf("IAM lock bucket config: %w", err)
		}
	}

	baseObjects := []string{"arn:aws:s3:::" + baseBucket + "/*"}
	versionedObjects := []string{"arn:aws:s3:::" + versionedBucket + "/*"}
	lockObjects := []string{"arn:aws:s3:::" + lockBucket + "/*"}
	tags := []string{}
	addTags := func(values ...string) { tags = append(tags, values...) }

	// Root fixtures.
	if _, err := putObjectBytes(ctx, env.client, baseBucket, "attrs", []byte("iam attr object"), nil); err != nil {
		return nil, nil, err
	}
	versionID := ""
	if env.topology == "single-pool" {
		verPut, err := putObjectBytes(ctx, env.client, versionedBucket, "attrs-versioned", []byte("iam versioned attr object"), nil)
		if err != nil {
			return nil, nil, err
		}
		versionID = aws.ToString(verPut.VersionId)
		if versionID == "" {
			return nil, nil, fmt.Errorf("versioned IAM fixture has empty VersionId")
		}
	}
	upload, err := env.client.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{
		Bucket: aws.String(baseBucket), Key: aws.String("incomplete"), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, err
	}
	partPayload := []byte("incomplete part payload")
	uploadPartOut, err := env.client.UploadPart(ctx, &s3.UploadPartInput{
		Bucket: aws.String(baseBucket), Key: aws.String("incomplete"), UploadId: upload.UploadId, PartNumber: aws.Int32(1),
		Body: bytes.NewReader(partPayload), ChecksumAlgorithm: types.ChecksumAlgorithmSha256,
	})
	if err != nil {
		return nil, nil, err
	}
	if _, err := putObjectBytes(ctx, env.client, baseBucket, "if-match-delete", []byte("if-match delete payload"), nil); err != nil {
		return nil, nil, err
	}
	ifMatchHead, err := headObject(ctx, env.client, baseBucket, "if-match-delete")
	if err != nil {
		return nil, nil, err
	}
	ifMatchETag := stripETag(aws.ToString(ifMatchHead.ETag))

	// 1. GetObjectAttributes and explicit deny.
	if _, err := addPolicy(env, iamStatement{
		Effect: "Allow", Action: []string{"s3:GetObject", "s3:GetObjectAttributes"}, Resource: baseObjects,
	}); err != nil {
		return nil, nil, err
	}
	nonRoot, err := iamClient(env)
	if err != nil {
		return nil, nil, err
	}
	attrs, err := nonRoot.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(baseBucket), Key: aws.String("attrs"),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag, types.ObjectAttributesObjectSize},
	})
	if err != nil || attrs.ObjectSize == nil {
		return nil, nil, fmt.Errorf("non-root GetObjectAttributes allow: %w", err)
	}
	addTags("iam-allow:s3:GetObjectAttributes")
	if _, err := addPolicy(env, iamStatement{
		Effect: "Allow", Action: []string{"s3:GetObject"}, Resource: baseObjects,
	}); err != nil {
		return nil, nil, err
	}
	if _, err := nonRoot.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
		Bucket: aws.String(baseBucket), Key: aws.String("attrs"),
		ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
	}); expectCode(err, "AccessDenied") != nil {
		return nil, nil, fmt.Errorf("non-root GetObjectAttributes missing action: %v", err)
	}
	addTags("iam-deny:s3:GetObjectAttributes")

	if env.topology == "single-pool" {
		// 2. GetObjectVersionAttributes and s3:versionid condition.
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, Resource: versionedObjects,
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket: aws.String(versionedBucket), Key: aws.String("attrs-versioned"), VersionId: aws.String(versionID),
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		}); err != nil {
			return nil, nil, fmt.Errorf("non-root version attributes allow: %w", err)
		}
		addTags("iam-allow:s3:GetObjectVersionAttributes")
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:GetObjectVersion"}, Resource: versionedObjects,
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket: aws.String(versionedBucket), Key: aws.String("attrs-versioned"), VersionId: aws.String(versionID),
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		}); expectCode(err, "AccessDenied") != nil {
			return nil, nil, fmt.Errorf("non-root version attributes missing action: %v", err)
		}
		addTags("iam-deny:s3:GetObjectVersionAttributes")
		// Allow condition with matching s3:versionid.
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, Resource: versionedObjects,
			Condition: map[string]map[string]any{"StringEquals": {"s3:versionid": versionID}},
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket: aws.String(versionedBucket), Key: aws.String("attrs-versioned"), VersionId: aws.String(versionID),
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		}); err != nil {
			return nil, nil, fmt.Errorf("non-root versionid condition allow: %w", err)
		}
		addTags("iam-allow:s3:versionid")
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:GetObjectVersion", "s3:GetObjectVersionAttributes"}, Resource: versionedObjects,
			Condition: map[string]map[string]any{"StringEquals": {"s3:versionid": "00000000-0000-0000-0000-000000000000"}},
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.GetObjectAttributes(ctx, &s3.GetObjectAttributesInput{
			Bucket: aws.String(versionedBucket), Key: aws.String("attrs-versioned"), VersionId: aws.String(versionID),
			ObjectAttributes: []types.ObjectAttributes{types.ObjectAttributesEtag},
		}); expectCode(err, "AccessDenied") != nil {
			return nil, nil, fmt.Errorf("non-root versionid condition deny: %v", err)
		}
		addTags("iam-deny:s3:versionid")
	} else {
		if _, err := env.client.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{
			Bucket:                  aws.String(baseBucket),
			VersioningConfiguration: &types.VersioningConfiguration{Status: types.BucketVersioningStatusEnabled},
		}); apiErrorCode(err) != "NotImplemented" {
			return nil, nil, fmt.Errorf("FS PutBucketVersioning expected NotImplemented, got %v", err)
		}
	}

	// 3. GetIncompleteUpload for in-progress GetPart.
	if _, err := addPolicy(env, iamStatement{
		Effect: "Allow", Action: []string{"s3:GetObject", "s3:GetIncompleteUpload"}, Resource: baseObjects,
	}); err != nil {
		return nil, nil, err
	}
	part, err := nonRoot.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(baseBucket), Key: aws.String("incomplete"), UploadId: upload.UploadId, PartNumber: aws.Int32(1),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("non-root GetPart allow: %w", err)
	}
	partData, err := readAllAndClose(part.Body)
	if err != nil || !bytes.Equal(partData, partPayload) {
		return nil, nil, fmt.Errorf("non-root GetPart data mismatch err=%v", err)
	}
	_ = uploadPartOut
	addTags("iam-allow:s3:GetIncompleteUpload")
	if _, err := addPolicy(env, iamStatement{
		Effect: "Allow", Action: []string{"s3:GetObject"}, Resource: baseObjects,
	}); err != nil {
		return nil, nil, err
	}
	if _, err := nonRoot.GetPart(ctx, &s3.GetPartInput{
		Bucket: aws.String(baseBucket), Key: aws.String("incomplete"), UploadId: upload.UploadId, PartNumber: aws.Int32(1),
	}); expectCode(err, "AccessDenied") != nil {
		return nil, nil, fmt.Errorf("non-root GetPart missing incomplete action: %v", err)
	}
	addTags("iam-deny:s3:GetIncompleteUpload")

	// 4. s3:if-match condition on DeleteObject, strong ETag.
	if _, err := addPolicy(env,
		iamStatement{Effect: "Allow", Action: []string{"s3:GetObject"}, Resource: baseObjects},
		iamStatement{Effect: "Allow", Action: []string{"s3:DeleteObject"}, Resource: baseObjects,
			Condition: map[string]map[string]any{"StringEquals": {"s3:if-match": ifMatchETag}}},
	); err != nil {
		return nil, nil, err
	}
	if _, err := nonRoot.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(baseBucket), Key: aws.String("if-match-delete"), IfMatch: aws.String(ifMatchETag),
	}); err != nil {
		return nil, nil, fmt.Errorf("non-root if-match delete allow: %w", err)
	}
	if _, err := headObject(ctx, env.client, baseBucket, "if-match-delete"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("if-match delete allow left object: %v", err)
	}
	addTags("iam-allow:s3:if-match")
	if _, err := putObjectBytes(ctx, env.client, baseBucket, "if-match-deny", []byte("preserve if-match"), nil); err != nil {
		return nil, nil, err
	}
	denyHead, err := headObject(ctx, env.client, baseBucket, "if-match-deny")
	if err != nil {
		return nil, nil, err
	}
	denyETag := stripETag(aws.ToString(denyHead.ETag))
	if _, err := addPolicy(env,
		iamStatement{Effect: "Allow", Action: []string{"s3:GetObject"}, Resource: baseObjects},
		iamStatement{Effect: "Allow", Action: []string{"s3:DeleteObject"}, Resource: baseObjects,
			Condition: map[string]map[string]any{"StringEquals": {"s3:if-match": "wrong-etag"}}},
	); err != nil {
		return nil, nil, err
	}
	if _, err := nonRoot.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(baseBucket), Key: aws.String("if-match-deny"), IfMatch: aws.String(denyETag),
	}); expectCode(err, "AccessDenied") != nil {
		return nil, nil, fmt.Errorf("non-root if-match delete deny: %v", err)
	}
	if got, _, err := getObjectBytes(ctx, env.client, baseBucket, "if-match-deny", nil); err != nil || string(got) != "preserve if-match" {
		return nil, nil, fmt.Errorf("if-match denied delete mutated object err=%v", err)
	}
	addTags("iam-deny:s3:if-match")

	// 5. s3:if-none-match condition on create-only PutObject wildcard.
	if _, err := addPolicy(env, iamStatement{
		Effect: "Allow", Action: []string{"s3:PutObject"}, Resource: baseObjects,
		Condition: map[string]map[string]any{"StringEquals": {"s3:if-none-match": "*"}},
	}); err != nil {
		return nil, nil, err
	}
	if _, err := nonRoot.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(baseBucket), Key: aws.String("if-none-allow"), Body: bytes.NewReader([]byte("create only")), IfNoneMatch: aws.String("*"),
	}); err != nil {
		return nil, nil, fmt.Errorf("non-root if-none-match put allow: %w", err)
	}
	if got, _, err := getObjectBytes(ctx, env.client, baseBucket, "if-none-allow", nil); err != nil || string(got) != "create only" {
		return nil, nil, fmt.Errorf("if-none-match allow object = %q err=%v", got, err)
	}
	addTags("iam-allow:s3:if-none-match")
	if _, err := addPolicy(env, iamStatement{
		Effect: "Allow", Action: []string{"s3:PutObject"}, Resource: baseObjects,
		Condition: map[string]map[string]any{"StringEquals": {"s3:if-none-match": "some-etag"}},
	}); err != nil {
		return nil, nil, err
	}
	if _, err := nonRoot.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(baseBucket), Key: aws.String("if-none-deny"), Body: bytes.NewReader([]byte("must not create")), IfNoneMatch: aws.String("*"),
	}); expectCode(err, "AccessDenied") != nil {
		return nil, nil, fmt.Errorf("non-root if-none-match put deny: %v", err)
	}
	if _, err := headObject(ctx, env.client, baseBucket, "if-none-deny"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
		return nil, nil, fmt.Errorf("if-none-match denied put created object: %v", err)
	}
	addTags("iam-deny:s3:if-none-match")

	// 6. Event-hold state and duration conditions (single-pool supports event hold).
	if env.topology == "single-pool" {
		eventCondition := map[string]map[string]any{
			"StringEquals":  {"s3:object-lock-event-hold": "ON"},
			"NumericEquals": {"s3:object-lock-event-hold-duration-days": 5},
		}
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:PutObject", "s3:PutObjectRetention"}, Resource: lockObjects, Condition: eventCondition,
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(lockBucket), Key: aws.String("iam-event-allow"), Body: bytes.NewReader([]byte("event allow")),
			ObjectLockMode: types.ObjectLockModeGovernance, ObjectLockEventHold: types.ObjectLockEventHoldOn, ObjectLockEventHoldDurationDays: aws.Int32(5),
		}); err != nil {
			return nil, nil, fmt.Errorf("non-root event hold condition allow put: %w", err)
		}
		allowHead, err := headObject(ctx, env.client, lockBucket, "iam-event-allow")
		if err != nil || allowHead.ObjectLockEventHold != types.ObjectLockEventHoldOn {
			return nil, nil, fmt.Errorf("event hold allow state = %+v err=%v", allowHead, err)
		}
		addTags("iam-allow:s3:object-lock-event-hold", "iam-allow:s3:object-lock-event-hold-duration-days")
		denyCondition := map[string]map[string]any{
			"StringEquals":  {"s3:object-lock-event-hold": "ON"},
			"NumericEquals": {"s3:object-lock-event-hold-duration-days": 6},
		}
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:PutObject", "s3:PutObjectRetention"}, Resource: lockObjects, Condition: denyCondition,
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(lockBucket), Key: aws.String("iam-event-deny"), Body: bytes.NewReader([]byte("event deny")),
			ObjectLockMode: types.ObjectLockModeGovernance, ObjectLockEventHold: types.ObjectLockEventHoldOn, ObjectLockEventHoldDurationDays: aws.Int32(5),
		}); expectCode(err, "AccessDenied") != nil {
			return nil, nil, fmt.Errorf("non-root event hold condition wrong duration deny: %v", err)
		}
		if _, err := headObject(ctx, env.client, lockBucket, "iam-event-deny"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
			return nil, nil, fmt.Errorf("event hold denied put created object: %v", err)
		}
		// Explicit wrong state condition also denies with no mutation.
		if _, err := addPolicy(env, iamStatement{
			Effect: "Allow", Action: []string{"s3:PutObject", "s3:PutObjectRetention"}, Resource: lockObjects,
			Condition: map[string]map[string]any{"StringEquals": {"s3:object-lock-event-hold": "OFF"}},
		}); err != nil {
			return nil, nil, err
		}
		if _, err := nonRoot.PutObject(ctx, &s3.PutObjectInput{
			Bucket: aws.String(lockBucket), Key: aws.String("iam-event-deny-state"), Body: bytes.NewReader([]byte("event deny state")),
			ObjectLockMode: types.ObjectLockModeGovernance, ObjectLockEventHold: types.ObjectLockEventHoldOn, ObjectLockEventHoldDurationDays: aws.Int32(5),
		}); expectCode(err, "AccessDenied") != nil {
			return nil, nil, fmt.Errorf("non-root event hold wrong state deny: %v", err)
		}
		if _, err := headObject(ctx, env.client, lockBucket, "iam-event-deny-state"); apiErrorCode(err) != "NotFound" && apiErrorCode(err) != "NoSuchKey" {
			return nil, nil, fmt.Errorf("event hold wrong-state denied put created object: %v", err)
		}
		addTags("iam-deny:s3:object-lock-event-hold", "iam-deny:s3:object-lock-event-hold-duration-days")
	} else {
		// On FS explicitly assert event-hold Object Lock configuration is rejected.
		if _, err := env.client.PutObjectLockConfiguration(ctx, &s3.PutObjectLockConfigurationInput{
			Bucket: aws.String(baseBucket),
			ObjectLockConfiguration: &types.ObjectLockConfiguration{
				ObjectLockEnabled: types.ObjectLockEnabledEnabled,
				Rule: &types.ObjectLockRule{DefaultRetention: &types.DefaultRetention{
					Mode: types.ObjectLockRetentionModeGovernance, DefaultEventHold: &types.EventHoldDuration{Days: aws.Int32(5)},
				}},
			},
		}); apiErrorCode(err) != "NotImplemented" && apiErrorCode(err) != "ObjectLockConfigurationNotAllowed" && apiErrorCode(err) != "InvalidRequest" {
			return nil, nil, fmt.Errorf("FS event-hold config expected rejection, got %v", err)
		}
	}

	_ = policyFor
	_ = policyDeny
	return tags, map[string]any{
		"iamUser":   env.iamUser,
		"versionID": versionID,
	}, nil
}

func readAllAndClose(body io.ReadCloser) ([]byte, error) {
	defer body.Close()
	return io.ReadAll(body)
}
