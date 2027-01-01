package main

import (
	"context"
	"fmt"
	"net/http"
	"os"

	openstor "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
)

func runReplicationSetupCommand(ctx context.Context, args []string) error {
	sourceEndpoint := args[0]
	targetEndpoint := args[1]
	remoteEndpoint := args[2]
	sourceBucket := args[3]
	targetBucket := args[4]
	sourceEnv, err := newEnvironmentWithAdmin(sourceEndpoint, os.Getenv("E2E_ADMIN_SOURCE_ENDPOINT"))
	if err != nil {
		return fmt.Errorf("source environment: %w", err)
	}
	targetEnv, err := newEnvironmentWithAdmin(targetEndpoint, os.Getenv("E2E_ADMIN_TARGET_ENDPOINT"))
	if err != nil {
		return fmt.Errorf("target environment: %w", err)
	}
	for name, env := range map[string]*environment{"source": sourceEnv, "target": targetEnv} {
		bucket := sourceBucket
		if name == "target" {
			bucket = targetBucket
		}
		if err := env.client.MakeBucket(ctx, bucket, openstor.MakeBucketOptions{Region: serverRegion, ObjectLocking: true}); err != nil {
			code := openstor.ToErrorResponse(err).Code
			if code != "BucketAlreadyOwnedByYou" && code != "BucketAlreadyExists" {
				return fmt.Errorf("create %s bucket %s: %w", name, bucket, err)
			}
		}
		if err := env.client.EnableVersioning(ctx, bucket); err != nil {
			return fmt.Errorf("enable %s bucket versioning: %w", name, err)
		}
		if err := env.client.SetBucketObjectLockConfig(ctx, bucket, nil, nil, nil); err != nil {
			return fmt.Errorf("enable %s bucket object lock config: %w", name, err)
		}
	}
	target := &admin.BucketTarget{
		Endpoint: remoteEndpoint,
		Credentials: &auth.Credentials{
			AccessKey: sourceEnv.user,
			SecretKey: sourceEnv.password,
		},
		TargetBucket: targetBucket,
		Secure:       sourceEnv.secure,
		Type:         admin.ReplicationService,
		Region:       serverRegion,
	}
	roleARN, err := sourceEnv.admin.SetRemoteTarget(ctx, sourceBucket, target)
	if err != nil {
		return fmt.Errorf("set replication remote target: %w", err)
	}
	replicationXML := fmt.Sprintf(`<ReplicationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Role>%s</Role><Rule><ID>e2e-repl-rule</ID><Priority>1</Priority><Status>Enabled</Status><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Disabled</Status></DeleteReplication><Filter><Prefix></Prefix></Filter><Destination><Bucket>arn:aws:s3:::%s</Bucket></Destination></Rule></ReplicationConfiguration>`, roleARN, targetBucket)
	status, _, body, err := sourceEnv.raw.doSigned(ctx, http.MethodPut, "/"+sourceBucket, signedQuery("replication"), nil, []byte(replicationXML))
	if err != nil {
		return fmt.Errorf("put bucket replication: %w", err)
	}
	if err := expectSuccess(status, body, "putbucketreplicationconfiguration"); err != nil {
		return err
	}
	config, err := sourceEnv.client.GetBucketReplication(ctx, sourceBucket)
	if err != nil || len(config.Rules) != 1 || config.Rules[0].ID != "e2e-repl-rule" {
		return fmt.Errorf("verify bucket replication config: %+v err=%v", config, err)
	}
	fmt.Println(roleARN)
	return nil
}
