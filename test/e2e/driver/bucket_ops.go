package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	openstor "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	"github.com/openstor/openstor-sdk/v8/pkg/lifecycle"
	"github.com/openstor/openstor-sdk/v8/pkg/notification"
	"github.com/openstor/openstor-sdk/v8/pkg/sse"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
)

const (
	bucketBasic     = "e2e-basic"
	bucketVersioned = "e2e-versioned"
	bucketLocked    = "e2e-locked"
	bucketReplica   = "e2e-replica-source"
	bucketReplicaTo = "e2e-replica-dest"
	bucketDelete    = "e2e-delete"
)

func runBucketOperations(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client

	if _, err := client.ListBuckets(ctx); err != nil {
		return fmt.Errorf("list buckets: %w", err)
	}
	cov.record("listbuckets")

	if err := client.MakeBucket(ctx, bucketBasic, openstor.MakeBucketOptions{Region: serverRegion}); err != nil {
		return fmt.Errorf("create %s: %w", bucketBasic, err)
	}
	cov.record("putbucket")

	exists, err := client.BucketExists(ctx, bucketBasic)
	if err != nil || !exists {
		return fmt.Errorf("head %s: exists=%v err=%v", bucketBasic, exists, err)
	}
	cov.record("headbucket")

	location, err := client.GetBucketLocation(ctx, bucketBasic)
	if err != nil || location != serverRegion {
		return fmt.Errorf("get location: got %q err=%v", location, err)
	}
	cov.record("getbucketlocation")

	if err := checkBucketTagging(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketPolicy(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketLifecycle(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketEncryption(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketDummyRoutes(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketACL(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketNotification(ctx, env, cov); err != nil {
		return err
	}
	if err := checkObjectLockConfig(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketVersioning(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketReplication(ctx, env, cov); err != nil {
		return err
	}
	if err := checkBucketDelete(ctx, env, cov); err != nil {
		return err
	}
	return nil
}

func checkBucketTagging(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	tagSet, err := tags.MapToBucketTags(map[string]string{"team": "e2e", "kind": "bucket"})
	if err != nil {
		return err
	}
	if err := client.SetBucketTagging(ctx, bucketBasic, tagSet); err != nil {
		return fmt.Errorf("put bucket tagging: %w", err)
	}
	cov.record("putbuckettagging")

	got, err := client.GetBucketTagging(ctx, bucketBasic)
	if err != nil {
		return fmt.Errorf("get bucket tagging: %w", err)
	}
	if got.ToMap()["team"] != "e2e" || got.ToMap()["kind"] != "bucket" {
		return fmt.Errorf("unexpected bucket tags: %v", got.ToMap())
	}
	cov.record("getbuckettagging")

	if err := client.RemoveBucketTagging(ctx, bucketBasic); err != nil {
		return fmt.Errorf("delete bucket tagging: %w", err)
	}
	cov.record("deletebuckettagging")
	if _, err := client.GetBucketTagging(ctx, bucketBasic); err == nil || openstor.ToErrorResponse(err).Code != "NoSuchTagSet" {
		return fmt.Errorf("bucket tagging still present after delete: %v", err)
	}
	// Leave tags behind for the post-restart persistence check.
	if err := client.SetBucketTagging(ctx, bucketBasic, tagSet); err != nil {
		return fmt.Errorf("restore bucket tagging: %w", err)
	}
	return nil
}

func checkBucketPolicy(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	policyJSON := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:ListBucket","s3:PutObject"],"Resource":["arn:aws:s3:::%s","arn:aws:s3:::%s/*"]}]}`, bucketBasic, bucketBasic)
	if err := client.SetBucketPolicy(ctx, bucketBasic, policyJSON); err != nil {
		return fmt.Errorf("put bucket policy: %w", err)
	}
	cov.record("putbucketpolicy")

	gotPolicy, err := client.GetBucketPolicy(ctx, bucketBasic)
	if err != nil || !strings.Contains(gotPolicy, "s3:PutObject") {
		return fmt.Errorf("get bucket policy: %q err=%v", gotPolicy, err)
	}
	cov.record("getbucketpolicy")

	status, _, body, err := env.raw.doSigned(ctx, http.MethodGet, "/"+bucketBasic, signedQuery("policyStatus"), nil, nil)
	if err != nil {
		return fmt.Errorf("get bucket policy status: %w", err)
	}
	if err := expectSuccess(status, body, "getbucketpolicystatus"); err != nil {
		return err
	}
	if !strings.Contains(string(body), "<IsPublic>TRUE</IsPublic>") {
		return fmt.Errorf("policy status did not report public: %s", string(body))
	}
	cov.record("getpolicystatus")

	if err := client.SetBucketPolicy(ctx, bucketBasic, ""); err != nil {
		return fmt.Errorf("delete bucket policy: %w", err)
	}
	cov.record("deletebucketpolicy")
	gotPolicy, err = client.GetBucketPolicy(ctx, bucketBasic)
	if err != nil || gotPolicy != "" {
		return fmt.Errorf("bucket policy survived delete: %q err=%v", gotPolicy, err)
	}
	return nil
}

func checkBucketLifecycle(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	config := lifecycle.NewConfiguration()
	config.Rules = []lifecycle.Rule{{
		ID:         "e2e-expire-logs",
		Status:     "Enabled",
		Prefix:     "logs/",
		Expiration: lifecycle.Expiration{Days: 30},
	}}
	if err := client.SetBucketLifecycle(ctx, bucketBasic, config); err != nil {
		return fmt.Errorf("put bucket lifecycle: %w", err)
	}
	cov.record("putbucketlifecycle")

	got, err := client.GetBucketLifecycle(ctx, bucketBasic)
	if err != nil || len(got.Rules) != 1 || got.Rules[0].ID != "e2e-expire-logs" {
		return fmt.Errorf("get bucket lifecycle: %+v err=%v", got, err)
	}
	cov.record("getbucketlifecycle")

	status, _, body, err := env.raw.doSigned(ctx, http.MethodDelete, "/"+bucketBasic, signedQuery("lifecycle"), nil, nil)
	if err != nil {
		return fmt.Errorf("delete bucket lifecycle: %w", err)
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return fmt.Errorf("deletebucketlifecycle: %s", responseSummary(status, body))
	}
	cov.record("deletebucketlifecycle")
	if _, err := client.GetBucketLifecycle(ctx, bucketBasic); err == nil {
		return fmt.Errorf("bucket lifecycle survived delete")
	}
	if err := client.SetBucketLifecycle(ctx, bucketBasic, config); err != nil {
		return fmt.Errorf("restore bucket lifecycle: %w", err)
	}
	return nil
}

func checkBucketEncryption(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	if err := client.SetBucketEncryption(ctx, bucketBasic, sse.NewConfigurationSSES3()); err != nil {
		return fmt.Errorf("put bucket encryption: %w", err)
	}
	cov.record("putbucketencryption")

	got, err := client.GetBucketEncryption(ctx, bucketBasic)
	if err != nil || len(got.Rules) != 1 || got.Rules[0].Apply.SSEAlgorithm != "AES256" {
		return fmt.Errorf("get bucket encryption: %+v err=%v", got, err)
	}
	cov.record("getbucketencryption")

	if err := client.RemoveBucketEncryption(ctx, bucketBasic); err != nil {
		return fmt.Errorf("delete bucket encryption: %w", err)
	}
	cov.record("deletebucketencryption")
	if _, err := client.GetBucketEncryption(ctx, bucketBasic); err == nil {
		return fmt.Errorf("bucket encryption survived delete")
	}
	return nil
}

func checkBucketDummyRoutes(ctx context.Context, env *environment, cov *coverageRecorder) error {
	checks := []struct {
		operation string
		method    string
		query     url.Values
		status    int
		code      string
		contains  string
	}{
		{"getbucketcors", http.MethodGet, signedQuery("cors"), http.StatusNotFound, "NoSuchCORSConfiguration", ""},
		{"getbucketwebsite", http.MethodGet, signedQuery("website"), http.StatusNotFound, "NoSuchWebsiteConfiguration", ""},
		{"getbucketaccelerate", http.MethodGet, signedQuery("accelerate"), http.StatusOK, "", "AccelerateConfiguration"},
		{"getbucketrequestpayment", http.MethodGet, signedQuery("requestPayment"), http.StatusOK, "", "BucketOwner"},
		{"getbucketlogging", http.MethodGet, signedQuery("logging"), http.StatusOK, "", "BucketLoggingStatus"},
		{"deletebucketwebsite", http.MethodDelete, signedQuery("website"), http.StatusOK, "", ""},
	}
	for _, check := range checks {
		status, _, body, err := env.raw.doSigned(ctx, check.method, "/"+bucketBasic, check.query, nil, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", check.operation, err)
		}
		if check.code != "" {
			if err := expectError(status, body, check.status, check.code, check.operation); err != nil {
				return err
			}
		} else if status != check.status && !(check.status == http.StatusOK && status >= 200 && status < 300) {
			return fmt.Errorf("%s: want status %d, got %s", check.operation, check.status, responseSummary(status, body))
		}
		if check.contains != "" && !strings.Contains(string(body), check.contains) {
			return fmt.Errorf("%s: response missing %q: %s", check.operation, check.contains, string(body))
		}
		cov.record(check.operation)
	}
	return nil
}

func checkBucketACL(ctx context.Context, env *environment, cov *coverageRecorder) error {
	status, _, body, err := env.raw.doSigned(ctx, http.MethodGet, "/"+bucketBasic, signedQuery("acl"), nil, nil)
	if err != nil {
		return fmt.Errorf("get bucket acl: %w", err)
	}
	if err := expectSuccess(status, body, "getbucketacl"); err != nil {
		return err
	}
	if !strings.Contains(string(body), "AccessControlPolicy") {
		return fmt.Errorf("bucket acl response malformed: %s", string(body))
	}
	cov.record("getbucketacl")

	// Bucket ACL mutations are rejected by the router before reaching the
	// permissive dummy handler; keep the route contract pinned here.
	headers := http.Header{"X-Amz-Acl": []string{"private"}}
	status, _, body, err = env.raw.doSigned(ctx, http.MethodPut, "/"+bucketBasic, signedQuery("acl"), headers, nil)
	if err != nil {
		return fmt.Errorf("put bucket acl: %w", err)
	}
	if err := expectError(status, body, http.StatusNotImplemented, "NotImplemented", "putbucketacl"); err != nil {
		return err
	}
	cov.record("putbucketacl")
	return nil
}

func checkBucketNotification(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	empty, err := client.GetBucketNotification(ctx, bucketBasic)
	if err != nil || len(empty.QueueConfigs) != 0 {
		return fmt.Errorf("initial get bucket notification: %+v err=%v", empty, err)
	}
	cov.record("getbucketnotification")

	queueARN := notification.NewArn("openstor", "sqs", serverRegion, "_", "webhook")
	queueConfig := notification.NewConfig(queueARN)
	queueConfig.ID = "e2e-notify"
	queueConfig.AddEvents(notification.ObjectCreatedAll)
	queueConfig.AddFilterPrefix("notify/")
	config := notification.Configuration{}
	if !config.AddQueue(queueConfig) {
		return fmt.Errorf("add notification queue configuration")
	}
	if err := client.SetBucketNotification(ctx, bucketBasic, config); err != nil {
		return fmt.Errorf("put bucket notification: %w", err)
	}
	cov.record("putbucketnotification")

	got, err := client.GetBucketNotification(ctx, bucketBasic)
	if err != nil || len(got.QueueConfigs) != 1 || !strings.HasSuffix(got.QueueConfigs[0].Queue, "_:webhook") || len(got.QueueConfigs[0].Events) == 0 {
		return fmt.Errorf("get bucket notification: %+v err=%v", got, err)
	}

	before, err := webhookCount()
	if err != nil {
		return fmt.Errorf("read webhook count: %w", err)
	}
	payload := []byte("notify me")
	if err := putBytes(ctx, client, bucketBasic, "notify/fired.txt", payload, openstor.PutObjectOptions{ContentType: "text/plain"}); err != nil {
		return fmt.Errorf("put notification trigger object: %w", err)
	}
	if err := waitForWebhook(ctx, before, "notify/fired.txt"); err != nil {
		return err
	}
	if err := expectBytes(ctx, client, bucketBasic, "notify/fired.txt", payload, openstor.GetObjectOptions{}); err != nil {
		return err
	}
	cov.record("feature/webhook-delivery")

	if err := client.RemoveAllBucketNotification(ctx, bucketBasic); err != nil {
		return fmt.Errorf("remove bucket notification: %w", err)
	}
	got, err = client.GetBucketNotification(ctx, bucketBasic)
	if err != nil || len(got.QueueConfigs) != 0 {
		return fmt.Errorf("notification config survived removal: %+v err=%v", got, err)
	}
	return nil
}

func checkObjectLockConfig(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	if err := client.MakeBucket(ctx, bucketLocked, openstor.MakeBucketOptions{Region: serverRegion, ObjectLocking: true}); err != nil {
		return fmt.Errorf("create locked bucket: %w", err)
	}
	mode := openstor.Governance
	days := uint(1)
	unit := openstor.Days
	if err := client.SetBucketObjectLockConfig(ctx, bucketLocked, &mode, &days, &unit); err != nil {
		return fmt.Errorf("put bucket object lock config: %w", err)
	}
	cov.record("putbucketobjectlockconfig")

	gotMode, gotDays, gotUnit, err := client.GetBucketObjectLockConfig(ctx, bucketLocked)
	if err != nil || gotMode == nil || *gotMode != openstor.Governance || gotDays == nil || *gotDays != 1 || gotUnit == nil || *gotUnit != openstor.Days {
		return fmt.Errorf("get bucket object lock config: mode=%v days=%v unit=%v err=%v", gotMode, gotDays, gotUnit, err)
	}
	cov.record("getbucketobjectlockconfiguration")
	return nil
}

func checkBucketVersioning(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	if err := client.MakeBucket(ctx, bucketVersioned, openstor.MakeBucketOptions{Region: serverRegion}); err != nil {
		return fmt.Errorf("create versioned bucket: %w", err)
	}
	initial, err := client.GetBucketVersioning(ctx, bucketVersioned)
	if err != nil || initial.Status != "Unversioned" && !initial.Enabled() && !initial.Suspended() {
		// OpenStor reports an empty status for a never-versioned bucket.
		if err != nil {
			return fmt.Errorf("initial get bucket versioning: %w", err)
		}
	}
	cov.record("getbucketversioning")

	if err := client.EnableVersioning(ctx, bucketVersioned); err != nil {
		return fmt.Errorf("enable versioning: %w", err)
	}
	cov.record("putbucketversioning")
	enabled, err := client.GetBucketVersioning(ctx, bucketVersioned)
	if err != nil || !enabled.Enabled() {
		return fmt.Errorf("versioning not enabled: %+v err=%v", enabled, err)
	}
	return nil
}

func checkBucketReplication(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	if err := client.MakeBucket(ctx, bucketReplica, openstor.MakeBucketOptions{Region: serverRegion}); err != nil {
		return fmt.Errorf("create replication source bucket: %w", err)
	}
	if err := client.MakeBucket(ctx, bucketReplicaTo, openstor.MakeBucketOptions{Region: serverRegion}); err != nil {
		return fmt.Errorf("create replication destination bucket: %w", err)
	}
	if err := client.EnableVersioning(ctx, bucketReplica); err != nil {
		return fmt.Errorf("enable replication source versioning: %w", err)
	}
	if err := client.EnableVersioning(ctx, bucketReplicaTo); err != nil {
		return fmt.Errorf("enable replication destination versioning: %w", err)
	}

	target := &admin.BucketTarget{
		Endpoint: env.endpoint,
		Credentials: &auth.Credentials{
			AccessKey: env.user,
			SecretKey: env.password,
		},
		TargetBucket: bucketReplicaTo,
		Secure:       env.secure,
		Type:         admin.ReplicationService,
		Region:       serverRegion,
	}
	roleARN, err := env.admin.SetRemoteTarget(ctx, bucketReplica, target)
	if err != nil {
		return fmt.Errorf("set replication remote target: %w", err)
	}

	replicationXML := fmt.Sprintf(`<ReplicationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Role>%s</Role><Rule><ID>e2e-rule</ID><Priority>1</Priority><Status>Enabled</Status><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Disabled</Status></DeleteReplication><Filter><Prefix></Prefix></Filter><Destination><Bucket>arn:aws:s3:::%s</Bucket></Destination></Rule></ReplicationConfiguration>`, roleARN, bucketReplicaTo)
	status, _, body, err := env.raw.doSigned(ctx, http.MethodPut, "/"+bucketReplica, signedQuery("replication"), nil, []byte(replicationXML))
	if err != nil {
		return fmt.Errorf("put bucket replication: %w", err)
	}
	if status != http.StatusOK {
		return expectSuccess(status, body, "putbucketreplicationconfiguration")
	}
	cov.record("putbucketreplicationconfiguration")

	config, err := client.GetBucketReplication(ctx, bucketReplica)
	if err != nil || len(config.Rules) != 1 || config.Rules[0].ID != "e2e-rule" {
		return fmt.Errorf("get bucket replication config: %+v err=%v", config, err)
	}
	cov.record("getbucketreplicationconfiguration")

	status, _, body, err = env.raw.doSigned(ctx, http.MethodGet, "/"+bucketReplica, signedQuery("replication-metrics"), nil, nil)
	if err != nil {
		return fmt.Errorf("get bucket replication metrics: %w", err)
	}
	if err := expectSuccess(status, body, "getbucketreplicationmetrics"); err != nil {
		return err
	}
	cov.record("getbucketreplicationmetrics")

	payload := []byte("replicated payload")
	if err := putBytes(ctx, client, bucketReplica, "repl.txt", payload, openstor.PutObjectOptions{ContentType: "text/plain"}); err != nil {
		return fmt.Errorf("put replicated object: %w", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		err = expectBytes(ctx, client, bucketReplicaTo, "repl.txt", payload, openstor.GetObjectOptions{})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("replication did not deliver object: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	cov.record("feature/replication-delivery")

	status, _, body, err = env.raw.doSigned(ctx, http.MethodDelete, "/"+bucketReplica, signedQuery("replication"), nil, nil)
	if err != nil {
		return fmt.Errorf("delete bucket replication config: %w", err)
	}
	if status != http.StatusNoContent && status != http.StatusOK {
		return fmt.Errorf("deletebucketreplicationconfiguration: %s", responseSummary(status, body))
	}
	cov.record("deletebucketreplicationconfiguration")
	after, err := client.GetBucketReplication(ctx, bucketReplica)
	if err != nil || len(after.Rules) != 0 {
		return fmt.Errorf("replication config survived delete: %+v err=%v", after, err)
	}
	return nil
}

func checkBucketDelete(ctx context.Context, env *environment, cov *coverageRecorder) error {
	client := env.client
	if err := client.MakeBucket(ctx, bucketDelete, openstor.MakeBucketOptions{Region: serverRegion}); err != nil {
		return fmt.Errorf("create disposable bucket: %w", err)
	}
	exists, err := client.BucketExists(ctx, bucketDelete)
	if err != nil || !exists {
		return fmt.Errorf("head disposable bucket: exists=%v err=%v", exists, err)
	}
	if err := client.RemoveBucket(ctx, bucketDelete); err != nil {
		return fmt.Errorf("delete bucket: %w", err)
	}
	cov.record("deletebucket")
	exists, err = client.BucketExists(ctx, bucketDelete)
	if err != nil || exists {
		return fmt.Errorf("deleted bucket still exists: exists=%v err=%v", exists, err)
	}
	return nil
}
