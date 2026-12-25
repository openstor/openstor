package main

import (
	"context"
	"fmt"
	"sort"
	"strings"

	openstor "github.com/openstor/openstor-sdk/v8"
)

func verifyPersistence(ctx context.Context, env *environment) error {
	client := env.client

	info, err := env.admin.ServerInfo(ctx)
	if err != nil || len(info.Servers) != 4 || uniqueOnlineDisks(info.Servers) != 4 {
		return fmt.Errorf("post-restart cluster topology: servers=%d onlineDisks=%d err=%v", len(info.Servers), uniqueOnlineDisks(info.Servers), err)
	}

	buckets, err := client.ListBuckets(ctx)
	if err != nil {
		return fmt.Errorf("list buckets after restart: %w", err)
	}
	found := map[string]bool{}
	for _, bucket := range buckets {
		found[bucket.Name] = true
	}
	for _, name := range []string{bucketBasic, bucketVersioned, bucketLocked, bucketReplica, bucketReplicaTo} {
		if !found[name] {
			return fmt.Errorf("bucket %s missing after restart", name)
		}
	}
	if found[bucketDelete] {
		return fmt.Errorf("deleted bucket %s reappeared after restart", bucketDelete)
	}

	if err := expectBytes(ctx, client, bucketBasic, "persist.txt", patternData(1<<20+17, 5), openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("persist.txt after restart: %w", err)
	}

	objectTags, err := client.GetObjectTagging(ctx, bucketBasic, "persist.txt", openstor.GetObjectTaggingOptions{})
	if err != nil || objectTags.ToMap()["e2e-tag"] != "updated" {
		return fmt.Errorf("object tags after restart: %v err=%v", objectTags, err)
	}
	bucketTags, err := client.GetBucketTagging(ctx, bucketBasic)
	if err != nil || bucketTags.ToMap()["team"] != "e2e" {
		return fmt.Errorf("bucket tags after restart: %v err=%v", bucketTags, err)
	}
	lifecycleConfig, err := client.GetBucketLifecycle(ctx, bucketBasic)
	if err != nil || len(lifecycleConfig.Rules) != 1 || lifecycleConfig.Rules[0].ID != "e2e-expire-logs" {
		return fmt.Errorf("bucket lifecycle after restart: %+v err=%v", lifecycleConfig, err)
	}
	encryptionConfig, err := client.GetBucketEncryption(ctx, bucketBasic)
	if err != nil || len(encryptionConfig.Rules) != 1 || encryptionConfig.Rules[0].Apply.SSEAlgorithm != "AES256" {
		return fmt.Errorf("bucket encryption after restart: %+v err=%v", encryptionConfig, err)
	}

	part1Data := patternData(5<<20, 11)
	part2Data := patternData(1<<20+3, 17)
	wantMultipart := append(append([]byte{}, part1Data...), part2Data...)
	if err := expectBytes(ctx, client, bucketBasic, "mp-complete", wantMultipart, openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("multipart object after restart: %w", err)
	}
	if err := expectBytes(ctx, client, bucketBasic, "extract-e2e/one.txt", []byte("extracted one"), openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("extracted object after restart: %w", err)
	}

	if err := expectBytes(ctx, client, bucketLocked, "locked-object", []byte("locked payload"), openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("locked object after restart: %w", err)
	}
	mode, until, err := client.GetObjectRetention(ctx, bucketLocked, "locked-object", "")
	if err != nil || mode == nil || *mode != openstor.Governance || until == nil {
		return fmt.Errorf("object retention after restart: mode=%v until=%v err=%v", mode, until, err)
	}
	legalHold, err := client.GetObjectLegalHold(ctx, bucketLocked, "locked-object", openstor.GetObjectLegalHoldOptions{})
	if err != nil || legalHold == nil || *legalHold != openstor.LegalHoldEnabled {
		return fmt.Errorf("object legal hold after restart: %v err=%v", legalHold, err)
	}

	var contents []string
	versionCount := 0
	deleteMarkers := 0
	for version := range client.ListObjects(ctx, bucketVersioned, openstor.ListObjectsOptions{WithVersions: true, Recursive: true}) {
		if version.Err != nil {
			return fmt.Errorf("list versions after restart: %w", version.Err)
		}
		if version.Key != "ver-key" {
			continue
		}
		versionCount++
		if version.IsDeleteMarker {
			deleteMarkers++
			continue
		}
		data, err := readObject(ctx, client, bucketVersioned, "ver-key", openstor.GetObjectOptions{VersionID: version.VersionID})
		if err != nil {
			return fmt.Errorf("get version after restart: %w", err)
		}
		contents = append(contents, string(data))
	}
	sort.Strings(contents)
	if versionCount != 3 || deleteMarkers != 1 || strings.Join(contents, ",") != "version-one,version-two" {
		return fmt.Errorf("version history after restart: versions=%d markers=%d contents=%v", versionCount, deleteMarkers, contents)
	}

	if err := expectBytes(ctx, client, bucketReplicaTo, "repl.txt", []byte("replicated payload"), openstor.GetObjectOptions{}); err != nil {
		return fmt.Errorf("replicated object after restart: %w", err)
	}
	return nil
}
