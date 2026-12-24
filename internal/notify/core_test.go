// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package notify

import (
	"context"
	"strings"
	"testing"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/event"
)

func TestSendEventPreservesEphemeralListenAndBucketEvents(t *testing.T) {
	ctx := context.Background()
	var published []event.Event
	sys, err := NewSys(ctx, Deps{
		Context:        ctx,
		Logger:         logger.NewRuntime(),
		ServerRegion:   "us-east-1",
		OriginEndpoint: func() string { return "http://127.0.0.1:9000" },
		DeploymentID:   func() string { return "test-deployment" },
		PublishHTTPListen: func(ev event.Event) {
			published = append(published, ev)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]string{
		"x-amz-meta-owner": "keep",
		strings.ToUpper(types.ReservedMetadataPrefixLower) + "PRIVATE": "drop",
	}
	oi := types.ObjectInfo{Bucket: "bucket", Name: "item", VersionID: "v1", ETag: "etag", Size: 4, UserDefined: metadata}
	for _, name := range []event.Name{event.ObjectCreatedPut, event.BucketCreated, event.BucketRemoved} {
		sys.SendEvent(EventArgs{EventName: name, BucketName: "bucket", Object: oi})
	}
	if len(published) != 3 {
		t.Fatalf("published=%d", len(published))
	}
	if published[1].EventName != event.BucketCreated || published[2].EventName != event.BucketRemoved {
		t.Fatalf("bucket events lost: %v %v", published[1].EventName, published[2].EventName)
	}
	if published[0].S3.Object.UserMetadata["x-amz-meta-owner"] != "keep" {
		t.Fatal("public metadata lost")
	}
	for key := range published[0].S3.Object.UserMetadata {
		if strings.HasPrefix(strings.ToLower(key), types.ReservedMetadataPrefixLower) {
			t.Fatalf("reserved metadata exposed: %q", key)
		}
	}
	if metadata["x-amz-meta-owner"] != "keep" {
		t.Fatal("caller metadata mutated")
	}
}

func TestRulesMapLifecycle(t *testing.T) {
	ctx := context.Background()
	sys, err := NewSys(ctx, Deps{Context: ctx, Logger: logger.NewRuntime(), ServerRegion: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	rules := event.NewRulesMap([]event.Name{event.BucketCreated}, event.NewPattern("", ""), event.TargetID{ID: "listen"})
	sys.AddRulesMap("bucket", rules)
	if len(sys.bucketRulesMap["bucket"]) == 0 {
		t.Fatal("rules not installed")
	}
	sys.RemoveRulesMap("bucket", rules)
	if len(sys.bucketRulesMap["bucket"]) != 0 {
		t.Fatal("rules not removed")
	}
	sys.AddRulesMap("bucket", rules)
	sys.RemoveNotification("bucket")
	if _, ok := sys.bucketRulesMap["bucket"]; ok {
		t.Fatal("notification retained after removal")
	}
}
