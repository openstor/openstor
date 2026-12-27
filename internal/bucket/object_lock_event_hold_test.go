// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package bucket

import (
	"context"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

func TestEventHoldLifecycleDeletionEnforcement(t *testing.T) {
	sys := &Sys{}
	now := time.Now().UTC()
	past := now.Add(-48 * time.Hour).Format(time.RFC3339)
	future := now.Add(48 * time.Hour).Format(time.RFC3339)
	eventOn := func(mode, duration string) string {
		return `{"Mode":"` + mode + `","State":"ON","Duration":{` + duration + `},"ExplicitMin":"0001-01-01T00:00:00Z","HighWater":"2020-01-01T00:00:00Z","ReleasedAt":"0001-01-01T00:00:00Z"}`
	}
	for _, tc := range []struct {
		name     string
		metadata map[string]string
		want     bool
	}{
		{
			name: "event-on-governance-dynamic-high-water",
			metadata: map[string]string{
				"x-amz-object-lock-mode":              "GOVERNANCE",
				"x-amz-object-lock-retain-until-date": past,
				objectlock.EventHoldMetadataKey:       eventOn("GOVERNANCE", `"Days":5`),
			},
			want: true,
		},
		{
			name: "event-on-compliance-years",
			metadata: map[string]string{
				"x-amz-object-lock-mode":              "COMPLIANCE",
				"x-amz-object-lock-retain-until-date": past,
				objectlock.EventHoldMetadataKey:       eventOn("COMPLIANCE", `"Years":1`),
			},
			want: true,
		},
		{
			name: "event-off-final-future",
			metadata: map[string]string{
				"x-amz-object-lock-mode":              "GOVERNANCE",
				"x-amz-object-lock-retain-until-date": future,
				objectlock.EventHoldMetadataKey:       `{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"` + future + `","HighWater":"` + future + `","ReleasedAt":"` + now.Format(time.RFC3339) + `"}`,
			},
			want: true,
		},
		{
			name: "event-off-final-past",
			metadata: map[string]string{
				"x-amz-object-lock-mode":              "GOVERNANCE",
				"x-amz-object-lock-retain-until-date": past,
				objectlock.EventHoldMetadataKey:       `{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"` + past + `","HighWater":"` + past + `","ReleasedAt":"` + past + `"}`,
			},
			want: false,
		},
		{
			name: "legal-hold-independent",
			metadata: map[string]string{
				"x-amz-object-lock-legal-hold": "ON",
			},
			want: true,
		},
		{
			name: "malformed-event-state-fails-closed",
			metadata: map[string]string{
				"x-amz-object-lock-mode":        "GOVERNANCE",
				objectlock.EventHoldMetadataKey: `{"Mode":"GOVERNANCE","State":"ON","Duration":{"Days":0}}`,
			},
			want: true,
		},
		{
			name: "malformed-off-zero-high-water-fails-closed",
			metadata: map[string]string{
				"x-amz-object-lock-mode":              "GOVERNANCE",
				"x-amz-object-lock-retain-until-date": past,
				objectlock.EventHoldMetadataKey:       `{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"` + past + `","HighWater":"0001-01-01T00:00:00Z","ReleasedAt":"` + past + `"}`,
			},
			want: true,
		},
		{
			name: "malformed-off-zero-released-at-fails-closed",
			metadata: map[string]string{
				"x-amz-object-lock-mode":              "GOVERNANCE",
				"x-amz-object-lock-retain-until-date": past,
				objectlock.EventHoldMetadataKey:       `{"Mode":"GOVERNANCE","State":"OFF","Duration":{"Days":5},"ExplicitMin":"` + past + `","HighWater":"` + past + `","ReleasedAt":"0001-01-01T00:00:00Z"}`,
			},
			want: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := types.ObjectInfo{UserDefined: tc.metadata}
			if got := sys.EnforceRetentionForDeletion(context.Background(), info); got != tc.want {
				t.Fatalf("EnforceRetentionForDeletion = %v, want %v", got, tc.want)
			}
		})
	}
}
