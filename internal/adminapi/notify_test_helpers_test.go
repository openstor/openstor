// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package adminapi

import (
	"context"

	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/pkg/event"
)

func newTestNotifySys() *NotificationSys {
	sys, err := notifypkg.NewSys(GlobalContext, notifypkg.Deps{
		Context:        GlobalContext,
		Logger:         globalLogger,
		ServerRegion:   globalServerRegion,
		OriginEndpoint: func() string { return globalOpenStorEndpoint },
		DeploymentID:   func() string { return globalDeploymentID },
		WebhookConfig: func() []event.Target {
			if globalConfigTargetList == nil {
				return nil
			}
			return globalConfigTargetList.Targets()
		},
		EnvTargetList: func() *event.TargetList { return globalEnvTargetList },
		LoadBucketNotificationConfig: func(ctx context.Context, bucketName string) (*event.Config, error) {
			if globalBucketMetadataSys == nil {
				return nil, nil
			}
			return globalBucketMetadataSys.GetNotificationConfig(bucketName)
		},
		PublishHTTPListen: func(ev event.Event) {
			if globalHTTPListen.NumSubscribers() > 0 {
				globalHTTPListen.Publish(ev)
			}
		},
	})
	if err != nil {
		panic(err)
	}
	return &NotificationSys{Sys: sys}
}
