// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package server

import (
	"context"

	notifypkg "github.com/openstor/openstor/internal/notify"
	"github.com/openstor/openstor/pkg/event"
)

func newTestNotifySys() *NotificationSys {
	sys, err := notifypkg.NewSys(testApp.ctx, notifypkg.Deps{
		Context:        testApp.ctx,
		Logger:         testApp.logger,
		ServerRegion:   testApp.serverRegion,
		OriginEndpoint: func() string { return testApp.openStorEndpoint },
		DeploymentID:   func() string { return testApp.deploymentID },
		WebhookConfig: func() []event.Target {
			if testApp.configTargetList == nil {
				return nil
			}
			return testApp.configTargetList.Targets()
		},
		EnvTargetList: func() *event.TargetList { return testApp.envTargetList },
		LoadBucketNotificationConfig: func(ctx context.Context, bucketName string) (*event.Config, error) {
			if testApp.bucketMetadataSys == nil {
				return nil, nil
			}
			return testApp.bucketMetadataSys.GetNotificationConfig(bucketName)
		},
		PublishHTTPListen: func(ev event.Event) {
			if testApp.httpListen.NumSubscribers() > 0 {
				testApp.httpListen.Publish(ev)
			}
		},
	})
	if err != nil {
		panic(err)
	}
	return &NotificationSys{Sys: sys, app: testApp}
}
