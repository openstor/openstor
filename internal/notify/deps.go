/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package notify

import (
	"context"
	"fmt"

	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/event"
)

type Deps struct {
	ObjectLayer                  types.ObjectLayer
	ObjectLayerFunc              func() types.ObjectLayer
	Context                      context.Context
	Logger                       *logger.Runtime
	ServerRegion                 string
	OriginEndpoint               func() string
	DeploymentID                 func() string
	WebhookConfig                func() []event.Target
	EnvTargetList                func() *event.TargetList
	LoadBucketNotificationConfig func(ctx context.Context, bucket string) (*event.Config, error)
	PublishHTTPListen            func(event.Event)
	PeerBroadcast                func(ctx context.Context, bucket string)
}

func (d *Deps) context() context.Context {
	if d != nil && d.Context != nil {
		return d.Context
	}
	return context.Background()
}
func (d *Deps) logger() *logger.Runtime {
	if d == nil {
		return nil
	}
	return d.Logger
}

func NewSys(ctx context.Context, deps Deps) (*Sys, error) {
	if ctx == nil {
		return nil, fmt.Errorf("notify: nil context")
	}
	if deps.Logger == nil {
		return nil, fmt.Errorf("notify: nil logger")
	}
	if deps.Context == nil {
		deps.Context = ctx
	}
	return &Sys{
		targetList:                 event.NewTargetList(),
		targetResCh:                make(chan event.TargetIDResult),
		bucketRulesMap:             make(map[string]event.RulesMap),
		bucketRemoteTargetRulesMap: make(map[string]map[event.TargetID]event.RulesMap),
		deps:                       deps,
	}, nil
}

func (sys *Sys) TargetList() *event.TargetList { return sys.targetList }

// WithBucketRules returns an empty initialized rules map for tests and callers.
func (sys *Sys) InitRulesMap(bucket string) { sys.AddRulesMap(bucket, event.RulesMap{}) }
