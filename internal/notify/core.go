/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package notify

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/event"
)

// NotificationSys - notification system.
type Sys struct {
	sync.RWMutex
	targetList                 *event.TargetList
	targetResCh                chan event.TargetIDResult
	bucketRulesMap             map[string]event.RulesMap
	bucketRemoteTargetRulesMap map[string]map[event.TargetID]event.RulesMap
	deps                       Deps

	// Lifecycle management for the goroutine spawned in Init.
	initCancel context.CancelFunc
	wg         sync.WaitGroup
}

// GetARNList - returns available ARNs.
func (sys *Sys) GetARNList(onlyActive bool) []string {
	arns := []string{}
	if sys == nil {
		return arns
	}
	region := sys.deps.ServerRegion
	for targetID, target := range sys.targetList.TargetMap() {
		// httpclient target is part of ListenNotification
		// which doesn't need to be listed as part of the ARN list
		// This list is only meant for external targets, filter
		// this out pro-actively.
		if !strings.HasPrefix(targetID.ID, "httpclient+") {
			if onlyActive && !target.HasQueueStore() {
				if _, err := target.IsActive(); err != nil {
					continue
				}
			}
			arns = append(arns, targetID.ToARN(region).String())
		}
	}

	return arns
}

// Loads notification policies for all buckets into NotificationSys.
func (sys *Sys) load(buckets []types.BucketInfo) {
	for _, bucket := range buckets {
		ctx := logger.SetReqInfo(sys.deps.context(), &logger.ReqInfo{BucketName: bucket.Name})
		if sys.deps.LoadBucketNotificationConfig == nil {
			continue
		}
		config, err := sys.deps.LoadBucketNotificationConfig(ctx, bucket.Name)
		if err != nil {
			sys.deps.logger().LogIf(ctx, err)
			continue
		}
		config.SetRegion(sys.deps.ServerRegion)
		if err = config.Validate(sys.deps.ServerRegion, sys.targetList); err != nil {
			if _, ok := err.(*event.ErrARNNotFound); !ok {
				sys.deps.logger().LogIf(ctx, err)
			}
			continue
		}
		sys.AddRulesMap(bucket.Name, config.ToRulesMap())
	}
}

// Init - initializes notification system from notification.xml and listenxl.meta of all buckets.
func (sys *Sys) Init(ctx context.Context, buckets []types.BucketInfo, objAPI types.ObjectLayer) error {
	if objAPI == nil {
		return types.ErrServerNotInitialized
	}

	if sys.deps.WebhookConfig != nil {
		sys.deps.logger().LogIf(ctx, sys.targetList.Add(sys.deps.WebhookConfig()...))
	}

	// Use a cancellable context derived from the passed-in ctx so that
	// Shutdown can stop this goroutine deterministically. If Init is invoked
	// more than once on the same NotificationSys (which happens repeatedly in
	// the test suite via newAllSubsystems → globalNotificationSys.Init), the
	// previous goroutine must be canceled and waited for first; otherwise
	// each Init call would leak another consumer goroutine on targetResCh.
	sys.Lock()
	prevCancel := sys.initCancel
	sys.initCancel = nil
	sys.Unlock()
	if prevCancel != nil {
		prevCancel()
		// Wait for the previous goroutine to fully exit before installing the
		// new one so that wg accounting stays consistent with Shutdown.
		sys.wg.Wait()
	}

	loopCtx, cancel := context.WithCancel(ctx)
	sys.Lock()
	sys.initCancel = cancel
	sys.Unlock()

	sys.wg.Add(1)
	go func() {
		defer sys.wg.Done()
		for {
			select {
			case <-loopCtx.Done():
				return
			case res, ok := <-sys.targetResCh:
				if !ok {
					return
				}
				if res.Err != nil {
					reqInfo := &logger.ReqInfo{}
					reqInfo.AppendTags("targetID", res.ID.Name)
					sys.deps.logger().LogOnceIf(logger.SetReqInfo(loopCtx, reqInfo), res.Err, res.ID)
				}
			}
		}
	}()

	go sys.load(buckets)
	return nil
}

// Shutdown stops the background goroutine started in Init and waits for it to exit.
func (sys *Sys) Shutdown(ctx context.Context) {
	if sys == nil {
		return
	}
	sys.Lock()
	cancel := sys.initCancel
	sys.initCancel = nil
	sys.Unlock()
	if cancel != nil {
		cancel()
	}

	waitDone := make(chan struct{})
	go func() {
		sys.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(10 * time.Second):
		sys.deps.logger().LogIf(ctx, errors.New("NotificationSys.Shutdown: timed out waiting for background goroutine"))
	case <-ctx.Done():
	}
}

// AddRulesMap - adds rules map for bucket name.
func (sys *Sys) AddRulesMap(bucketName string, rulesMap event.RulesMap) {
	sys.Lock()
	defer sys.Unlock()

	rulesMap = rulesMap.Clone()

	for _, targetRulesMap := range sys.bucketRemoteTargetRulesMap[bucketName] {
		rulesMap.Add(targetRulesMap)
	}

	// Do not add for an empty rulesMap.
	if len(rulesMap) == 0 {
		delete(sys.bucketRulesMap, bucketName)
	} else {
		sys.bucketRulesMap[bucketName] = rulesMap
	}
}

// RemoveRulesMap - removes rules map for bucket name.
func (sys *Sys) RemoveRulesMap(bucketName string, rulesMap event.RulesMap) {
	sys.Lock()
	defer sys.Unlock()

	sys.bucketRulesMap[bucketName].Remove(rulesMap)
	if len(sys.bucketRulesMap[bucketName]) == 0 {
		delete(sys.bucketRulesMap, bucketName)
	}
}

// ConfiguredTargetIDs - returns list of configured target id's
func (sys *Sys) ConfiguredTargetIDs() []event.TargetID {
	if sys == nil {
		return nil
	}

	sys.RLock()
	defer sys.RUnlock()

	var targetIDs []event.TargetID
	for _, rmap := range sys.bucketRulesMap {
		for _, rules := range rmap {
			for _, targetSet := range rules {
				for id := range targetSet {
					targetIDs = append(targetIDs, id)
				}
			}
		}
	}
	// Filter out targets configured via env
	var tIDs []event.TargetID
	for _, targetID := range targetIDs {
		if sys.deps.EnvTargetList == nil || !sys.deps.EnvTargetList().Exists(targetID) {
			tIDs = append(tIDs, targetID)
		}
	}
	return tIDs
}

// RemoveNotification - removes all notification configuration for bucket name.
func (sys *Sys) RemoveNotification(bucketName string) {
	sys.Lock()
	defer sys.Unlock()

	delete(sys.bucketRulesMap, bucketName)

	targetIDSet := event.NewTargetIDSet()
	for targetID := range sys.bucketRemoteTargetRulesMap[bucketName] {
		targetIDSet[targetID] = struct{}{}
		delete(sys.bucketRemoteTargetRulesMap[bucketName], targetID)
	}
	sys.targetList.Remove(targetIDSet)

	delete(sys.bucketRemoteTargetRulesMap, bucketName)
}

// RemoveAllRemoteTargets - closes and removes all notification targets.
func (sys *Sys) RemoveAllRemoteTargets() {
	sys.Lock()
	defer sys.Unlock()

	for _, targetMap := range sys.bucketRemoteTargetRulesMap {
		targetIDSet := event.NewTargetIDSet()
		for k := range targetMap {
			targetIDSet[k] = struct{}{}
		}
		sys.targetList.Remove(targetIDSet)
	}
}

// Send - sends event data to all matching targets.
func (sys *Sys) Send(args EventArgs) {
	sys.RLock()
	targetIDSet := sys.bucketRulesMap[args.BucketName].Match(args.EventName, args.Object.Name)
	sys.RUnlock()

	if len(targetIDSet) == 0 {
		return
	}

	sys.targetList.Send(sys.toEvent(args, true), targetIDSet, sys.targetResCh)
}

type EventArgs struct {
	EventName    event.Name
	BucketName   string
	Object       types.ObjectInfo
	ReqParams    map[string]string
	RespElements map[string]string
	Host         string
	UserAgent    string
}

// ToEvent - converts to notification event.
func (sys *Sys) toEvent(args EventArgs, escape bool) event.Event {
	eventTime := types.UTCNow()
	uniqueID := fmt.Sprintf("%X", eventTime.UnixNano())

	respElements := map[string]string{
		"x-amz-request-id":           args.RespElements["requestId"],
		"x-openstor-origin-endpoint": sys.deps.OriginEndpoint(), // OpenStor specific custom elements.
	}
	// Add deployment as part of
	if sys.deps.DeploymentID() != "" {
		respElements["x-openstor-deployment-id"] = sys.deps.DeploymentID()
	}
	if args.RespElements["content-length"] != "" {
		respElements["content-length"] = args.RespElements["content-length"]
	}
	keyName := args.Object.Name
	if escape {
		keyName = url.QueryEscape(args.Object.Name)
	}
	newEvent := event.Event{
		EventVersion:      "2.0",
		EventSource:       "openstor:s3",
		AwsRegion:         args.ReqParams["region"],
		EventTime:         eventTime.Format(event.AMZTimeFormat),
		EventName:         args.EventName,
		UserIdentity:      event.Identity{PrincipalID: args.ReqParams["principalId"]},
		RequestParameters: args.ReqParams,
		ResponseElements:  respElements,
		S3: event.Metadata{
			SchemaVersion:   "1.0",
			ConfigurationID: "Config",
			Bucket: event.Bucket{
				Name:          args.BucketName,
				OwnerIdentity: event.Identity{PrincipalID: args.ReqParams["principalId"]},
				ARN:           policy.ResourceARNPrefix + args.BucketName,
			},
			Object: event.Object{
				Key:       keyName,
				VersionID: args.Object.VersionID,
				Sequencer: uniqueID,
			},
		},
		Source: event.Source{
			Host:      args.Host,
			UserAgent: args.UserAgent,
		},
	}

	if args.EventName != event.ObjectRemovedDelete && args.EventName != event.ObjectRemovedDeleteMarkerCreated {
		newEvent.S3.Object.ETag = args.Object.ETag
		newEvent.S3.Object.Size = args.Object.Size
		newEvent.S3.Object.ContentType = args.Object.ContentType
		newEvent.S3.Object.UserMetadata = args.Object.UserDefined
	}

	return newEvent
}

func (sys *Sys) SendEvent(args EventArgs) {
	args.Object = args.Object.Clone()
	args.Object.Size, _ = crypto.GetActualSize(args.Object)
	if _, ok := args.ReqParams[xhttp.OpenStorSourceReplicationRequest]; ok {
		return
	}
	crypto.RemoveSensitiveEntries(args.Object.UserDefined)
	crypto.RemoveInternalEntries(args.Object.UserDefined)
	for key := range args.Object.UserDefined {
		if strings.HasPrefix(strings.ToLower(key), types.ReservedMetadataPrefixLower) {
			delete(args.Object.UserDefined, key)
		}
	}
	if sys == nil {
		return
	}
	if sys.deps.PublishHTTPListen != nil {
		sys.deps.PublishHTTPListen(sys.toEvent(args, false))
	}
	sys.Send(args)
}
