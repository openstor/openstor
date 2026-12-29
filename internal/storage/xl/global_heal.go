/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"errors"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/metacache"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/color"
	"github.com/openstor/openstor/pkg/console"
	"github.com/openstor/openstor/pkg/wildcard"
)

const (
	openstorConfigPrefix = "config"
	backendEncryptedFile = "backend-encrypted"
)

// healErasureSet lists and heals all objects in a specific erasure set
func (er *ErasureObjects) HealErasureSet(ctx context.Context, buckets []types.BucketInfo, tracker *types.HealingTracker) error {
	bgSeq := er.rt.mustGetHealSequence(ctx)
	if bgSeq == nil {
		return ctx.Err()
	}
	buckets = append(buckets, types.BucketInfo{
		Name: types.PathJoin(types.OpenStorMetaBucket, openstorConfigPrefix),
	})

	// Try to pro-actively heal backend-encrypted file.
	if _, err := er.HealObject(ctx, types.OpenStorMetaBucket, backendEncryptedFile, "", admin.HealOpts{}); err != nil {
		if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
			er.rt.logIf(ctx, err)
		}
	}

	// Heal all buckets with all objects
	for _, bucket := range buckets {
		if tracker.IsHealed(bucket.Name) {
			continue
		}
		var forwardTo string
		// If we resume to the same bucket, forward to last known item.
		if tracker.Bucket != "" {
			if tracker.Bucket == bucket.Name {
				forwardTo = tracker.Bucket
			} else {
				// Reset to where last bucket ended if resuming.
				tracker.Resume()
			}
		}
		tracker.Object = ""
		tracker.Bucket = bucket.Name
		// Heal current bucket
		if _, err := er.HealBucket(ctx, bucket.Name, admin.HealOpts{}); err != nil {
			if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
				er.rt.logIf(ctx, err)
			}
		}

		if er.rt.debug() {
			console.Debugf(color.Green("healDisk:")+" healing bucket %s content on erasure set %d\n", bucket.Name, tracker.SetIndex+1)
		}

		disks, _ := er.getOnlineDisksWithHealing()
		if len(disks) == 0 {
			return errors.New("healErasureSet: No non-healing disks found")
		}

		// Limit listing to 3 drives.
		if len(disks) > 3 {
			disks = disks[:3]
		}

		healEntry := func(entry metacache.Entry) {
			if entry.IsDir() {
				return
			}
			// We might land at .metacache, .trash, .multipart
			// no need to heal them skip, only when bucket
			// is '.openstor.sys'
			if bucket.Name == types.OpenStorMetaBucket {
				if wildcard.Match("buckets/*/.metacache/*", entry.Name) {
					return
				}
				if wildcard.Match("tmp/.trash/*", entry.Name) {
					return
				}
				if wildcard.Match("multipart/*", entry.Name) {
					return
				}
			}
			fivs, err := entry.FileInfoVersions(bucket.Name)
			if err != nil {
				er.rt.logIf(ctx, err)
				return
			}
			er.rt.WaitForLowHTTPReq(er.rt.healConfig().IOCount, er.rt.healConfig().Sleep)
			for _, version := range fivs.Versions {
				if _, err := er.HealObject(ctx, bucket.Name, version.Name, version.VersionID, admin.HealOpts{
					ScanMode: admin.HealNormalScan, Remove: healDeleteDangling}); err != nil {
					if !types.IsErrObjectNotFound(err) && !types.IsErrVersionNotFound(err) {
						// If not deleted, assume they failed.
						tracker.ObjectsFailed++
						tracker.BytesFailed += uint64(version.Size)
						er.rt.logIf(ctx, err)
					}
				} else {
					tracker.ObjectsHealed++
					tracker.BytesDone += uint64(version.Size)
				}
				bgSeq.LogHeal(admin.HealItemObject)
			}
			tracker.Object = entry.Name
			if time.Since(tracker.LastUpdate) > time.Minute {
				er.rt.logIf(ctx, er.rt.UpdateHealingTrackerFn(ctx, tracker))
			}
		}

		// How to resolve partial results.
		resolver := metacache.MetadataResolutionParams{
			DirQuorum: 1,
			ObjQuorum: 1,
			Bucket:    bucket.Name,
		}

		err := er.rt.ListPathRaw(ctx, ListPathRawOptions{
			Disks:          disks,
			Bucket:         bucket.Name,
			Recursive:      true,
			ForwardTo:      forwardTo,
			MinDisks:       1,
			ReportNotFound: false,
			Agreed:         healEntry,
			Partial: func(entries metacache.Entries, _ int, _ []error) {
				entry, ok := entries.Resolve(&resolver)
				if ok {
					healEntry(*entry)
				}
			},
			Finished: nil,
		})

		select {
		// If context is canceled don't mark as done...
		case <-ctx.Done():
			return ctx.Err()
		default:
			er.rt.logIf(ctx, err)
			tracker.BucketDone(bucket.Name)
			er.rt.logIf(ctx, er.rt.UpdateHealingTrackerFn(ctx, tracker))
		}
	}
	tracker.Object = ""
	tracker.Bucket = ""

	return nil
}
