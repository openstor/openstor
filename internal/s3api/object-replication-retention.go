package s3api

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

// PutObjectReplicationRetentionHandler applies a dedicated authenticated
// replication retention update. Release final dates are computed from the
// destination's own clock, stored duration, explicit minimum and high-water
// state; source timestamps are never copied blindly.
func (api *Handler) PutObjectReplicationRetentionHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "PutObjectReplicationRetention")
	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	bucket := api.urlVar(r, "bucket")
	object, err := api.unescapePath(api.urlVar(r, "object"))
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	objectAPI := api.ObjectAPI()
	if objectAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}
	if authErr := api.enforceReplicationMutationIAM(ctx, r, bucket, object); authErr != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, authErr), r.URL)
		return
	}
	state, stateCode := api.parseReplicationSourceState(r)
	if stateCode != ErrNone {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(stateCode), r.URL)
		return
	}
	if !state.HasEventHold {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	if r.ContentLength > 0 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	retentionCfg, lockErr := api.Bucket.ObjectLock.Get(bucket)
	if lockErr != nil || !retentionCfg.LockEnabled {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidBucketObjectLockConfiguration), r.URL)
		return
	}
	opts, err := api.getOpts(ctx, r, bucket, object)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if state.SourceVersionID != "" {
		if opts.VersionID != "" && opts.VersionID != state.SourceVersionID {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
		opts.VersionID = state.SourceVersionID
	}

	const maxObjectLockPoolRetries = 8
	var lock types.ObjectNSLock
	for attempt := 0; ; attempt++ {
		lock, err = objectAPI.NewObjectNSLock(ctx, bucket, object, opts)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
		lockedCtx, lockErr := lock.GetLock(ctx, api.Config.OperationTimeout)
		if lockErr != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, lockErr), r.URL)
			return
		}
		revalidateErr := lock.Revalidate(lockedCtx)
		if revalidateErr == nil {
			ctx = lockedCtx
			break
		}
		lock.Unlock()
		if errors.Is(revalidateErr, types.ErrObjectLockPoolChanged) && attempt < maxObjectLockPoolRetries {
			continue
		}
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, revalidateErr), r.URL)
		return
	}
	defer lock.Unlock()
	opts.NoLock = true
	objInfo, err := objectAPI.GetObjectInfo(ctx, bucket, object, opts)
	if err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	if objInfo.DeleteMarker {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrMethodNotAllowed), r.URL)
		return
	}
	if state.HasUploadIdentity && (state.UploadIdentity.VersionID != objInfo.VersionID || state.UploadIdentity.NullVersion != (objInfo.VersionID == types.NullVersionID)) {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	existingState, existingPresent, stateErr := objectlock.GetEventHoldStateMeta(objInfo.UserDefined)
	if stateErr != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	now, err := objectlock.UTCNowNTP()
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
		return
	}
	now = now.UTC()
	incoming := state.EventHold
	existingFloor := time.Time{}
	existingMode := objectlock.RetMode("")
	if existingPresent {
		existingFloor = maxTimeValue(existingState.ExplicitMin, existingState.HighWater)
		existingMode = existingState.Mode
	}
	if fixed := objectlock.GetObjectRetentionMeta(objInfo.UserDefined); fixed.Mode.Valid() && !fixed.RetainUntilDate.IsZero() {
		fixedUntil := fixed.RetainUntilDate.Time.UTC()
		existingFloor = maxTimeValue(existingFloor, fixedUntil)
		if replicationRetentionModeRank(fixed.Mode) > replicationRetentionModeRank(existingMode) {
			existingMode = fixed.Mode
		}
	}
	var desired objectlock.EventHoldState
	switch incoming.State {
	case objectlock.EventHoldOff:
		if !existingPresent || existingState.State != objectlock.EventHoldOn {
			if !existingPresent || existingState.State != objectlock.EventHoldOff ||
				!eventHoldDurationsEqual(existingState.Duration, incoming.Duration) {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
				return
			}
			mode, modeOK := resolveReplicationRetentionMode(existingMode, incoming.Mode)
			if !modeOK {
				api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
				return
			}
			existingStateFloor := maxTimeValue(existingFloor, existingState.ExplicitMin, existingState.HighWater)
			explicitMin := existingState.ExplicitMin
			highWater := existingState.HighWater
			incomingFloor := incoming.ExplicitMin.UTC()
			if !incomingFloor.IsZero() && incomingFloor.After(existingStateFloor) {
				explicitMin = maxTimeValue(existingState.ExplicitMin, incomingFloor)
				highWater = maxTimeValue(existingState.HighWater, explicitMin)
			}
			if mode == existingState.Mode && explicitMin.Equal(existingState.ExplicitMin) && highWater.Equal(existingState.HighWater) {
				api.writeSuccessNoContent(w)
				return
			}
			desired = objectlock.EventHoldState{
				Mode: mode, State: objectlock.EventHoldOff, Duration: existingState.Duration.Copy(),
				ExplicitMin: explicitMin, HighWater: highWater, ReleasedAt: existingState.ReleasedAt,
			}
			break
		}
		days, daysErr := existingState.Duration.TotalDays()
		if daysErr != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
		desiredMode, modeOK := resolveReplicationRetentionMode(existingMode, incoming.Mode)
		if !modeOK {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
			return
		}
		explicitMin := maxTimeValue(existingFloor, existingState.ExplicitMin, incoming.ExplicitMin)
		final := maxTimeValue(explicitMin, existingState.HighWater, existingFloor, now.Add(time.Duration(days)*24*time.Hour))
		desired = objectlock.EventHoldState{
			Mode: desiredMode, State: objectlock.EventHoldOff, Duration: existingState.Duration.Copy(),
			ExplicitMin: explicitMin, HighWater: final, ReleasedAt: now,
		}
	case objectlock.EventHoldOn:
		if !incoming.Mode.Valid() {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
		days, daysErr := incoming.Duration.TotalDays()
		if daysErr != nil {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
			return
		}
		desiredMode, modeOK := resolveReplicationRetentionMode(existingMode, incoming.Mode)
		if !modeOK {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrObjectLocked), r.URL)
			return
		}
		explicitMin := maxTimeValue(incoming.ExplicitMin.UTC(), existingFloor)
		if existingPresent {
			explicitMin = maxTimeValue(explicitMin, existingState.ExplicitMin, existingState.HighWater)
		}
		highWater := maxTimeValue(now.Add(time.Duration(days)*24*time.Hour), explicitMin)
		desired = objectlock.EventHoldState{
			Mode: desiredMode, State: objectlock.EventHoldOn, Duration: incoming.Duration.Copy(),
			ExplicitMin: explicitMin, HighWater: highWater,
		}
	default:
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	if err := desired.Validate(); err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	encoded, err := desired.Encode()
	if err != nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrInvalidRequest), r.URL)
		return
	}
	metadataUpdate := map[string]string{
		strings.ToLower(xhttp.AmzObjectLockMode):            string(desired.Mode),
		strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): desired.HighWater.UTC().Format(iso8601TimeFormat),
		objectlock.EventHoldMetadataKey:                     encoded,
	}
	deleteKeys := make([]string, 0, 1)
	for existingKey := range objInfo.UserDefined {
		if strings.EqualFold(existingKey, objectlock.EventHoldMetadataKey) && existingKey != objectlock.EventHoldMetadataKey {
			deleteKeys = append(deleteKeys, existingKey)
		}
	}
	popts := types.ObjectOptions{
		VersionID:          objInfo.VersionID,
		UserDefined:        metadataUpdate,
		DeleteMetadataKeys: deleteKeys,
		NoLock:             true,
	}
	if opts.VersionID != "" {
		popts.VersionID = opts.VersionID
	}
	if _, err = objectAPI.PutObjectMetadata(ctx, bucket, object, popts); err != nil {
		api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
		return
	}
	api.writeSuccessNoContent(w)
}

func replicationRetentionModeRank(mode objectlock.RetMode) int {
	switch mode {
	case objectlock.RetGovernance:
		return 1
	case objectlock.RetCompliance:
		return 2
	default:
		return 0
	}
}

// resolveReplicationRetentionMode enforces destination mode-strength floors:
// existing COMPLIANCE cannot be downgraded, while authorized strengthening to
// COMPLIANCE (or establishing a mode on an unlocked object) remains allowed.
func resolveReplicationRetentionMode(existing, incoming objectlock.RetMode) (objectlock.RetMode, bool) {
	if !incoming.Valid() {
		return "", false
	}
	if existing == objectlock.RetCompliance && incoming != objectlock.RetCompliance {
		return "", false
	}
	if replicationRetentionModeRank(existing) > replicationRetentionModeRank(incoming) {
		return existing, true
	}
	return incoming, true
}

func eventHoldDurationsEqual(left, right objectlock.EventHoldDuration) bool {
	if (left.Days == nil) != (right.Days == nil) || (left.Years == nil) != (right.Years == nil) {
		return false
	}
	if left.Days != nil && *left.Days != *right.Days {
		return false
	}
	if left.Years != nil && *left.Years != *right.Years {
		return false
	}
	return true
}
