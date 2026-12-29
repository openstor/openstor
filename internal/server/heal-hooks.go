/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"errors"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor/internal/s3api"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
)

func (rt *App) cmdBackgroundHealState() *xl.AllHealState {
	rt.healStateMu.RLock()
	defer rt.healStateMu.RUnlock()
	return rt.backgroundHealState
}

func (rt *App) cmdGetBackgroundHealStatus(ctx context.Context, o types.ObjectLayer) (admin.BgHealState, bool) {
	return xl.GetBackgroundHealStatus(ctx, rt.cmdBackgroundHealState(), o, rt.getLocalDisksToHeal)
}

func (rt *App) stopHealSequence(hpath string) ([]byte, s3api.APIErrorCode) {
	b, err := rt.allHealState.StopHealSequence(hpath)
	if err != nil {
		return b, rt.toAdminAPIErrCode(rt.ctx, err)
	}
	return b, s3api.ErrNone
}

func (rt *App) launchNewHealSequence(h *xl.HealSequence, objAPI types.ObjectLayer) ([]byte, s3api.APIErrorCode, string) {
	b, err, errMsg := rt.allHealState.LaunchNewHealSequence(h, objAPI)
	if err == nil {
		return b, s3api.ErrNone, errMsg
	}
	switch {
	case errors.Is(err, xl.ErrHealAlreadyRunning):
		return b, s3api.ErrHealAlreadyRunning, errMsg
	case errors.Is(err, xl.ErrHealOverlappingPaths):
		return b, s3api.ErrHealOverlappingPaths, errMsg
	default:
		return b, rt.toAdminAPIErrCode(rt.ctx, err), errMsg
	}
}

func (rt *App) popHealStatusJSON(hpath, clientToken string) ([]byte, s3api.APIErrorCode) {
	b, err := rt.allHealState.PopHealStatusJSON(hpath, clientToken)
	if err == nil {
		return b, s3api.ErrNone
	}
	if errors.Is(err, xl.ErrHealInvalidClientToken) {
		return b, s3api.ErrHealInvalidClientToken
	}
	return b, rt.toAdminAPIErrCode(rt.ctx, err)
}

func (rt *App) getAggregatedBackgroundHealState(ctx context.Context, o types.ObjectLayer) (admin.BgHealState, error) {
	bgHealStates, ok := rt.cmdGetBackgroundHealStatus(ctx, o)
	if !ok {
		return bgHealStates, types.ErrServerNotInitialized
	}
	if rt.isDistErasure {
		peersHealStates, nerrs := rt.notify.BackgroundHealStatus()
		var errCount int
		for _, nerr := range nerrs {
			if nerr.Err != nil {
				rt.logger.LogIf(ctx, nerr.Err)
				errCount++
			}
		}
		if errCount == len(nerrs) {
			return admin.BgHealState{}, errors.New("all remote servers failed to report heal status, cluster is unhealthy")
		}
		bgHealStates.Merge(peersHealStates...)
	}
	return bgHealStates, nil
}
