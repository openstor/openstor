/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package cmd

import (
	"context"
	"errors"

	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/internal/storage/xl"
	"github.com/openstor/openstor/pkg/madmin"
)

func cmdBackgroundHealState() *xl.AllHealState {
	globalHealStateLK.RLock()
	defer globalHealStateLK.RUnlock()
	return globalBackgroundHealState
}

func cmdGetBackgroundHealStatus(ctx context.Context, o types.ObjectLayer) (madmin.BgHealState, bool) {
	return xl.GetBackgroundHealStatus(ctx, cmdBackgroundHealState(), o, getLocalDisksToHeal)
}

func stopHealSequence(hpath string) ([]byte, APIError) {
	b, err := globalAllHealState.StopHealSequence(hpath)
	if err != nil {
		return b, toAdminAPIErr(GlobalContext, err)
	}
	return b, noError
}

func launchNewHealSequence(h *xl.HealSequence, objAPI types.ObjectLayer) ([]byte, APIError, string) {
	b, err, errMsg := globalAllHealState.LaunchNewHealSequence(h, objAPI)
	if err == nil {
		return b, noError, errMsg
	}
	switch {
	case errors.Is(err, xl.ErrHealAlreadyRunning):
		return b, errorCodes.ToAPIErr(ErrHealAlreadyRunning), errMsg
	case errors.Is(err, xl.ErrHealOverlappingPaths):
		return b, errorCodes.ToAPIErr(ErrHealOverlappingPaths), errMsg
	default:
		return b, toAdminAPIErr(GlobalContext, err), errMsg
	}
}

func popHealStatusJSON(hpath, clientToken string) ([]byte, APIErrorCode) {
	b, err := globalAllHealState.PopHealStatusJSON(hpath, clientToken)
	if err == nil {
		return b, ErrNone
	}
	if errors.Is(err, xl.ErrHealInvalidClientToken) {
		return b, ErrHealInvalidClientToken
	}
	return b, toAdminAPIErrCode(GlobalContext, err)
}
