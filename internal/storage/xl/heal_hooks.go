/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"time"

	"github.com/openstor/openstor/internal/storage/types"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
)

type healSource struct {
	bucket    string
	object    string
	versionID string
	opts      *admin.HealOpts
}

func healOptsValue(opts *admin.HealOpts) admin.HealOpts {
	if opts == nil {
		return admin.HealOpts{}
	}
	return *opts
}

func (rt *Runtime) mustGetHealSequence(ctx context.Context) HealSequenceHooks {
	for {
		if seq, ok := rt.getHealSequence(types.BgHealingUUID); ok {
			return seq
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}
