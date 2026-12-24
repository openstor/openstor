/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"context"
	"github.com/openstor/openstor/internal/storage/types"
	"time"

	"github.com/openstor/openstor/pkg/madmin"
)

type healSource struct {
	bucket    string
	object    string
	versionID string
	opts      *madmin.HealOpts
}

func healOptsValue(opts *madmin.HealOpts) madmin.HealOpts {
	if opts == nil {
		return madmin.HealOpts{}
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
