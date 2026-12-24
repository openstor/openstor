/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"errors"
	"fmt"
)

type bootstrapResource struct {
	name    string
	cleanup func(context.Context) error
}

// runtimeBootstrap tracks successfully constructed resources so a partial
// startup failure can unwind them in reverse order.
type runtimeBootstrap struct {
	resources []bootstrapResource
	bound     bool
}

func (b *runtimeBootstrap) Add(name string, cleanup func(context.Context) error) {
	if cleanup == nil {
		return
	}
	b.resources = append(b.resources, bootstrapResource{name: name, cleanup: cleanup})
}

// BindHooks binds the control-plane hook shell exactly once.
func (b *runtimeBootstrap) BindHooks(fn func() error) error {
	if b.bound {
		return errors.New("runtime bootstrap: hooks already bound")
	}
	if err := fn(); err != nil {
		return err
	}
	b.bound = true
	return nil
}

// Rollback releases constructed resources in reverse construction order.
func (b *runtimeBootstrap) Rollback(ctx context.Context) error {
	var errs []error
	for i := len(b.resources) - 1; i >= 0; i-- {
		resource := b.resources[i]
		if err := resource.cleanup(ctx); err != nil {
			errs = append(errs, fmt.Errorf("%s cleanup: %w", resource.name, err))
		}
	}
	b.resources = nil
	b.bound = false
	return errors.Join(errs...)
}
