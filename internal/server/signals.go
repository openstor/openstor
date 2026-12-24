/*
 * MinIO Cloud Storage, (C) 2015-2019 MinIO, Inc.
 * Licensed under the Apache License, Version 2.0.
 */

package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// serve installs signal handling and blocks until the runtime stops.
func (rt *App) serve(ctx context.Context) error {
	signal.Notify(rt.osSignalCh, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT)
	defer signal.Stop(rt.osSignalCh)
	for {
		select {
		case err := <-rt.httpServerErrorCh:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				_ = rt.Shutdown(context.Background())
				return err
			}
			return rt.Shutdown(context.Background())
		case osSignal := <-rt.osSignalCh:
			rt.logger.Info("Exiting on signal: %s", strings.ToUpper(osSignal.String()))
			return rt.Shutdown(context.Background())
		case sig := <-rt.serviceSignalCh:
			switch sig {
			case serviceRestart:
				rt.logger.Info("Restarting on service signal")
				if err := rt.Shutdown(context.Background()); err != nil {
					rt.logger.LogIf(context.Background(), err)
				}
				if err := restartProcess(); err != nil {
					rt.logger.LogIf(context.Background(), err)
					return err
				}
				return nil
			case serviceStop:
				rt.logger.Info("Stopping on service signal")
				return rt.Shutdown(context.Background())
			case serviceReloadDynamic:
				if err := rt.Reload(context.Background()); err != nil {
					rt.logger.LogIf(context.Background(), err)
				}
			}
		case <-ctx.Done():
			return rt.Shutdown(context.Background())
		}
	}
}
