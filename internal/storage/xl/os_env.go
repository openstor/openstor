/*
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 * Licensed under the Apache License, Version 2.0.
 */

package xl

import (
	"os"

	"github.com/openstor/openstor/pkg/env"
)

// IsDocker reports whether the process is running inside Docker.
func IsDocker() bool {
	if env.Get("OPENSTOR_CI_CD", "") == "" {
		_, err := os.Stat("/.dockerenv")
		if os.IsNotExist(err) {
			return false
		}
		return err == nil
	}
	return false
}

// IsKubernetes reports whether the process is running in Kubernetes.
func IsKubernetes() bool {
	if env.Get("OPENSTOR_CI_CD", "") == "" {
		return env.Get("KUBERNETES_SERVICE_HOST", "") != ""
	}
	return false
}
