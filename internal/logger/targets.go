/*
 * MinIO Cloud Storage, (C) 2018 MinIO, Inc.
 * Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package logger

// Target is the entity that we will receive
// a single log entry and Send it to the log target
//
//	e.g. Send the log to a http server
type Target interface {
	String() string
	Endpoint() string
	Validate() error
	Send(entry interface{}, errKind string) error
}

// Targets returns the set of enabled loggers.
func (r *Runtime) Targets() []Target {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Target(nil), r.targets...)
}

// AuditTargets returns the list of enabled audit loggers.
func (r *Runtime) AuditTargets() []Target {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]Target(nil), r.auditTargets...)
}

// HasAuditTargets reports whether any audit logger target is enabled.
func (r *Runtime) HasAuditTargets() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.auditTargets) > 0
}

// AddAuditTarget adds a new audit logger target to the
// list of enabled loggers
func (r *Runtime) AddAuditTarget(t Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.auditTargets = append(r.auditTargets, t)
	return nil
}

// AddTarget adds a new logger target to the
// list of enabled loggers
func (r *Runtime) AddTarget(t Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targets = append(r.targets, t)
	return nil
}
