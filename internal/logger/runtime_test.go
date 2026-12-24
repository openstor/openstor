/*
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

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type captureTarget struct {
	mu      sync.Mutex
	entries []interface{}
	kind    []string
}

func (t *captureTarget) String() string   { return "capture" }
func (t *captureTarget) Endpoint() string { return "" }
func (t *captureTarget) Validate() error  { return nil }
func (t *captureTarget) Send(entry interface{}, kind string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entries = append(t.entries, entry)
	t.kind = append(t.kind, kind)
	return nil
}
func (t *captureTarget) count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

func TestRuntimeIsolatesTargetsFlagsAndDeployment(t *testing.T) {
	r1 := NewRuntime()
	defer r1.StopLogOnce()
	r2 := NewRuntime()
	defer r2.StopLogOnce()

	t1 := &captureTarget{}
	t2 := &captureTarget{}
	if err := r1.AddTarget(t1); err != nil {
		t.Fatal(err)
	}
	if err := r2.AddTarget(t2); err != nil {
		t.Fatal(err)
	}
	r1.SetDeploymentID("dep-1")
	r1.EnableJSON()

	if !r1.IsJSON() || !r1.IsQuiet() {
		t.Fatal("r1 JSON mode should imply quiet mode")
	}
	if r2.IsJSON() || r2.IsQuiet() {
		t.Fatal("r2 flags changed with r1")
	}
	r1.LogIf(context.Background(), errors.New("boom"))
	r2.LogOnceIf(context.Background(), errors.New("other"), "id")
	r2.LogOnceIf(context.Background(), errors.New("other"), "id")

	if t1.count() != 1 || t2.count() != 1 {
		t.Fatalf("target isolation failed: r1=%d r2=%d", t1.count(), t2.count())
	}
	if t1.kind[0] != string(OpenStor) {
		t.Fatalf("log kind = %q, want %q", t1.kind[0], OpenStor)
	}
}

func TestRuntimeAuditTargetsAndAuditLog(t *testing.T) {
	r := NewRuntime()
	defer r.StopLogOnce()
	target := &captureTarget{}
	if err := r.AddAuditTarget(target); err != nil {
		t.Fatal(err)
	}
	if !r.HasAuditTargets() || len(r.AuditTargets()) != 1 {
		t.Fatal("audit target was not registered")
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.com/bucket/object?x=1", nil)
	req.Header.Set("X-Amz-Request-Id", "req-1")
	ctx := SetReqInfo(context.Background(), &ReqInfo{API: "GetObject", BucketName: "bucket", ObjectName: "object"})
	rec := httptest.NewRecorder()
	r.AuditLog(ctx, NewResponseWriter(rec), req, map[string]interface{}{"sub": "user"})

	if target.count() != 1 {
		t.Fatalf("got %d audit entries, want 1", target.count())
	}
}

func TestRuntimeLogOnceStopIdempotent(t *testing.T) {
	r := NewRuntime()
	r.StopLogOnce()
	r.StopLogOnce()

	target := &captureTarget{}
	if err := r.AddTarget(target); err != nil {
		t.Fatal(err)
	}
	err := errors.New("first")
	r.LogOnceIf(context.Background(), err, "id")
	r.LogOnceIf(context.Background(), err, "id")
	if target.count() != 1 {
		t.Fatalf("got %d entries, want 1", target.count())
	}
}

func TestRuntimeDisabledAndAnonymous(t *testing.T) {
	r := NewRuntime()
	defer r.StopLogOnce()
	target := &captureTarget{}
	if err := r.AddTarget(target); err != nil {
		t.Fatal(err)
	}
	r.SetDisabled(true)
	r.LogIf(context.Background(), errors.New("suppressed"))
	if target.count() != 0 {
		t.Fatal("disabled runtime logged an entry")
	}
	r.SetDisabled(false)
	r.EnableAnonymous()
	r.LogIf(context.Background(), errors.New("anonymous"))
	if target.count() != 1 {
		t.Fatal("anonymous runtime did not log an entry")
	}
}
