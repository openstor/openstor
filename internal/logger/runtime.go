/*
 * MinIO Cloud Storage, (C) 2015, 2016, 2017, 2018 MinIO, Inc.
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
	"encoding/hex"
	"errors"
	"fmt"
	"go/build"
	"hash"
	"net/http"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/openstor/openstor-kits/highwayhash"
	"github.com/openstor/openstor-sdk/v8/pkg/set"
	"github.com/openstor/openstor/internal/logger/message/log"
)

// HighwayHash key for logging in anonymous mode.
const magicHighwayHash256Key = "\x4b\xe7\x34\xfa\x8e\x23\x8a\xcd\x26\x3e\x83\xe6\xbb\x96\x85\x52\x04\x0f\x93\x5d\xa3\x9f\x44\x14\x97\xe0\x9d\x13\x22\xde\x36\xa0"

// Runtime owns logging configuration, targets, deployment identity, and
// log-once state for one server runtime.
type Runtime struct {
	mu sync.RWMutex

	targets      []Target
	auditTargets []Target
	disable      bool
	quiet        bool
	json         bool
	anon         bool
	deploymentID string
	trimStrings  []string
	errorFmtFunc func(string, error, bool) string

	hashMu  sync.Mutex
	hasher  hash.Hash
	logOnce *logOnceType
}

// NewRuntime creates an initialized logging runtime.
func NewRuntime() *Runtime {
	hasher, _ := highwayhash.New([]byte(magicHighwayHash256Key))
	rt := &Runtime{
		hasher: hasher,
		errorFmtFunc: func(msg string, err error, _ bool) string {
			if msg != "" {
				return msg
			}
			if err != nil {
				return err.Error()
			}
			return ""
		},
	}
	rt.logOnce = newLogOnceType()
	return rt
}

// SetDisabled disables all logging when true.
func (r *Runtime) SetDisabled(disable bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.disable = disable
}

// Disabled reports whether logging is disabled.
func (r *Runtime) Disabled() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.disable
}

// EnableQuiet - turns quiet option on.
func (r *Runtime) EnableQuiet() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.quiet = true
}

// EnableJSON - outputs logs in json format.
func (r *Runtime) EnableJSON() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.json = true
	r.quiet = true
}

// EnableAnonymous - turns anonymous flag
// to avoid printing sensitive information.
func (r *Runtime) EnableAnonymous() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.anon = true
}

// IsJSON - returns true if json mode is enabled.
func (r *Runtime) IsJSON() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.json
}

// IsQuiet - returns true if quiet mode is enabled.
func (r *Runtime) IsQuiet() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.quiet
}

// RegisterError registers the specified rendering function. This latter
// will be called for a pretty rendering of fatal errors.
func (r *Runtime) RegisterError(f func(string, error, bool) string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errorFmtFunc = f
}

// SetDeploymentID sets the deployment ID included in log entries.
func (r *Runtime) SetDeploymentID(deploymentID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deploymentID = deploymentID
}

// Remove any duplicates and return unique entries.
func uniqueEntries(paths []string) []string {
	m := make(set.StringSet)
	for _, p := range paths {
		if !m.Contains(p) {
			m.Add(p)
		}
	}
	return m.ToSlice()
}

// Init sets the trimStrings to possible GOPATHs
// and GOROOT directories. Also append github.com/soulteary/openstor
// This is done to clean up the filename, when stack trace is
// displayed when an error happens.
func (r *Runtime) Init(goPath string, goRoot string) {
	var goPathList []string
	var goRootList []string
	var defaultgoPathList []string
	var defaultgoRootList []string
	pathSeparator := ":"
	if runtime.GOOS == "windows" {
		pathSeparator = ";"
	}

	goPathList = strings.Split(goPath, pathSeparator)
	goRootList = strings.Split(goRoot, pathSeparator)
	defaultgoPathList = strings.Split(build.Default.GOPATH, pathSeparator)
	defaultgoRootList = strings.Split(build.Default.GOROOT, pathSeparator)

	trimStrings := []string{filepath.Join(runtime.GOROOT(), "src") + string(filepath.Separator)}

	for _, goPathString := range goPathList {
		trimStrings = append(trimStrings, filepath.Join(goPathString, "src")+string(filepath.Separator))
	}
	for _, goRootString := range goRootList {
		trimStrings = append(trimStrings, filepath.Join(goRootString, "src")+string(filepath.Separator))
	}
	for _, defaultgoPathString := range defaultgoPathList {
		trimStrings = append(trimStrings, filepath.Join(defaultgoPathString, "src")+string(filepath.Separator))
	}
	for _, defaultgoRootString := range defaultgoRootList {
		trimStrings = append(trimStrings, filepath.Join(defaultgoRootString, "src")+string(filepath.Separator))
	}

	trimStrings = uniqueEntries(trimStrings)
	trimStrings = append(trimStrings, filepath.Join("github.com", "soulteary", "openstor")+string(filepath.Separator))

	hasher, _ := highwayhash.New([]byte(magicHighwayHash256Key))

	r.mu.Lock()
	r.trimStrings = trimStrings
	r.mu.Unlock()
	r.hashMu.Lock()
	r.hasher = hasher
	r.hashMu.Unlock()
}

func (r *Runtime) trimTrace(f string) string {
	r.mu.RLock()
	trimStrings := append([]string(nil), r.trimStrings...)
	r.mu.RUnlock()
	for _, trimString := range trimStrings {
		f = strings.TrimPrefix(filepath.ToSlash(f), filepath.ToSlash(trimString))
	}
	return filepath.FromSlash(f)
}

func (r *Runtime) getSource(level int) string {
	pc, file, lineNumber, ok := runtime.Caller(level)
	if ok {
		file = r.trimTrace(file)
		_, funcName := filepath.Split(runtime.FuncForPC(pc).Name())
		return fmt.Sprintf("%v:%v:%v()", file, lineNumber, funcName)
	}
	return ""
}

func isMatchingFunc(name string) bool {
	switch name {
	case "http.HandlerFunc.ServeHTTP", "cmd.serverMain", "cmd.StartGateway":
		return true
	default:
		return false
	}
}

// getTrace method - creates and returns stack trace
func (r *Runtime) getTrace(traceLevel int) []string {
	var trace []string
	pc, file, lineNumber, ok := runtime.Caller(traceLevel)

	for ok && file != "" {
		file = r.trimTrace(file)
		_, funcName := filepath.Split(runtime.FuncForPC(pc).Name())
		if !strings.HasPrefix(file, "<autogenerated>") &&
			!strings.HasPrefix(funcName, "runtime.") {
			trace = append(trace, fmt.Sprintf("%v:%v:%v()", file, lineNumber, funcName))
			if isMatchingFunc(funcName) {
				return trace
			}
		}
		traceLevel++
		pc, file, lineNumber, ok = runtime.Caller(traceLevel)
	}
	return trace
}

// hashString returns the highway hash of the passed string.
func (r *Runtime) hashString(input string) string {
	r.hashMu.Lock()
	defer r.hashMu.Unlock()
	r.hasher.Reset()
	r.hasher.Write([]byte(input))
	checksum := r.hasher.Sum(nil)
	return hex.EncodeToString(checksum)
}

// LogAlwaysIf prints a detailed error message during
// the execution of the server.
func (r *Runtime) LogAlwaysIf(ctx context.Context, err error, errKind ...interface{}) {
	if err == nil {
		return
	}
	r.logIf(ctx, err, errKind...)
}

// LogIf prints a detailed error message during
// the execution of the server, if it is not an
// ignored error.
func (r *Runtime) LogIf(ctx context.Context, err error, errKind ...interface{}) {
	if err == nil {
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	if err.Error() == http.ErrServerClosed.Error() || err.Error() == "disk not found" {
		return
	}
	r.logIf(ctx, err, errKind...)
}

// logIf prints a detailed error message during
// the execution of the server.
func (r *Runtime) logIf(ctx context.Context, err error, errKind ...interface{}) {
	if r.Disabled() {
		return
	}
	logKind := string(OpenStor)
	if len(errKind) > 0 {
		if ek, ok := errKind[0].(Kind); ok {
			logKind = string(ek)
		}
	}
	req := GetReqInfo(ctx)
	if req == nil {
		req = &ReqInfo{API: "SYSTEM"}
	}

	API := "SYSTEM"
	if req.API != "" {
		API = req.API
	}

	kv := req.GetTags()
	tags := make(map[string]interface{}, len(kv))
	for _, entry := range kv {
		tags[entry.Key] = entry.Val
	}

	trace := r.getTrace(3)

	message := fmt.Sprintf("%v (%T)", err, err)
	r.mu.RLock()
	deploymentID := r.deploymentID
	anon := r.anon
	r.mu.RUnlock()
	if req.DeploymentID == "" {
		req.DeploymentID = deploymentID
	}
	entry := log.Entry{
		DeploymentID: req.DeploymentID,
		Level:        ErrorLvl.String(),
		LogKind:      logKind,
		RemoteHost:   req.RemoteHost,
		Host:         req.Host,
		RequestID:    req.RequestID,
		UserAgent:    req.UserAgent,
		Time:         time.Now().UTC().Format(time.RFC3339Nano),
		API: &log.API{
			Name: API,
			Args: &log.Args{
				Bucket: req.BucketName,
				Object: req.ObjectName,
			},
		},
		Trace: &log.Trace{
			Message:   message,
			Source:    trace,
			Variables: tags,
		},
	}

	if anon {
		entry.API.Args.Bucket = r.hashString(entry.API.Args.Bucket)
		entry.API.Args.Object = r.hashString(entry.API.Args.Object)
		entry.RemoteHost = r.hashString(entry.RemoteHost)
		entry.Trace.Message = reflect.TypeOf(err).String()
		entry.Trace.Variables = make(map[string]interface{})
	}

	for _, t := range r.Targets() {
		t.Send(entry, entry.LogKind)
	}
}

// CriticalIf logs the provided error on the console. It fails the
// current go-routine by causing a `panic(ErrCritical)`.
func (r *Runtime) CriticalIf(ctx context.Context, err error, errKind ...interface{}) {
	if err != nil {
		r.LogIf(ctx, err, errKind...)
		panic(ErrCritical)
	}
}

// FatalIf is similar to Fatal() but it ignores passed nil error
func (r *Runtime) FatalIf(err error, msg string, data ...interface{}) {
	if err == nil {
		return
	}
	r.fatal(err, msg, data...)
}
