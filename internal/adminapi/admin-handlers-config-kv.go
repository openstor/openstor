/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/openstor/openstor/internal/s3api"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/config"
	"github.com/openstor/openstor/internal/config/identity/openid"
	"github.com/openstor/openstor/internal/config/storageclass"
	"github.com/openstor/openstor/internal/logger"
	"github.com/openstor/openstor/internal/storage/types"
	"github.com/openstor/openstor/pkg/madmin"
)

func (a *Handler) validateAdminReqConfigKV(ctx context.Context, w http.ResponseWriter, r *http.Request) (auth.Credentials, types.ObjectLayer) {
	// Get current object layer instance.
	objectAPI := a.proto.NewObjectLayerFn()
	if objectAPI == nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrServerNotInitialized), r.URL)
		return auth.Credentials{}, nil
	}

	// Validate request signature.
	cred, adminAPIErr := a.proto.CheckAdminRequestAuth(ctx, r, iampolicy.ConfigUpdateAdminAction, "")
	if adminAPIErr != s3api.ErrNone {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(adminAPIErr), r.URL)
		return cred, nil
	}

	return cred, objectAPI
}

// DelConfigKVHandler - DELETE /openstor/admin/v3/del-config-kv
func (a *Handler) DelConfigKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "DeleteConfigKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	cred, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	if r.ContentLength > s3api.MaxEConfigJSONSize || r.ContentLength == -1 {
		// More than maxConfigSize bytes were available
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigTooLarge), r.URL)
		return
	}

	password := cred.SecretKey
	kvBytes, err := madmin.DecryptData(password, io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.Logger.LogIf(ctx, err, logger.Application)
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}

	cfg, err := a.ConfigBackend.Read(ctx, objectAPI)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err = cfg.DelFrom(bytes.NewReader(kvBytes)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err = a.ConfigBackend.Save(ctx, objectAPI, cfg); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}
}

// SetConfigKVHandler - PUT /openstor/admin/v3/set-config-kv
func (a *Handler) SetConfigKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SetConfigKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	cred, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	if r.ContentLength > s3api.MaxEConfigJSONSize || r.ContentLength == -1 {
		// More than maxConfigSize bytes were available
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigTooLarge), r.URL)
		return
	}

	password := cred.SecretKey
	kvBytes, err := madmin.DecryptData(password, io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.Logger.LogIf(ctx, err, logger.Application)
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}

	cfg, err := a.ConfigBackend.Read(ctx, objectAPI)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	dynamic, err := cfg.ReadConfig(bytes.NewReader(kvBytes))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err = a.ConfigBackend.Validate(cfg, objectAPI.SetDriveCounts()); err != nil {
		a.proto.WriteCustomErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), err.Error(), r.URL)
		return
	}

	// Update the actual server config on disk.
	if err = a.ConfigBackend.Save(ctx, objectAPI, cfg); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Write to the config input KV to history.
	if err = a.ConfigBackend.SaveHistory(ctx, objectAPI, kvBytes); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Make sure to write backend is encrypted
	if a.ConfigBackend.Encrypted() {
		a.ConfigBackend.MarkEncrypted(a.proto.Context, objectAPI)
	}

	if dynamic {
		// Apply dynamic values.
		if err := a.ConfigBackend.ApplyDynamic(a.proto.Context, objectAPI, cfg); err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
		a.Peer.SignalService(ServiceReloadDynamic)
		// If all values were dynamic, tell the client.
		w.Header().Set(madmin.ConfigAppliedHeader, madmin.ConfigAppliedTrue)
	}
	a.proto.WriteSuccessResponseHeadersOnly(w)
}

// GetConfigKVHandler - GET /openstor/admin/v3/get-config-kv?key={key}
func (a *Handler) GetConfigKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "GetConfigKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	cred, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	cfg := a.ConfigBackend.Current()
	if a.proto.NewObjectLayerFn() == nil {
		var err error
		cfg, err = a.ConfigBackend.Valid(objectAPI)
		if err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
	}

	var buf = &bytes.Buffer{}
	cw := config.NewConfigWriteTo(cfg, a.proto.URLVar(r, "key"))
	if _, err := cw.WriteTo(buf); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	password := cred.SecretKey
	econfigData, err := madmin.EncryptData(password, buf.Bytes())
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, econfigData)
}

func (a *Handler) ClearConfigHistoryKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ClearConfigHistoryKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	_, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	restoreID := a.proto.URLVar(r, "restoreId")
	if restoreID == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}
	if restoreID == "all" {
		chEntries, err := a.ConfigBackend.ListHistory(ctx, objectAPI, false, -1)
		if err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
		for _, chEntry := range chEntries {
			if err = a.ConfigBackend.DeleteHistory(ctx, objectAPI, chEntry.RestoreID); err != nil {
				a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
				return
			}
		}
	} else {
		if err := a.ConfigBackend.DeleteHistory(ctx, objectAPI, restoreID); err != nil {
			a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
			return
		}
	}
}

// RestoreConfigHistoryKVHandler - restores a config with KV settings for the given KV id.
func (a *Handler) RestoreConfigHistoryKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "RestoreConfigHistoryKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	_, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	restoreID := a.proto.URLVar(r, "restoreId")
	if restoreID == "" {
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrInvalidRequest), r.URL)
		return
	}

	kvBytes, err := a.ConfigBackend.ReadHistory(ctx, objectAPI, restoreID)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	cfg, err := a.ConfigBackend.Read(ctx, objectAPI)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if _, err = cfg.ReadConfig(bytes.NewReader(kvBytes)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err = a.ConfigBackend.Validate(cfg, objectAPI.SetDriveCounts()); err != nil {
		a.proto.WriteCustomErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), err.Error(), r.URL)
		return
	}

	if err = a.ConfigBackend.Save(ctx, objectAPI, cfg); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.ConfigBackend.DeleteHistory(ctx, objectAPI, restoreID)
}

// ListConfigHistoryKVHandler - lists all the KV ids.
func (a *Handler) ListConfigHistoryKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "ListConfigHistoryKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	cred, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	count, err := strconv.Atoi(a.proto.URLVar(r, "count"))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	chEntries, err := a.ConfigBackend.ListHistory(ctx, objectAPI, true, count)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	data, err := json.Marshal(chEntries)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	password := cred.SecretKey
	econfigData, err := madmin.EncryptData(password, data)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, econfigData)
}

// HelpConfigKVHandler - GET /openstor/admin/v3/help-config-kv?subSys={subSys}&key={key}
func (a *Handler) HelpConfigKVHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "HelpConfigKV")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	_, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	subSys := a.proto.URLVar(r, "subSys")
	key := a.proto.URLVar(r, "key")

	_, envOnly := r.URL.Query()["env"]

	rd, err := a.ConfigBackend.Help(subSys, key, envOnly)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	json.NewEncoder(w).Encode(rd)
	w.(http.Flusher).Flush()
}

// SetConfigHandler - PUT /openstor/admin/v3/config
func (a *Handler) SetConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "SetConfig")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	cred, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	if r.ContentLength > s3api.MaxEConfigJSONSize || r.ContentLength == -1 {
		// More than maxConfigSize bytes were available
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigTooLarge), r.URL)
		return
	}

	password := cred.SecretKey
	kvBytes, err := madmin.DecryptData(password, io.LimitReader(r.Body, r.ContentLength))
	if err != nil {
		a.proto.Logger.LogIf(ctx, err, logger.Application)
		a.proto.WriteErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), r.URL)
		return
	}

	cfg := a.ConfigBackend.Default()
	if _, err = cfg.ReadConfig(bytes.NewReader(kvBytes)); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	if err = a.ConfigBackend.Validate(cfg, objectAPI.SetDriveCounts()); err != nil {
		a.proto.WriteCustomErrorResponseJSON(ctx, w, a.proto.APIErrorFor(s3api.ErrAdminConfigBadJSON), err.Error(), r.URL)
		return
	}

	// Update the actual server config on disk.
	if err = a.ConfigBackend.Save(ctx, objectAPI, cfg); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Write to the config input KV to history.
	if err = a.ConfigBackend.SaveHistory(ctx, objectAPI, kvBytes); err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	// Make sure to write backend is encrypted
	if a.ConfigBackend.Encrypted() {
		a.ConfigBackend.MarkEncrypted(a.proto.Context, objectAPI)
	}

	a.proto.WriteSuccessResponseHeadersOnly(w)
}

// GetConfigHandler - GET /openstor/admin/v3/config
// Get config.json of this openstor setup.
func (a *Handler) GetConfigHandler(w http.ResponseWriter, r *http.Request) {
	ctx := a.proto.NewContext(r, w, "GetConfig")

	defer a.proto.Logger.AuditLog(ctx, w, r, a.proto.MustGetClaimsFromToken(r))

	cred, objectAPI := a.validateAdminReqConfigKV(ctx, w, r)
	if objectAPI == nil {
		return
	}

	cfg, err := a.ConfigBackend.Read(ctx, objectAPI)
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	var s strings.Builder
	hkvs := config.HelpSubSysMap[""]
	var count int
	for _, hkv := range hkvs {
		count += len(cfg[hkv.Key])
	}
	for _, hkv := range hkvs {
		v := cfg[hkv.Key]
		for target, kv := range v {
			off := kv.Get(config.Enable) == config.EnableOff
			switch hkv.Key {
			case config.StorageClassSubSys:
				off = !storageclass.Enabled(kv)
			case config.IdentityOpenIDSubSys:
				off = !openid.Enabled(kv)
			}
			if off {
				s.WriteString(config.KvComment)
				s.WriteString(config.KvSpaceSeparator)
			}
			s.WriteString(hkv.Key)
			if target != config.Default {
				s.WriteString(config.SubSystemSeparator)
				s.WriteString(target)
			}
			s.WriteString(config.KvSpaceSeparator)
			s.WriteString(kv.String())
			count--
			if count > 0 {
				s.WriteString(config.KvNewline)
			}
		}
	}

	password := cred.SecretKey
	econfigData, err := madmin.EncryptData(password, []byte(s.String()))
	if err != nil {
		a.proto.WriteErrorResponseJSON(ctx, w, a.ToAdminAPIErr(ctx, err), r.URL)
		return
	}

	a.proto.WriteSuccessResponseJSON(w, econfigData)
}
