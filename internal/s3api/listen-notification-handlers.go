/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package s3api

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/openstor/openstor/internal/storage/types"
	policy "github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/openstor/openstor/pkg/event"
)

func (api *Handler) ListenNotificationHandler(w http.ResponseWriter, r *http.Request) {
	ctx := api.newContext(r, w, "ListenNotification")

	defer api.Logger.AuditLog(ctx, w, r, api.mustGetClaimsFromToken(r))

	// Validate if bucket exists.
	objAPI := api.ObjectAPI()
	if objAPI == nil {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrServerNotInitialized), r.URL)
		return
	}

	if !objAPI.IsNotificationSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	if !objAPI.IsListenSupported() {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrNotImplemented), r.URL)
		return
	}

	bucketName := api.urlVar(r, "bucket")

	if bucketName == "" {
		if s3Error := api.checkRequestAuthType(ctx, r, policy.ListenNotificationAction, bucketName, ""); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	} else {
		if s3Error := api.checkRequestAuthType(ctx, r, policy.ListenBucketNotificationAction, bucketName, ""); s3Error != ErrNone {
			api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(s3Error), r.URL)
			return
		}
	}

	values := r.URL.Query()

	var prefix string
	if len(values[api.Config.REST.ListenPrefixKey]) > 1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrFilterNamePrefix), r.URL)
		return
	}

	if len(values[api.Config.REST.ListenPrefixKey]) == 1 {
		if err := event.ValidateFilterRuleValue(values[api.Config.REST.ListenPrefixKey][0]); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		prefix = values[api.Config.REST.ListenPrefixKey][0]
	}

	var suffix string
	if len(values[api.Config.REST.ListenSuffixKey]) > 1 {
		api.writeErrorResponse(ctx, w, api.errorCodes().ToAPIErr(ErrFilterNameSuffix), r.URL)
		return
	}

	if len(values[api.Config.REST.ListenSuffixKey]) == 1 {
		if err := event.ValidateFilterRuleValue(values[api.Config.REST.ListenSuffixKey][0]); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		suffix = values[api.Config.REST.ListenSuffixKey][0]
	}

	pattern := event.NewPattern(prefix, suffix)

	var eventNames []event.Name
	for _, s := range values[api.Config.REST.ListenEventsKey] {
		eventName, err := event.ParseName(s)
		if err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}

		eventNames = append(eventNames, eventName)
	}

	if bucketName != "" {
		if _, err := objAPI.GetBucketInfo(ctx, bucketName); err != nil {
			api.writeErrorResponse(ctx, w, api.toAPIError(ctx, err), r.URL)
			return
		}
	}

	rulesMap := event.NewRulesMap(eventNames, pattern, event.TargetID{ID: types.MustGetUUID()})

	api.setEventStreamHeaders(w)

	// Listen Publisher and peer-listen-client uses nonblocking send and hence does not wait for slow receivers.
	// Use buffered channel to take care of burst sends or slow w.Write()
	listenCh := make(chan interface{}, 4000)

	api.HTTPListen.Subscribe(listenCh, ctx.Done(), func(evI interface{}) bool {
		ev, ok := evI.(event.Event)
		if !ok {
			return false
		}
		if ev.S3.Bucket.Name != "" && bucketName != "" {
			if ev.S3.Bucket.Name != bucketName {
				return false
			}
		}
		return rulesMap.MatchSimple(ev.EventName, ev.S3.Object.Key)
	})

	if bucketName != "" {
		values.Set(api.Config.REST.ListenBucketKey, bucketName)
	}
	if api.Config.REST.SubscribePeerListen != nil {
		api.Config.REST.SubscribePeerListen(values, listenCh, ctx.Done())
	}

	keepAliveTicker := time.NewTicker(500 * time.Millisecond)
	defer keepAliveTicker.Stop()

	enc := json.NewEncoder(w)
	for {
		select {
		case evI := <-listenCh:
			ev, ok := evI.(event.Event)
			if ok {
				if err := enc.Encode(struct{ Records []event.Event }{[]event.Event{ev}}); err != nil {
					return
				}
			} else {
				if _, err := w.Write([]byte(" ")); err != nil {
					return
				}
			}
			w.(http.Flusher).Flush()
		case <-keepAliveTicker.C:
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		case <-ctx.Done():
			return
		}
	}
}
