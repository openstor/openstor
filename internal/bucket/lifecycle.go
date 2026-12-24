/*
 * MinIO Cloud Storage, (C) 2019 MinIO, Inc.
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

package bucket

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/tags"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/hash"
	"github.com/openstor/openstor/pkg/madmin"
)

const (
	// Disabled means the lifecycle rule is inactive
	Disabled = "Disabled"
)

// LifecycleSys - Bucket lifecycle subsystem.
type LifecycleSys struct{ owner *Sys }

// Get - gets lifecycle config associated to a given bucket name.
func (sys *LifecycleSys) Get(bucketName string) (lc *lifecycle.Lifecycle, err error) {
	return sys.owner.Metadata.GetLifecycleConfig(bucketName)
}

type ExpiryTask struct {
	ObjInfo       types.ObjectInfo
	VersionExpiry bool
}

type ExpiryState struct {
	ExpiryCh chan ExpiryTask
	owner    *Sys
}

func (es *ExpiryState) QueueExpiryTask(oi types.ObjectInfo, rmVersion bool) {
	ctx := context.Background()
	if es.owner != nil {
		ctx = es.owner.deps.context()
	}
	if ctx.Err() != nil {
		return
	}
	select {
	case <-ctx.Done():
		return
	case es.ExpiryCh <- ExpiryTask{ObjInfo: oi, VersionExpiry: rmVersion}:
	default:
	}
}

func newExpiryState(owner *Sys) *ExpiryState {
	return &ExpiryState{
		ExpiryCh: make(chan ExpiryTask, 10000),
		owner:    owner,
	}
}

func (s *Sys) InitBackgroundExpiry(ctx context.Context, objectAPI types.ObjectLayer) {
	if s.Expiry == nil {
		s.Expiry = newExpiryState(s)
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case t := <-s.Expiry.ExpiryCh:
				if s.deps.ApplyExpiry != nil {
					s.deps.ApplyExpiry(ctx, objectAPI, t.ObjInfo, false, t.VersionExpiry)
				}
			}
		}
	}()
}

type TransitionState struct {
	// add future metrics here
	TransitionCh chan types.ObjectInfo
	owner        *Sys
}

func (t *TransitionState) QueueTransitionTask(oi types.ObjectInfo) {
	ctx := context.Background()
	if t.owner != nil {
		ctx = t.owner.deps.context()
	}
	if ctx.Err() != nil {
		return
	}
	select {
	case <-ctx.Done():
		return
	case t.TransitionCh <- oi:
	default:
	}
}

func newTransitionState(owner *Sys) *TransitionState {
	return &TransitionState{
		TransitionCh: make(chan types.ObjectInfo, 10000),
		owner:        owner,
	}
}

// addWorker creates a new worker to process tasks
func (t *TransitionState) addWorker(ctx context.Context, objectAPI types.ObjectLayer) {
	// Add a new worker.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case oi, ok := <-t.TransitionCh:
				if !ok {
					return
				}
				if err := t.owner.TransitionObject(ctx, objectAPI, oi); err != nil {
					t.owner.deps.logger().LogIf(ctx, err)
				}
			}
		}
	}()
}

func (s *Sys) InitBackgroundTransition(ctx context.Context, objectAPI types.ObjectLayer) {
	if s.Transition == nil {
		return
	}
	for i := 0; i < s.TransitionConcurrent; i++ {
		s.Transition.addWorker(ctx, objectAPI)
	}
}

func (s *Sys) ValidateLifecycleTransition(ctx context.Context, bucket string, lfc *lifecycle.Lifecycle) error {
	for _, rule := range lfc.Rules {
		for _, storageClass := range []string{rule.Transition.StorageClass, rule.NoncurrentVersionTransition.StorageClass} {
			if storageClass == "" {
				continue
			}
			sameTarget, destbucket, err := s.validateTransitionDestination(ctx, bucket, storageClass)
			if err != nil {
				return err
			}
			if !s.deps.IsErasure || !s.lifecycleTransitionSupported(s.deps.objectLayer()) {
				return types.NotImplemented{Message: "Lifecycle transition requires erasure storage"}
			}
			if sameTarget && destbucket == bucket {
				return fmt.Errorf("Transition destination cannot be the same as the source bucket")
			}
		}
	}
	return nil
}

// validateTransitionDestination returns error if transition destination bucket missing or not configured
// It also returns true if transition destination is same as this server.
func (s *Sys) validateTransitionDestination(ctx context.Context, bucket string, targetLabel string) (bool, string, error) {
	tgt := s.Targets.GetRemoteTargetWithLabel(ctx, bucket, targetLabel)
	if tgt == nil {
		return false, "", types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	arn, err := madmin.ParseARN(tgt.Arn)
	if err != nil {
		return false, "", types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	if arn.Type != madmin.ILMService {
		return false, "", types.BucketRemoteArnTypeInvalid{}
	}
	clnt := s.Targets.GetRemoteTargetClientForBucket(ctx, bucket, tgt.Arn)
	if clnt == nil {
		return false, "", types.BucketRemoteTargetNotFound{Bucket: bucket}
	}
	if found, _ := clnt.BucketExists(ctx, arn.Bucket); !found {
		return false, "", types.BucketRemoteDestinationNotFound{Bucket: arn.Bucket}
	}
	sameTarget, _ := s.deps.IsLocalHost(clnt.EndpointURL().Hostname(), clnt.EndpointURL().Port(), s.deps.LocalPort)
	return sameTarget, arn.Bucket, nil
}

// transitionSC returns storage class label for this bucket
func (s *Sys) TransitionSC(_ context.Context, bucket string) string {
	cfg, err := s.Metadata.GetLifecycleConfig(bucket)
	if err != nil {
		return ""
	}
	for _, rule := range cfg.Rules {
		if rule.Status == Disabled {
			continue
		}
		if rule.Transition.StorageClass != "" {
			return rule.Transition.StorageClass
		}
	}
	return ""
}

// set PutObjectOptions for PUT operation to transition data to target cluster
func PutTransitionOpts(objInfo types.ObjectInfo) (putOpts openstorgo.PutObjectOptions, err error) {
	meta := make(map[string]string)

	putOpts = openstorgo.PutObjectOptions{
		UserMetadata:    meta,
		ContentType:     objInfo.ContentType,
		ContentEncoding: objInfo.ContentEncoding,
		StorageClass:    objInfo.StorageClass,
		Internal: openstorgo.AdvancedPutOptions{
			SourceVersionID: objInfo.VersionID,
			SourceMTime:     objInfo.ModTime,
			SourceETag:      objInfo.ETag,
		},
	}
	for k, v := range objInfo.UserDefined {
		if strings.HasPrefix(strings.ToLower(k), "x-amz-meta-") && !strings.EqualFold(k, "x-amz-meta-"+types.TransitionIdentityMetadata) {
			putOpts.UserMetadata[k] = v
		}
	}
	if objInfo.TransitionedObject != nil {
		putOpts.Internal.SourceVersionID = objInfo.TransitionedObject.VersionID
		putOpts.UserMetadata[types.TransitionIdentityMetadata] = objInfo.TransitionedObject.Key
	}

	if objInfo.UserTags != "" {
		tag, _ := tags.ParseObjectTags(objInfo.UserTags)
		if tag != nil {
			putOpts.UserTags = tag.ToMap()
		}
	}

	lkMap := types.CaseInsensitiveMap(objInfo.UserDefined)
	if lang, ok := lkMap.Lookup(xhttp.ContentLanguage); ok {
		putOpts.ContentLanguage = lang
	}
	if disp, ok := lkMap.Lookup(xhttp.ContentDisposition); ok {
		putOpts.ContentDisposition = disp
	}
	if cc, ok := lkMap.Lookup(xhttp.CacheControl); ok {
		putOpts.CacheControl = cc
	}
	if mode, ok := lkMap.Lookup(xhttp.AmzObjectLockMode); ok {
		rmode := openstorgo.RetentionMode(mode)
		putOpts.Mode = rmode
	}
	if retainDateStr, ok := lkMap.Lookup(xhttp.AmzObjectLockRetainUntilDate); ok {
		rdate, err := time.Parse(time.RFC3339, retainDateStr)
		if err != nil {
			return putOpts, err
		}
		putOpts.RetainUntilDate = rdate
	}
	if lhold, ok := lkMap.Lookup(xhttp.AmzObjectLockLegalHold); ok {
		putOpts.LegalHold = openstorgo.LegalHoldStatus(lhold)
	}

	return putOpts, nil
}

// handle deletes of transitioned objects or object versions when one of the following is true:
// 1. temporarily restored copies of objects (restored with the PostRestoreObject API) expired.
// 2. life cycle expiry date is met on the object.
// 3. Object is removed through DELETE api call
func (s *Sys) DeleteTransitionedObject(ctx context.Context, objectAPI types.ObjectLayer, bucket, object string, lcOpts lifecycle.ObjectOpts, restoredObject, isDeleteTierOnly bool, expected ...types.ObjectInfo) error {
	if !isDeleteTierOnly {
		queued := types.ObjectInfo{Bucket: bucket, Name: object, VersionID: lcOpts.VersionID, ModTime: lcOpts.ModTime}
		var source *types.ObjectInfo
		if len(expected) != 0 {
			queued = expected[0]
			source = &expected[0]
		}
		if s.deps.ExecuteExpiry == nil {
			return types.ErrServerNotInitialized
		}
		_, err := s.deps.ExecuteExpiry(ctx, objectAPI, queued, restoredObject, lcOpts.VersionID != "" && (!lcOpts.IsLatest || lcOpts.DeleteMarker), source)
		return err
	}
	lk := objectAPI.NewNSLock(bucket, types.EncodeDirObject(object))
	ctx, err := lk.GetLock(ctx, s.deps.OperationTimeout)
	if err != nil {
		return err
	}
	defer lk.Unlock()
	oi, err := objectAPI.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{VersionID: lcOpts.VersionID, NoLock: true})
	if err != nil {
		return err
	}
	if len(expected) != 0 && !types.SameTransitionSource(oi, &expected[0]) || !lcOpts.ModTime.IsZero() && !lcOpts.ModTime.Equal(oi.ModTime) {
		return types.PreConditionFailed{}
	}
	if oi.TransitionStatus == "" {
		return nil
	}
	return s.CleanupTransitionBeforeDelete(ctx, oi, types.ObjectOptions{VersionID: oi.VersionID, NoLock: true, TransitionExpected: &oi})
}

// prepareTransition binds a fresh source version to one durable destination
// before any remote upload. Lock order is target registry, then source object.
func (s *Sys) PrepareTransition(ctx context.Context, objectAPI types.ObjectLayer, queued types.ObjectInfo) (types.ObjectInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	targetLock := LifecycleTargetLock(objectAPI, queued.Bucket)
	ctx, err := targetLock.GetLock(ctx, s.deps.OperationTimeout)
	if err != nil {
		return types.ObjectInfo{}, err
	}
	defer targetLock.Unlock()
	objectLock := objectAPI.NewNSLock(queued.Bucket, types.EncodeDirObject(queued.Name))
	ctx, err = objectLock.GetLock(ctx, s.deps.OperationTimeout)
	if err != nil {
		return types.ObjectInfo{}, err
	}
	defer objectLock.Unlock()
	return s.PrepareTransitionLocked(ctx, objectAPI, queued)
}

func (s *Sys) PrepareTransitionLocked(ctx context.Context, objectAPI types.ObjectLayer, queued types.ObjectInfo) (types.ObjectInfo, error) {
	oi, err := objectAPI.GetObjectInfo(ctx, queued.Bucket, queued.Name, types.ObjectOptions{VersionID: queued.VersionID, NoLock: true})
	if err != nil {
		return types.ObjectInfo{}, err
	}
	if oi.DeleteMarker || !oi.ModTime.Equal(queued.ModTime) || oi.ETag != queued.ETag || oi.Size != queued.Size {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if deleting, err := TransitionDeletionPending(oi); err != nil {
		return types.ObjectInfo{}, err
	} else if deleting {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if oi.TransitionStatus == lifecycle.TransitionComplete {
		return oi, nil
	}
	if oi.TransitionStatus == lifecycle.TransitionPending && oi.TransitionedObject != nil {
		return oi, nil
	}
	if oi.UserDefined[types.TransitionReferenceKey] != "" {
		return types.ObjectInfo{}, fmt.Errorf("corrupt persisted transition reference")
	}
	meta, err := s.loadBucketMetadata(ctx, objectAPI, oi.Bucket)
	if err != nil {
		return types.ObjectInfo{}, err
	}
	lc := meta.lifecycleConfig
	if lc == nil {
		return types.ObjectInfo{}, types.BucketLifecycleNotFound{Bucket: oi.Bucket}
	}
	selection := lc.Select(LifecycleObjectOpts(oi))
	if selection.Action != lifecycle.TransitionAction && selection.Action != lifecycle.TransitionVersionAction {
		return types.ObjectInfo{}, types.PreConditionFailed{}
	}
	if !s.lifecycleTransitionSupported(objectAPI) {
		return types.ObjectInfo{}, types.NotImplemented{Message: "Lifecycle transition requires native single-pool local erasure storage"}
	}
	arn := s.Targets.GetRemoteArnWithLabel(ctx, oi.Bucket, selection.StorageClass)
	if arn == nil || arn.Type != madmin.ILMService {
		return types.ObjectInfo{}, types.BucketRemoteTargetNotFound{Bucket: oi.Bucket}
	}
	ref := &types.TransitionedObject{ARN: arn.String(), Key: "openstor-tier/" + types.MustGetUUID(), StorageClass: selection.StorageClass}
	clnt, remoteBucket, err := s.transitionClient(ctx, oi.Bucket, ref)
	if err != nil {
		return types.ObjectInfo{}, err
	}
	versioning, err := clnt.GetBucketVersioning(ctx, remoteBucket)
	if err != nil {
		return types.ObjectInfo{}, err
	}
	if versioning.Status == "Enabled" {
		ref.VersionID = types.MustGetUUID()
	}
	if err = s.PinLifecycleTarget(ctx, objectAPI, oi.Bucket, oi, ref); err != nil {
		return types.ObjectInfo{}, err
	}
	if _, err = objectAPI.DeleteObject(ctx, oi.Bucket, oi.Name, types.ObjectOptions{
		VersionID: oi.VersionID, TransitionStatus: lifecycle.TransitionPending,
		TransitionedObject: ref, TransitionExpected: &oi, NoLock: true,
	}); err != nil {
		return types.ObjectInfo{}, err
	}
	return objectAPI.GetObjectInfo(ctx, oi.Bucket, oi.Name, types.ObjectOptions{VersionID: oi.VersionID, NoLock: true})
}

// transitionObject retains the source write lock until the remote upload and
// its exact destination version have committed. Retry uses the persisted key.
func (s *Sys) TransitionObject(ctx context.Context, objectAPI types.ObjectLayer, queued types.ObjectInfo) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	prepared, err := s.PrepareTransition(ctx, objectAPI, queued)
	if err != nil {
		return err
	}
	queued = prepared
	if prepared.TransitionStatus == lifecycle.TransitionPending && !s.lifecycleTransitionSupported(objectAPI) {
		return types.NotImplemented{Message: "Lifecycle transition requires native single-pool local erasure storage"}
	}
	objectLock := objectAPI.NewNSLock(queued.Bucket, types.EncodeDirObject(queued.Name))
	ctx, err = objectLock.GetLock(ctx, s.deps.OperationTimeout)
	if err != nil {
		return err
	}
	defer objectLock.Unlock()
	oi, err := objectAPI.GetObjectInfo(ctx, queued.Bucket, queued.Name, types.ObjectOptions{VersionID: queued.VersionID, NoLock: true})
	if err != nil {
		return err
	}
	if !types.SameTransitionSource(oi, &prepared) || oi.TransitionStatus != lifecycle.TransitionComplete &&
		(oi.TransitionStatus != lifecycle.TransitionPending || oi.TransitionedObject == nil ||
			prepared.TransitionedObject == nil || *oi.TransitionedObject != *prepared.TransitionedObject) {
		return types.PreConditionFailed{}
	}
	if deleting, err := TransitionDeletionPending(oi); err != nil {
		return err
	} else if deleting {
		return types.PreConditionFailed{}
	}
	if oi.TransitionStatus == lifecycle.TransitionComplete {
		if oi.RestoreOngoing {
			days, err := strconv.Atoi(oi.UserDefined[xhttp.AmzRestoreExpiryDays])
			if err != nil || days <= 0 {
				return fmt.Errorf("invalid persisted restore duration")
			}
			requested, err := time.Parse(http.TimeFormat, oi.UserDefined[xhttp.AmzRestoreRequestDate])
			if err != nil {
				return err
			}
			return s.RestoreTransitionedObjectLocked(ctx, oi.Bucket, oi.Name, objectAPI, oi,
				&RestoreObjectRequest{Days: days}, lifecycle.ExpectedExpiryTime(requested, days))
		}
		return nil
	}
	ref := *oi.TransitionedObject
	clnt, remoteBucket, err := s.transitionClient(ctx, oi.Bucket, &ref)
	if err != nil {
		return err
	}
	remote, statErr := clnt.StatObject(ctx, remoteBucket, ref.Key, openstorgo.StatObjectOptions{VersionID: ref.VersionID})
	if statErr != nil && isRemoteObjectMissing(statErr) && ref.VersionID != "" {
		// S3 implementations may allocate their own version ID. The unique key
		// and identity marker recover an upload whose acknowledgement was lost.
		remote, statErr = clnt.StatObject(ctx, remoteBucket, ref.Key, openstorgo.StatObjectOptions{})
	}
	if statErr != nil && !isRemoteObjectMissing(statErr) {
		return statErr
	}
	if statErr == nil {
		if remote.Size != oi.Size || !remoteTransitionIdentity(remote.Metadata, ref.Key) {
			return fmt.Errorf("remote transition identity does not match source")
		}
		ref.VersionID = remote.VersionID
	} else {
		gr, err := objectAPI.GetObjectNInfo(ctx, oi.Bucket, oi.Name, nil, http.Header{}, types.NoLock, types.ObjectOptions{VersionID: oi.VersionID, TransitionStatus: lifecycle.TransitionPending, NoLock: true})
		if err != nil {
			return err
		}
		putOpts, err := PutTransitionOpts(oi)
		if err != nil {
			gr.Close()
			return err
		}
		uploaded, putErr := clnt.PutObject(ctx, remoteBucket, ref.Key, gr, oi.Size, putOpts)
		gr.Close()
		if putErr != nil {
			return putErr
		}
		ref.VersionID = uploaded.VersionID
	}
	_, err = objectAPI.DeleteObject(ctx, oi.Bucket, oi.Name, types.ObjectOptions{
		VersionID: oi.VersionID, TransitionStatus: lifecycle.TransitionComplete,
		TransitionedObject: &ref, TransitionExpected: &oi, NoLock: true,
	})
	return err
}

func (s *Sys) GetTransitionedObjectReader(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, h http.Header, oi types.ObjectInfo, opts types.ObjectOptions) (gr *types.GetObjectReader, err error) {
	ref, err := s.transitionReference(ctx, bucket, object, oi)
	if err != nil {
		return nil, err
	}
	clnt, remoteBucket, err := s.transitionClient(ctx, oi.Bucket, ref)
	if err != nil {
		return nil, err
	}
	if s.deps.NewGetObjectReader == nil {
		return nil, types.ErrServerNotInitialized
	}
	fn, off, length, err := s.deps.NewGetObjectReader(rs, oi, opts)
	if err != nil {
		return nil, err
	}
	gopts := openstorgo.GetObjectOptions{VersionID: ref.VersionID}
	if off >= 0 && length > 0 {
		if err = gopts.SetRange(off, off+length-1); err != nil {
			return nil, err
		}
	}
	reader, err := clnt.GetObject(ctx, remoteBucket, ref.Key, gopts)
	if err != nil {
		return nil, err
	}
	return fn(reader, h, opts.CheckPrecondFn, func() { _ = reader.Close() })
}

var ErrRestoreSelectNotSupported = errors.New("restore request type SELECT is not supported")

// RestoreObjectRequest - xml to restore a transitioned object
type RestoreObjectRequest struct {
	XMLName     xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ RestoreRequest" json:"-"`
	Days        int      `xml:"Days,omitempty"`
	Tier        string   `xml:"Tier,-"`
	Description string   `xml:"Description,omitempty"`
}

// Maximum 2MiB size per restore object request.
const MaxRestoreObjectRequestSize = 2 << 20

// parseRestoreRequest parses RestoreObjectRequest from xml
func ParseRestoreRequest(reader io.Reader) (*RestoreObjectRequest, error) {
	// Consume the authenticated body through EOF before decoding it. XML
	// decoding alone can stop at the closing root before a signed hash reader
	// reports a digest mismatch or a transport reports a truncated body.
	data, err := io.ReadAll(io.LimitReader(reader, MaxRestoreObjectRequestSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxRestoreObjectRequestSize {
		return nil, fmt.Errorf("restore request exceeds its size limit")
	}
	decoder := xml.NewDecoder(strings.NewReader(string(data)))
	depth, roots := 0, 0
	seen := make(map[string]bool)
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch token := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
				if roots != 1 || token.Name.Local != "RestoreRequest" {
					return nil, fmt.Errorf("restore request must contain one RestoreRequest root")
				}
			}
			if depth == 1 {
				if token.Name.Local != "Days" && token.Name.Local != "Tier" && token.Name.Local != "Description" && token.Name.Local != "Type" {
					return nil, fmt.Errorf("unsupported restore field %s", token.Name.Local)
				}
				if seen[token.Name.Local] {
					return nil, fmt.Errorf("duplicate restore field %s", token.Name.Local)
				}
				seen[token.Name.Local] = true
			}
			depth++
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && strings.TrimSpace(string(token)) != "" {
				return nil, fmt.Errorf("data outside restore request")
			}
		case xml.Directive:
			return nil, fmt.Errorf("XML directives are not supported in restore requests")
		case xml.ProcInst:
			if roots != 0 || token.Target != "xml" {
				return nil, fmt.Errorf("unexpected processing instruction in restore request")
			}
		}
	}
	var envelope struct {
		Type string `xml:"Type"`
	}
	if err := xml.Unmarshal(data, &envelope); err != nil {
		return nil, err
	}
	if strings.TrimSpace(envelope.Type) != "" {
		if strings.EqualFold(strings.TrimSpace(envelope.Type), "select") {
			return nil, ErrRestoreSelectNotSupported
		}
		return nil, fmt.Errorf("unsupported restore request type %s", envelope.Type)
	}
	req := RestoreObjectRequest{}
	if err := xml.Unmarshal(data, &req); err != nil {
		return nil, err
	}
	return &req, nil
}

// validate a RestoreObjectRequest as per AWS S3 spec https://docs.aws.amazon.com/AmazonS3/latest/API/API_RestoreObject.html
func (r *RestoreObjectRequest) Validate(ctx context.Context, objAPI types.ObjectLayer) error {
	if r.Days <= 0 {
		return fmt.Errorf("restoration days should be at least 1")
	}
	return nil
}

// set ObjectOptions for PUT call to restore temporary copy of transitioned data
func (s *Sys) PutRestoreOpts(bucket string, _ string, rreq *RestoreObjectRequest, objInfo types.ObjectInfo) (putOpts types.ObjectOptions) {
	meta := make(map[string]string)
	sc := objInfo.StorageClass
	if sc == "" {
		sc = s.deps.DefaultStorageClass
	}
	meta[strings.ToLower(xhttp.AmzStorageClass)] = sc
	for k, v := range objInfo.UserDefined {
		meta[k] = v
	}
	meta["etag"] = objInfo.ETag
	if len(objInfo.UserTags) != 0 {
		meta[xhttp.AmzObjectTagging] = objInfo.UserTags
	}

	return types.ObjectOptions{
		Versioned:          s.Versioning.Enabled(bucket),
		VersionSuspended:   s.Versioning.Suspended(bucket),
		UserDefined:        meta,
		VersionID:          objInfo.VersionID,
		MTime:              objInfo.ModTime,
		Expires:            objInfo.Expires,
		TransitionStatus:   lifecycle.TransitionComplete,
		TransitionedObject: objInfo.TransitionedObject,
		TransitionExpected: &objInfo,
		TransitionRestore:  &objInfo,
		NoLock:             true,
	}
}

// parse x-amz-restore header from user metadata to get the status of ongoing request and expiry of restoration
// if any. This header value is of format: ongoing-request=true|false, expires=time

// restoreTransitionedObject is similar to PostObjectRestore from AWS GLACIER
// storage class. When PostObjectRestore API is called, a temporary copy of the object
// is restored locally to the bucket on source cluster until the restore expiry date.
// The copy that was transitioned continues to reside in the transitioned tier.
func (s *Sys) RestoreTransitionedObject(ctx context.Context, bucket, object string, objAPI types.ObjectLayer, objInfo types.ObjectInfo, rreq *RestoreObjectRequest, restoreExpiry time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	objectLock := objAPI.NewNSLock(bucket, types.EncodeDirObject(object))
	ctx, err := objectLock.GetLock(ctx, s.deps.OperationTimeout)
	if err != nil {
		return err
	}
	defer objectLock.Unlock()
	fresh, err := objAPI.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{VersionID: objInfo.VersionID, NoLock: true})
	if err != nil {
		return err
	}
	if !fresh.ModTime.Equal(objInfo.ModTime) || fresh.ETag != objInfo.ETag || fresh.TransitionStatus != lifecycle.TransitionComplete {
		return types.PreConditionFailed{}
	}
	objInfo = fresh
	if !objInfo.RestoreOngoing && !objInfo.RestoreExpires.IsZero() && time.Now().Before(objInfo.RestoreExpires) {
		return nil
	}
	return s.RestoreTransitionedObjectLocked(ctx, bucket, object, objAPI, objInfo, rreq, restoreExpiry)
}

func (s *Sys) RestoreTransitionedObjectLocked(ctx context.Context, bucket, object string, objAPI types.ObjectLayer, objInfo types.ObjectInfo, rreq *RestoreObjectRequest, restoreExpiry time.Time) error {
	if deleting, err := TransitionDeletionPending(objInfo); err != nil {
		return err
	} else if deleting {
		return types.PreConditionFailed{}
	}
	var rs *types.HTTPRangeSpec
	gr, err := s.GetTransitionedObjectReader(ctx, bucket, object, rs, http.Header{}, objInfo, types.ObjectOptions{
		VersionID: objInfo.VersionID, TransitionStatus: lifecycle.TransitionPending})
	if err != nil {
		return err
	}
	defer gr.Close()
	hashReader, err := hash.NewReader(gr, objInfo.Size, "", "", objInfo.Size)
	if err != nil {
		return err
	}
	pReader := types.NewPutObjReader(hashReader)
	opts := s.PutRestoreOpts(bucket, object, rreq, objInfo)
	opts.UserDefined[xhttp.AmzRestore] = fmt.Sprintf("ongoing-request=%t, expiry-date=%s", false, restoreExpiry.Format(http.TimeFormat))
	restored, err := objAPI.PutObject(ctx, bucket, object, pReader, opts)
	if err != nil {
		return err
	}
	if s.deps.EmitRestoreEvent != nil {
		s.deps.EmitRestoreEvent(ctx, bucket, restored)
	}
	return nil
}

// A request snapshot is optional: scanner recovery can complete a durable
// restore after the original HTTP request and process have gone away.
type restoreEventContextKey struct{}

// WithRestoreEvent stores the caller-owned restore event snapshot in ctx.
func WithRestoreEvent(ctx context.Context, event interface{}) context.Context {
	return context.WithValue(ctx, restoreEventContextKey{}, event)
}

// RestoreEventFromContext returns the stored restore event snapshot.
func RestoreEventFromContext(ctx context.Context) (interface{}, bool) {
	v, ok := ctx.Value(restoreEventContextKey{}).(interface{})
	return v, ok
}

var ErrTransitionRestoreInProgress = fmt.Errorf("transition restore already in progress")

// Reserve the exact source version atomically. The durable request date and
// duration let the scanner resume unfinished work after a process restart.
func (s *Sys) BeginTransitionRestore(ctx context.Context, objAPI types.ObjectLayer, bucket, object string, expected types.ObjectInfo, days int) (types.ObjectInfo, bool, error) {
	lk := objAPI.NewNSLock(bucket, types.EncodeDirObject(object))
	ctx, err := lk.GetLock(ctx, s.deps.OperationTimeout)
	if err != nil {
		return types.ObjectInfo{}, false, err
	}
	defer lk.Unlock()
	oi, err := objAPI.GetObjectInfo(ctx, bucket, object, types.ObjectOptions{VersionID: expected.VersionID, NoLock: true})
	if err != nil {
		return types.ObjectInfo{}, false, err
	}
	if days <= 0 || oi.TransitionStatus != lifecycle.TransitionComplete || !oi.ModTime.Equal(expected.ModTime) || oi.ETag != expected.ETag {
		return types.ObjectInfo{}, false, types.PreConditionFailed{}
	}
	if deleting, err := TransitionDeletionPending(oi); err != nil {
		return types.ObjectInfo{}, false, err
	} else if deleting {
		return types.ObjectInfo{}, false, types.PreConditionFailed{}
	}
	if oi.RestoreOngoing {
		return types.ObjectInfo{}, false, ErrTransitionRestoreInProgress
	}
	alreadyRestored := !oi.RestoreExpires.IsZero() && time.Now().Before(oi.RestoreExpires)
	meta := types.CloneMSS(oi.UserDefined)
	now := time.Now().UTC()
	meta[xhttp.AmzRestoreExpiryDays] = strconv.Itoa(days)
	meta[xhttp.AmzRestoreRequestDate] = now.Format(http.TimeFormat)
	if alreadyRestored {
		meta[xhttp.AmzRestore] = fmt.Sprintf("ongoing-request=false, expiry-date=%s", lifecycle.ExpectedExpiryTime(now, days).Format(http.TimeFormat))
	} else {
		meta[xhttp.AmzRestore] = "ongoing-request=true"
	}
	oi, err = objAPI.PutObjectMetadata(ctx, bucket, object, types.ObjectOptions{
		VersionID: oi.VersionID, MTime: oi.ModTime, UserDefined: meta,
		NoLock: true, TransitionExpected: &oi,
	})
	return oi, alreadyRestored, err
}
