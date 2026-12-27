package bucket

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/credentials"
	"github.com/openstor/openstor/internal/crypto"
	"github.com/openstor/openstor/internal/logger"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/openstor/openstor/pkg/auth"
	"github.com/openstor/openstor/pkg/bucket/bandwidth"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
	"github.com/openstor/openstor/pkg/bucket/replication"
	"github.com/openstor/openstor/pkg/madmin"
	"github.com/openstor/openstor/pkg/s3/checksum"
)

const (
	testSourceVersionHeader    = "X-OpenStor-Source-Version-Id"
	testSourceChecksumAlgo     = "X-OpenStor-Source-Checksum-Algorithm"
	testSourceChecksumType     = "X-OpenStor-Source-Checksum-Type"
	testSourceEventHoldHeader  = "X-OpenStor-Source-Event-Hold"
	testSourceUploadIdentity   = "X-OpenStor-Source-Upload-Identity"
	testSourceReplicationMark  = "X-OpenStor-Source-Replication-Request"
	testReplicationRetentionQ  = "replication-retention"
	testReplicationStatusValue = "REPLICA"
)

type replicationTestLock struct {
	mu   sync.RWMutex
	held sync.Mutex
}

func (l *replicationTestLock) GetLock(ctx context.Context, _ *storagelock.DynamicTimeout) (context.Context, error) {
	l.mu.Lock()
	return ctx, nil
}
func (l *replicationTestLock) Unlock() { l.mu.Unlock() }
func (l *replicationTestLock) GetRLock(ctx context.Context, _ *storagelock.DynamicTimeout) (context.Context, error) {
	l.mu.RLock()
	return ctx, nil
}
func (l *replicationTestLock) RUnlock() { l.mu.RUnlock() }

type replicationSourceObjectLayer struct {
	types.ObjectLayer
	mu            sync.Mutex
	objects       map[string]types.ObjectInfo
	data          map[string][]byte
	lock          *replicationTestLock
	lockTypes     []types.LockType
	readBlock     chan struct{}
	readStarted   chan struct{}
	readFailAfter int
	readCount     int
}

func newReplicationSourceObjectLayer() *replicationSourceObjectLayer {
	return &replicationSourceObjectLayer{
		objects: make(map[string]types.ObjectInfo),
		data:    make(map[string][]byte),
		lock:    &replicationTestLock{},
	}
}

func (o *replicationSourceObjectLayer) setObject(info types.ObjectInfo, data []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	key := info.Bucket + "/" + info.Name + "/" + info.VersionID
	info.UserDefined = types.CloneMSS(info.UserDefined)
	o.objects[key] = info
	o.data[key] = append([]byte(nil), data...)
}

func (o *replicationSourceObjectLayer) GetObjectInfo(_ context.Context, bucket, object string, opts types.ObjectOptions) (types.ObjectInfo, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for key, info := range o.objects {
		if info.Bucket == bucket && info.Name == object && (opts.VersionID == "" || opts.VersionID == info.VersionID) {
			_ = key
			return info.Clone(), nil
		}
	}
	return types.ObjectInfo{}, types.ObjectNotFound{Bucket: bucket, Object: object}
}

func (o *replicationSourceObjectLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *types.HTTPRangeSpec, _ http.Header, lockType types.LockType, opts types.ObjectOptions) (*types.GetObjectReader, error) {
	o.mu.Lock()
	o.lockTypes = append(o.lockTypes, lockType)
	var found types.ObjectInfo
	var payload []byte
	for key, info := range o.objects {
		if info.Bucket == bucket && info.Name == object && (opts.VersionID == "" || opts.VersionID == info.VersionID) {
			found = info.Clone()
			payload = append([]byte(nil), o.data[key]...)
			break
		}
	}
	o.mu.Unlock()
	if found.Name == "" {
		return nil, types.ObjectNotFound{Bucket: bucket, Object: object}
	}
	offset := int64(0)
	length := int64(len(payload))
	if rs != nil {
		var err error
		offset, length, err = rs.GetOffsetLength(length)
		if err != nil {
			return nil, err
		}
	}
	payload = payload[offset : offset+length]
	reader := io.Reader(bytes.NewReader(payload))
	if o.readStarted != nil {
		close(o.readStarted)
	}
	if o.readBlock != nil {
		reader = &blockingReader{ctx: ctx, reader: reader, release: o.readBlock}
	}
	if o.readFailAfter >= 0 && o.readFailAfter != 0 {
		reader = io.LimitReader(reader, int64(o.readFailAfter))
	}
	return &types.GetObjectReader{ObjInfo: found, PReader: reader, CleanUpFns: []func(){func() {}}}, nil
}

type blockingReader struct {
	ctx     context.Context
	reader  io.Reader
	release <-chan struct{}
}

func (r *blockingReader) Read(p []byte) (int, error) {
	select {
	case <-r.ctx.Done():
		return 0, r.ctx.Err()
	case <-r.release:
		return r.reader.Read(p)
	}
}

func (o *replicationSourceObjectLayer) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	return o.lock
}

type replicationCapturedRequest struct {
	Method string
	Path   string
	Query  url.Values
	Header http.Header
	Body   []byte
}

type replicationFakeTarget struct {
	mu       sync.Mutex
	requests []replicationCapturedRequest
	stored   map[string]http.Header
	objects  map[string][]byte
	uploads  map[string]map[string]any
	nextID   int
	failPart int
	block    chan struct{}
	started  chan struct{}
}

func newReplicationFakeTarget() *replicationFakeTarget {
	return &replicationFakeTarget{
		stored:  make(map[string]http.Header),
		objects: make(map[string][]byte),
		uploads: make(map[string]map[string]any),
	}
}

func decodeFakeChunked(data []byte) []byte {
	if !bytes.Contains(data[:minInt(len(data), 32)], []byte("chunk-signature=")) {
		return data
	}
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		lineEnd := bytes.Index(data, []byte("\r\n"))
		if lineEnd < 0 {
			return out
		}
		line := data[:lineEnd]
		data = data[lineEnd+2:]
		semi := bytes.IndexByte(line, ';')
		if semi >= 0 {
			line = line[:semi]
		}
		var size int
		if _, err := fmt.Sscanf(string(line), "%x", &size); err != nil {
			return out
		}
		if size == 0 {
			return out
		}
		if size > len(data) {
			return out
		}
		out = append(out, data[:size]...)
		data = data[size:]
		if bytes.HasPrefix(data, []byte("\r\n")) {
			data = data[2:]
		}
	}
	return out
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (f *replicationFakeTarget) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	body = decodeFakeChunked(body)
	q := r.URL.Query()
	cap := replicationCapturedRequest{
		Method: r.Method,
		Path:   r.URL.Path,
		Query:  q,
		Header: r.Header.Clone(),
		Body:   body,
	}
	f.mu.Lock()
	f.requests = append(f.requests, cap)
	stored := f.stored[r.URL.Path]
	uploadID := q.Get("uploadId")
	key := r.URL.Path
	f.mu.Unlock()

	if r.Method == http.MethodGet && r.URL.Path == "/" {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method == http.MethodHead {
		if stored == nil {
			writeFakeError(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		for k, values := range stored {
			for _, v := range values {
				w.Header().Add(k, v)
			}
		}
		if len(w.Header().Values("Content-Length")) == 0 {
			w.Header().Set("Content-Length", strconv.Itoa(len(f.objects[key])))
		}
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method == http.MethodPut && q.Get(testReplicationRetentionQ) != "" {
		writeFakeXML(w, http.StatusNoContent, "")
		return
	}
	if r.Method == http.MethodPut && r.Header.Get("X-Amz-Copy-Source") != "" {
		f.mu.Lock()
		headers := make(http.Header)
		if stored != nil {
			for k, values := range stored {
				headers[k] = append([]string(nil), values...)
			}
		}
		for k, values := range r.Header {
			lower := strings.ToLower(k)
			if strings.HasPrefix(lower, "x-amz-meta-") || lower == "x-amz-tagging" || (strings.HasPrefix(lower, "x-amz-object-lock-")) {
				headers[k] = append([]string(nil), values...)
			}
		}
		f.stored[key] = headers
		f.mu.Unlock()
		etag := strings.Trim(headers.Get("ETag"), `"`)
		writeFakeXML(w, http.StatusOK, fmt.Sprintf(`<CopyObjectResult><ETag>"%s"</ETag><LastModified>%s</LastModified></CopyObjectResult>`, etag, time.Now().UTC().Format(time.RFC3339)))
		return
	}
	if r.Method == http.MethodPost && q.Has("uploads") {
		f.mu.Lock()
		f.nextID++
		id := fmt.Sprintf("upload-%d", f.nextID)
		headers := r.Header.Clone()
		if version := q.Get("versionId"); version != "" {
			headers.Set("X-Amz-Version-Id", version)
		} else {
			headers.Set("X-Amz-Version-Id", fmt.Sprintf("00000000-0000-0000-0000-%012d", f.nextID))
		}
		f.uploads[id] = map[string]any{"headers": headers, "parts": map[int]http.Header{}}
		f.mu.Unlock()
		bucket, object := splitFakePath(r.URL.Path)
		writeFakeXML(w, http.StatusOK, fmt.Sprintf(`<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>%s</Bucket><Key>%s</Key><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, bucket, object, id))
		return
	}
	if r.Method == http.MethodPut && uploadID != "" {
		partNum, _ := strconv.Atoi(q.Get("partNumber"))
		f.mu.Lock()
		fail := f.failPart == partNum
		upload := f.uploads[uploadID]
		f.mu.Unlock()
		if fail {
			writeFakeError(w, http.StatusInternalServerError, "InternalError")
			return
		}
		sum := md5.Sum(body)
		etag := hex.EncodeToString(sum[:])
		digest := base64.StdEncoding.EncodeToString(sum[:])
		algorithm := "CRC64NVME"
		if upload != nil {
			if h, ok := upload["headers"].(http.Header); ok {
				if alg := h.Get(testSourceChecksumAlgo); alg != "" {
					algorithm = alg
				} else if alg := h.Get("X-Amz-Checksum-Algorithm"); alg != "" {
					algorithm = alg
				}
			}
		}
		headerName := "X-Amz-Checksum-" + strings.ToLower(algorithm)
		if algorithm == "CRC64NVME" {
			headerName = "X-Amz-Checksum-Crc64nvme"
		}
		w.Header().Set("ETag", `"`+etag+`"`)
		w.Header().Set(headerName, digest)
		writeFakeXML(w, http.StatusOK, "")
		if upload != nil {
			f.mu.Lock()
			if parts, ok := upload["parts"].(map[int]http.Header); ok {
				parts[partNum] = r.Header.Clone()
			}
			f.mu.Unlock()
		}
		if f.block != nil {
			if f.started != nil {
				select {
				case <-f.started:
				default:
					close(f.started)
				}
			}
			select {
			case <-f.block:
			case <-r.Context().Done():
				return
			}
		}
		return
	}
	if r.Method == http.MethodPost && uploadID != "" {
		f.mu.Lock()
		upload := f.uploads[uploadID]
		headers := make(http.Header)
		if upload != nil {
			if h, ok := upload["headers"].(http.Header); ok {
				headers = h.Clone()
			}
		}
		etag := strings.Trim(r.Header.Get(testSourceSourceETag()), `"`)
		if etag == "" {
			etag = strings.Trim(headers.Get("X-OpenStor-Source-Etag"), `"`)
		}
		if etag == "" {
			sum := md5.Sum(body)
			etag = hex.EncodeToString(sum[:])
		}
		headers.Set("ETag", `"`+etag+`"`)
		headers.Set("X-Amz-Replication-Status", testReplicationStatusValue)
		if version := headers.Get("X-Amz-Version-Id"); version != "" {
			headers.Set("X-Amz-Version-Id", version)
		}
		applyFakeReplicationMetadata(headers, r, int64(len(body)), -1)
		f.stored[key] = headers
		if upload != nil {
			var all bytes.Buffer
			for _, p := range []int{} {
				_ = p
			}
			all.WriteString(strconv.Itoa(len(f.requests)))
			f.objects[key] = all.Bytes()
		}
		f.mu.Unlock()
		writeFakeXML(w, http.StatusOK, fmt.Sprintf(`<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>b</Bucket><Key>k</Key><ETag>"%s"</ETag></CompleteMultipartUploadResult>`, etag))
		return
	}
	if r.Method == http.MethodDelete && uploadID != "" {
		f.mu.Lock()
		delete(f.uploads, uploadID)
		f.mu.Unlock()
		writeFakeXML(w, http.StatusNoContent, "")
		return
	}
	if r.Method == http.MethodPut {
		f.mu.Lock()
		headers := r.Header.Clone()
		if strings.EqualFold(strings.TrimSpace(headers.Get("Content-Encoding")), "aws-chunked") {
			headers.Del("Content-Encoding")
		}
		etag := strings.Trim(headers.Get("X-OpenStor-Source-Etag"), `"`)
		if etag == "" {
			sum := md5.Sum(body)
			etag = hex.EncodeToString(sum[:])
		}
		headers.Set("ETag", `"`+etag+`"`)
		headers.Set("X-Amz-Replication-Status", testReplicationStatusValue)
		if version := q.Get("versionId"); version != "" {
			headers.Set("X-Amz-Version-Id", version)
		}
		applyFakeReplicationMetadata(headers, r, int64(len(body)), int64(len(body)))
		f.stored[key] = headers
		f.objects[key] = body
		f.mu.Unlock()
		if f.block != nil {
			if f.started != nil {
				select {
				case <-f.started:
				default:
					close(f.started)
				}
			}
			select {
			case <-f.block:
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("ETag", `"`+etag+`"`)
		if version := q.Get("versionId"); version != "" {
			w.Header().Set("X-Amz-Version-Id", version)
		}
		writeFakeXML(w, http.StatusOK, "")
		return
	}
	writeFakeError(w, http.StatusNotImplemented, "NotImplemented")
}

func testSourceSourceETag() string { return "X-OpenStor-Source-Etag" }

func splitFakePath(path string) (string, string) {
	trimmed := strings.TrimPrefix(path, "/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) == 1 {
		return parts[0], ""
	}
	return parts[0], parts[1]
}

func writeFakeXML(w http.ResponseWriter, status int, body string) {
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	if body != "" {
		_, _ = io.WriteString(w, body)
	}
}

func writeFakeError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	if code != "" {
		_, _ = io.WriteString(w, `<Error><Code>`+code+`</Code><Message>`+code+`</Message></Error>`)
	}
}

func applyFakeReplicationMetadata(headers http.Header, req *http.Request, size int64, contentLength int64) {
	if req.Header.Get("X-OpenStor-Source-Etag") != "" {
		headers.Set("ETag", `"`+strings.Trim(req.Header.Get("X-OpenStor-Source-Etag"), `"`)+`"`)
	}
	if mtime := req.Header.Get("X-OpenStor-Source-Mtime"); mtime != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, mtime); err == nil {
			headers.Set("Last-Modified", parsed.UTC().Format(http.TimeFormat))
		}
	}
	if contentLength >= 0 {
		headers.Set("Content-Length", strconv.FormatInt(contentLength, 10))
	} else {
		headers.Set("Content-Length", strconv.FormatInt(size, 10))
	}
	if raw := req.Header.Get("X-OpenStor-Source-Event-Hold"); raw != "" {
		if state, err := objectlock.DecodeEventHoldState(raw); err == nil {
			headers.Set(xhttp.AmzObjectLockMode, string(state.Mode))
			headers.Set(objectlock.AmzObjectLockEventHold, string(state.State))
			if state.Duration.Days != nil {
				headers.Set(objectlock.AmzObjectLockEventHoldDurationDays, strconv.FormatUint(*state.Duration.Days, 10))
			}
			if state.Duration.Years != nil {
				headers.Set(objectlock.AmzObjectLockEventHoldDurationYears, strconv.FormatUint(*state.Duration.Years, 10))
			}
			if !state.HighWater.IsZero() {
				headers.Set(xhttp.AmzObjectLockRetainUntilDate, state.HighWater.UTC().Format(time.RFC3339))
			}
		}
	}
}

type replicationTestFixture struct {
	sys       *Sys
	source    *replicationSourceObjectLayer
	target    *replicationFakeTarget
	server    *httptest.Server
	bucket    string
	dest      string
	updated   []map[string]string
	updateMu  sync.Mutex
	lockTypes []types.LockType
}

func newReplicationTestFixture(t *testing.T, target *replicationFakeTarget) *replicationTestFixture {
	t.Helper()
	if target == nil {
		target = newReplicationFakeTarget()
	}
	server := httptest.NewServer(target)
	source := newReplicationSourceObjectLayer()
	f := &replicationTestFixture{source: source, target: target, server: server, bucket: "source-bucket", dest: "dest-bucket"}
	ctx := context.Background()
	monitor := bandwidth.NewMonitor(ctx, nil)
	t.Cleanup(monitor.Stop)
	sys, err := NewSys(ctx, Deps{
		ObjectLayer:      source,
		Context:          ctx,
		Logger:           logger.NewRuntime(),
		IsErasure:        true,
		BandwidthMonitor: monitor,
		OperationTimeout: storagelock.NewDynamicTimeout(5*time.Second, time.Second),
		UpdateReplicationMetadata: func(_ context.Context, _ types.ObjectLayer, b, object string, oi types.ObjectInfo, _ bool) error {
			f.updateMu.Lock()
			defer f.updateMu.Unlock()
			f.updated = append(f.updated, types.CloneMSS(oi.UserDefined))
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.sys = sys
	roleARN := "arn:minio:replication::acct:" + f.dest
	replicationXML := fmt.Sprintf(`<ReplicationConfiguration><Role>%s</Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Disabled</Status></DeleteReplication><Filter><Prefix></Prefix></Filter><Destination><Bucket>arn:aws:s3:::%s</Bucket></Destination></Rule></ReplicationConfiguration>`, roleARN, f.dest)
	meta := NewBucketMetadata(f.bucket)
	meta.ReplicationConfigXML = []byte(replicationXML)
	meta.ObjectLockConfigXML = EnabledBucketObjectLockConfig()
	meta.VersioningConfigXML = EnabledBucketVersioningConfig()
	if err := meta.parseAllConfigs(nil); err != nil {
		t.Fatal(err)
	}
	meta.bucketTargetConfig = &madmin.BucketTargets{Targets: []madmin.BucketTarget{{
		Arn: roleARN, Type: madmin.ReplicationService, SourceBucket: f.bucket, TargetBucket: f.dest,
		Endpoint: server.URL, Credentials: &auth.Credentials{AccessKey: "target", SecretKey: "targetsecret"},
	}}}
	sys.Metadata.Set(f.bucket, meta)
	client, err := openstorgo.New(server.URL, &openstorgo.Options{
		Creds:        credentials.NewStaticV4("target", "targetsecret", ""),
		Secure:       false,
		Region:       "us-east-1",
		BucketLookup: openstorgo.BucketLookupPath,
		MaxRetries:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	sys.Targets.arnRemotesMap[roleARN] = &TargetClient{Client: client, bucket: f.dest, config: meta.bucketTargetConfig.Targets[0]}
	t.Cleanup(func() {
		server.Close()
	})
	return f
}

func replicationTestEventHoldON(t *testing.T, mode objectlock.RetMode, days uint64, now time.Time) string {
	t.Helper()
	duration := objectlock.EventHoldDuration{Days: &days}
	state, err := objectlock.NewEventHoldState(mode, duration, time.Time{}, now)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := state.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func replicationTestEventHoldOFF(t *testing.T, mode objectlock.RetMode, days uint64, explicitMin, highWater, releasedAt time.Time) string {
	t.Helper()
	duration := objectlock.EventHoldDuration{Days: &days}
	state := objectlock.EventHoldState{
		Mode: mode, State: objectlock.EventHoldOff, Duration: duration,
		ExplicitMin: explicitMin, HighWater: highWater, ReleasedAt: releasedAt,
	}
	encoded, err := state.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func replicationTestSourceInfo(bucket, object string, data []byte, now time.Time) types.ObjectInfo {
	return types.ObjectInfo{
		Bucket: bucket, Name: object, Size: int64(len(data)), ETag: fmt.Sprintf("%x", md5.Sum(data)),
		ModTime: now, VersionID: "11111111-1111-1111-1111-111111111111", ContentType: "text/plain",
		UserDefined: map[string]string{"content-type": "text/plain", "x-amz-meta-key": "value"},
	}
}

func replicationTestRequests(f *replicationTestFixture) []replicationCapturedRequest {
	f.target.mu.Lock()
	defer f.target.mu.Unlock()
	return append([]replicationCapturedRequest(nil), f.target.requests...)
}

func replicationTestNoInternalHeaders(t *testing.T, requests []replicationCapturedRequest) {
	t.Helper()
	for _, req := range requests {
		for key := range req.Header {
			lower := strings.ToLower(key)
			if strings.HasPrefix(lower, "x-openstor-internal-") || strings.HasPrefix(lower, "x-minio-") {
				t.Fatalf("request %s %s emitted forbidden header %q", req.Method, req.Path, key)
			}
			if strings.HasPrefix(lower, "x-openstor-source-") {
				for _, v := range req.Header.Values(key) {
					if len(v) > 8*1024 {
						t.Fatalf("request %s %s header %s value too large: %d bytes", req.Method, req.Path, key, len(v))
					}
				}
			}
		}
	}
}

func TestReplicationModernSinglePutPreservesIdentityAndPreventsLoop(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	data := []byte("hello replication")
	info := replicationTestSourceInfo(f.bucket, "object.txt", data, now)
	eventState := replicationTestEventHoldON(t, objectlock.RetGovernance, 7, now)
	info.UserDefined[types.EventHoldMetadataKey] = eventState
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	identity := checksum.UploadIdentity{
		UploadID: "22222222-2222-2222-2222-222222222222", Bucket: f.bucket, Object: info.Name,
		VersionID: info.VersionID, Initiated: now, StorageClass: "STANDARD", Completed: true,
	}
	encodedIdentity, err := checksum.EncodeUploadIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	info.UserDefined[checksum.UploadIdentityMetadataKey] = encodedIdentity
	f.source.setObject(info, data)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	replicationTestNoInternalHeaders(t, requests)
	var put *replicationCapturedRequest
	for i := range requests {
		if requests[i].Method == http.MethodPut && requests[i].Header.Get("X-Amz-Copy-Source") == "" {
			put = &requests[i]
			break
		}
	}
	if put == nil {
		t.Fatalf("no destination PUT observed: %+v", requests)
	}
	if got := put.Header.Get("X-OpenStor-Source-ETag"); got != info.ETag {
		t.Fatalf("source etag header = %q, want %q", got, info.ETag)
	}
	if got := put.Header.Get(testSourceVersionHeader); got != info.VersionID {
		t.Fatalf("source version header = %q, want %q", got, info.VersionID)
	}
	if got := put.Header.Get(testSourceEventHoldHeader); got != eventState {
		t.Fatalf("source event hold header = %q, want %q", got, eventState)
	}
	if got := put.Header.Get(testSourceUploadIdentity); got != encodedIdentity {
		t.Fatalf("source upload identity header = %q, want %q", got, encodedIdentity)
	}
	if got := put.Header.Get("X-Amz-Replication-Status"); got != testReplicationStatusValue {
		t.Fatalf("replication status header = %q", got)
	}
	if got := put.Header.Get(testSourceReplicationMark); got != "true" {
		t.Fatalf("replication request marker = %q", got)
	}
	if got := put.Header.Get(xhttp.AmzServerSideEncryption); got != "" {
		t.Fatalf("unexpected encryption header without source SSE: %q", got)
	}
	if !bytes.Equal(put.Body, data) {
		t.Fatalf("destination body = %q, want %q", put.Body, data)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("source replication status was not completed: %+v", f.updated)
	}
	if f.updated[len(f.updated)-1][types.EventHoldMetadataKey] != eventState {
		t.Fatalf("source event hold state changed during replication")
	}

	// Replicating the same version again must observe the destination ETag and
	// terminate without issuing another write.
	before := len(replicationTestRequests(f))
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	after := replicationTestRequests(f)
	writes := 0
	for _, req := range after[before:] {
		if req.Method == http.MethodPut || req.Method == http.MethodPost {
			writes++
		}
	}
	if writes != 0 {
		t.Fatalf("second replication of identical object looped with %d writes: %+v", writes, after[before:])
	}
}

func TestReplicationModernMultipartChecksumStateOver8KiB(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	const parts = 128
	data := make([]byte, parts)
	for i := range data {
		data[i] = byte(i)
	}
	info := replicationTestSourceInfo(f.bucket, "large-part-state.bin", data, now)
	state := checksum.PartState{Algorithm: checksum.SHA256, Type: checksum.COMPOSITE}
	for i := 0; i < parts; i++ {
		sum := checksum.SHA256.New()
		sum.Write([]byte{byte(i)})
		state.Parts = append(state.Parts, checksum.PartChecksum{Number: i + 1, Size: 1, Digest: sum.Sum(nil)})
	}
	encodedState, err := checksum.EncodePartState(state)
	if err != nil {
		t.Fatal(err)
	}
	if len(encodedState) <= 8*1024 {
		t.Fatalf("test fixture part state is only %d bytes", len(encodedState))
	}
	info.UserDefined[checksum.PartStateMetadataKey] = encodedState
	info.UserDefined[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"SHA256","type":"COMPOSITE","digest":"` + func() string {
		d, err := checksum.SHA256.Composite(state.Parts)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}() + `"}`
	info.UserDefined[checksum.UploadIdentityMetadataKey] = func() string {
		encoded, err := checksum.EncodeUploadIdentity(checksum.UploadIdentity{
			UploadID: "33333333-3333-3333-3333-333333333333", Bucket: f.bucket, Object: info.Name,
			VersionID: info.VersionID, Initiated: now, Completed: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}()
	f.source.setObject(info, data)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	replicationTestNoInternalHeaders(t, requests)
	var initiate *replicationCapturedRequest
	partRequests := 0
	var complete *replicationCapturedRequest
	for i := range requests {
		req := &requests[i]
		if req.Method == http.MethodPost && req.Query.Has("uploads") {
			initiate = req
		}
		if req.Method == http.MethodPut && req.Query.Get("uploadId") != "" && req.Query.Get("partNumber") != "" {
			partRequests++
		}
		if req.Method == http.MethodPost && req.Query.Get("uploadId") != "" && !req.Query.Has("uploads") {
			complete = req
		}
	}
	if initiate == nil {
		t.Fatalf("multipart initiation missing; requests=%+v", requests)
	}
	if got := initiate.Header.Get(testSourceChecksumAlgo); got != "SHA256" {
		t.Fatalf("initiate checksum algorithm = %q, want SHA256", got)
	}
	if got := initiate.Header.Get(testSourceChecksumType); got != "COMPOSITE" {
		t.Fatalf("initiate checksum type = %q, want COMPOSITE", got)
	}
	if got := initiate.Header.Get(testSourceUploadIdentity); got != info.UserDefined[checksum.UploadIdentityMetadataKey] {
		t.Fatalf("initiate upload identity = %q", got)
	}
	if partRequests != parts {
		t.Fatalf("uploaded %d parts, want %d", partRequests, parts)
	}
	if complete == nil {
		t.Fatalf("multipart completion missing")
	}
	if !bytes.Contains(complete.Body, []byte("<CompleteMultipartUpload")) {
		t.Fatalf("completion body unexpected: %s", complete.Body)
	}
	// All part bodies must reconstruct the original logical bytes in order.
	var rebuilt []byte
	for _, req := range requests {
		if req.Method == http.MethodPut && req.Query.Get("uploadId") != "" && req.Query.Get("partNumber") != "" {
			rebuilt = append(rebuilt, req.Body...)
		}
	}
	if !bytes.Equal(rebuilt, data) {
		t.Fatalf("uploaded part bytes = %x, want %x", rebuilt, data)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("source was not completed after multipart replication: %+v", f.updated)
	}
}

func TestReplicationModernMultipartPartFailureStaysIncomplete(t *testing.T) {
	target := newReplicationFakeTarget()
	target.failPart = 2
	f := newReplicationTestFixture(t, target)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	info := replicationTestSourceInfo(f.bucket, "part-failure.bin", []byte("abcdefghij"), now)
	state := checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT}
	for i := 0; i < 2; i++ {
		sum := checksum.CRC64NVME.New()
		sum.Write([]byte{byte('a' + i)})
		state.Parts = append(state.Parts, checksum.PartChecksum{Number: i + 1, Size: 1, Digest: sum.Sum(nil)})
	}
	encodedState, _ := checksum.EncodePartState(state)
	info.UserDefined[checksum.PartStateMetadataKey] = encodedState
	info.UserDefined[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"` + func() string {
		d, _ := checksum.CRC64NVME.FullObject(state.Parts)
		return d
	}() + `"}`
	info.Size = 2
	f.source.setObject(info, []byte("ab"))

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	aborts := 0
	for _, req := range requests {
		if req.Method == http.MethodDelete && req.Query.Get("uploadId") != "" {
			aborts++
		}
	}
	if aborts == 0 {
		t.Fatalf("failed multipart replication did not abort destination upload: %+v", requests)
	}
	for _, metadata := range f.updated {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("failed part replication was marked COMPLETED: %+v", metadata)
		}
	}
}

func TestReplicationModernAbove5TiBWithoutChecksumUsesMultipartSparseEvidence(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	info := types.ObjectInfo{
		Bucket: f.bucket, Name: "sparse.bin", Size: 5*1024*1024*1024*1024 + 1,
		ETag: "sparse-etag", ModTime: now, VersionID: "44444444-4444-4444-4444-444444444444",
		UserDefined: map[string]string{
			"content-type": "application/octet-stream",
			types.ReservedMetadataPrefix + "actual-size": strconv.FormatInt(5*1024*1024*1024*1024+1, 10),
		},
	}
	f.source.setObject(info, nil)
	f.source.readFailAfter = -1 // return empty stream; initiation is the observable decision
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	initiated := false
	singlePut := false
	for _, req := range requests {
		if req.Method == http.MethodPost && req.Query.Has("uploads") {
			initiated = true
		}
		if req.Method == http.MethodPut && req.Query.Get("uploadId") == "" && req.Header.Get("X-Amz-Copy-Source") == "" {
			singlePut = true
		}
	}
	if !initiated || singlePut {
		t.Fatalf(">5 TiB object without legacy checksum did not use multipart path (initiated=%v singlePut=%v): %+v", initiated, singlePut, requests)
	}
	for _, metadata := range f.updated {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("failed sparse transfer was marked COMPLETED")
		}
	}
}

func TestReplicationModernSSES3ReplicatesAndSSECExcluded(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	data := []byte("secret data")
	info := replicationTestSourceInfo(f.bucket, "sse.txt", data, now)
	info.Size = crypto.EncryptedSize(types.ObjectInfo{Size: int64(len(data))})
	info.UserDefined[crypto.MetaSealedKeyS3] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	f.source.setObject(info, data)
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	requests := replicationTestRequests(f)
	foundSSE := false
	for _, req := range requests {
		if req.Method == http.MethodPut && req.Header.Get(xhttp.AmzServerSideEncryption) == xhttp.AmzEncryptionAES {
			foundSSE = true
		}
	}
	if !foundSSE {
		t.Fatalf("SSE-S3 source replication did not request destination encryption: %+v", requests)
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("SSE-S3 replication did not complete: %+v", f.updated)
	}

	ssecInfo := replicationTestSourceInfo(f.bucket, "ssec.txt", data, now)
	ssecInfo.UserDefined[crypto.MetaSealedKeySSEC] = base64.StdEncoding.EncodeToString(make([]byte, 64))
	f.source.setObject(ssecInfo, data)
	before := len(replicationTestRequests(f))
	f.updateMu.Lock()
	beforeUpdates := len(f.updated)
	f.updateMu.Unlock()
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: ssecInfo, OpType: replication.ObjectReplicationType}, f.source)
	if len(replicationTestRequests(f)) != before {
		t.Fatalf("SSE-C source was replicated despite explicit exclusion")
	}
	f.updateMu.Lock()
	updates := append([]map[string]string(nil), f.updated[beforeUpdates:]...)
	f.updateMu.Unlock()
	for _, metadata := range updates {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("SSE-C source replication was marked COMPLETED: %+v", metadata)
		}
	}
	if replicate, _ := f.sys.MustReplicater(context.Background(), f.bucket, ssecInfo.Name, ssecInfo.UserDefined, ""); replicate {
		t.Fatalf("MustReplicater allowed SSE-C object")
	}
}

func TestReplicationModernStableSnapshotShortLocksAndConcurrentChange(t *testing.T) {
	target := newReplicationFakeTarget()
	target.block = make(chan struct{})
	target.started = make(chan struct{})
	f := newReplicationTestFixture(t, target)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(target.block) }) }
	defer release()
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	info := replicationTestSourceInfo(f.bucket, "stable.txt", []byte("old-version-data"), now)
	f.source.setObject(info, []byte("old-version-data"))

	done := make(chan struct{})
	go func() {
		defer close(done)
		f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	}()
	select {
	case <-target.started:
	case <-time.After(5 * time.Second):
		t.Fatal("replication never reached destination")
	}
	// No source write lock may be held during the remote transfer.
	f.source.mu.Lock()
	lockTypes := append([]types.LockType(nil), f.source.lockTypes...)
	f.source.mu.Unlock()
	if len(lockTypes) == 0 {
		t.Fatal("source object was never read")
	}
	for _, lockType := range lockTypes {
		if lockType == types.WriteLock {
			t.Fatalf("replication held source WriteLock for remote transfer: %v", lockTypes)
		}
	}
	// A concurrent source change must be able to acquire the object lock and
	// commit a new version while replication is still blocked.
	lockCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	if _, err := f.source.lock.GetLock(lockCtx, storagelock.NewDynamicTimeout(time.Second, 100*time.Millisecond)); err != nil {
		cancel()
		release()
		<-done
		t.Fatalf("source write lock was held across remote transfer: %v", err)
	}
	f.source.lock.Unlock()
	cancel()
	f.source.setObject(types.ObjectInfo{
		Bucket: f.bucket, Name: info.Name, Size: 3, ETag: "new", ModTime: now.Add(time.Second),
		VersionID: "55555555-5555-5555-5555-555555555555", UserDefined: map[string]string{"content-type": "text/plain"},
	}, []byte("new"))
	release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("replication did not finish after releasing destination")
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("stable version replication did not complete: %+v", f.updated)
	}
}

func TestReplicationModernCancellationRetry(t *testing.T) {
	target := newReplicationFakeTarget()
	f := newReplicationTestFixture(t, target)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	f.source.readBlock = make(chan struct{})
	f.source.readStarted = make(chan struct{})
	data := []byte("cancel me")
	info := replicationTestSourceInfo(f.bucket, "cancel.txt", data, now)
	state := checksum.PartState{Algorithm: checksum.CRC64NVME, Type: checksum.FULL_OBJECT}
	sum := checksum.CRC64NVME.New()
	sum.Write(data[:1])
	state.Parts = []checksum.PartChecksum{{Number: 1, Size: 1, Digest: sum.Sum(nil)}}
	encodedState, _ := checksum.EncodePartState(state)
	info.UserDefined[checksum.PartStateMetadataKey] = encodedState
	info.UserDefined[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"` + func() string {
		d, _ := checksum.CRC64NVME.FullObject(state.Parts)
		return d
	}() + `"}`
	info.Size = 1
	f.source.setObject(info, data[:1])

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.sys.ReplicateObject(ctx, types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	}()
	select {
	case <-f.source.readStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("replication never started reading source")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("cancelled replication did not return")
	}
	for _, metadata := range f.updated {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("cancelled replication marked COMPLETED: %+v", metadata)
		}
	}
	f.source.readBlock = nil
	f.source.readStarted = nil
	// Retry with a fresh context must succeed and only mark completed after the
	// destination finishes.
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("retry did not complete: %+v", f.updated)
	}
}

func TestReplicationModernMetadataOnlyReleaseUsesDedicatedRetentionUpdate(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	data := []byte("released object")
	info := replicationTestSourceInfo(f.bucket, "release.txt", data, now)
	onState := replicationTestEventHoldON(t, objectlock.RetGovernance, 5, now)
	info.UserDefined[types.EventHoldMetadataKey] = onState
	info.UserDefined[xhttp.AmzBucketReplicationStatus] = replication.Pending.String()
	f.source.setObject(info, data)

	// Seed the fake destination with the same bytes/etag/version but the old
	// active event-hold headers. The source was released locally.
	destHeaders := make(http.Header)
	destHeaders.Set("ETag", `"`+info.ETag+`"`)
	destHeaders.Set("Content-Length", strconv.Itoa(len(data)))
	destHeaders.Set("Last-Modified", now.Format(http.TimeFormat))
	destHeaders.Set("X-Amz-Version-Id", info.VersionID)
	destHeaders.Set("X-Amz-Replication-Status", testReplicationStatusValue)
	destHeaders.Set(xhttp.AmzObjectLockMode, string(objectlock.RetGovernance))
	destHeaders.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOn))
	destHeaders.Set(objectlock.AmzObjectLockEventHoldDurationDays, "5")
	f.target.stored["/"+f.dest+"/"+info.Name] = destHeaders
	f.target.objects["/"+f.dest+"/"+info.Name] = data

	explicitMin := now.Add(24 * time.Hour)
	highWater := now.Add(6 * 24 * time.Hour)
	sourceReleasedAt := now.Add(72 * time.Hour)
	offState := replicationTestEventHoldOFF(t, objectlock.RetGovernance, 5, explicitMin, highWater, sourceReleasedAt)
	info.UserDefined[types.EventHoldMetadataKey] = offState
	info.UserDefined[xhttp.AmzObjectLockMode] = string(objectlock.RetGovernance)
	info.UserDefined[xhttp.AmzObjectLockRetainUntilDate] = sourceReleasedAt.Format(time.RFC3339)
	f.source.setObject(info, data)

	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.MetadataReplicationType}, f.source)
	requests := replicationTestRequests(f)
	replicationTestNoInternalHeaders(t, requests)
	var retentionReq *replicationCapturedRequest
	for i := range requests {
		req := &requests[i]
		if req.Method == http.MethodPut && req.Query.Has(testReplicationRetentionQ) {
			retentionReq = req
		}
	}
	if retentionReq == nil {
		t.Fatalf("release did not use dedicated replication-retention update: %+v", requests)
	}
	if retentionReq.Header.Get("X-Amz-Copy-Source") != "" {
		t.Fatalf("release used CopyObject inheritance: %+v", retentionReq)
	}
	if got := retentionReq.Header.Get(testSourceEventHoldHeader); got != offState {
		t.Fatalf("retention update source event hold = %q, want %q", got, offState)
	}
	if retentionReq.Header.Get(testSourceReplicationMark) != "true" {
		t.Fatalf("retention update missing authenticated replication marker")
	}
	if retentionReq.Header.Get(testSourceVersionHeader) != info.VersionID {
		t.Fatalf("retention update missing source version id")
	}
	if len(f.updated) == 0 || f.updated[len(f.updated)-1][xhttp.AmzBucketReplicationStatus] != replication.Completed.String() {
		t.Fatalf("metadata release replication did not complete: %+v", f.updated)
	}
}

func TestReplicationModernMetadataComparisonChecksumAndEventHold(t *testing.T) {
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	data := []byte("compare")
	source := replicationTestSourceInfo("src", "key", data, now)
	onState := replicationTestEventHoldON(t, objectlock.RetGovernance, 5, now)
	source.UserDefined[types.EventHoldMetadataKey] = onState
	sum := checksum.CRC64NVME.New()
	sum.Write(data)
	digest := base64.StdEncoding.EncodeToString(sum.Sum(nil))
	source.UserDefined[checksum.ChecksumMetadataKey] = `{"version":1,"algorithm":"CRC64NVME","type":"FULL_OBJECT","digest":"` + digest + `"}`
	destHeaders := make(http.Header)
	destHeaders.Set("X-Amz-Checksum-Algorithm", "CRC64NVME")
	destHeaders.Set("X-Amz-Checksum-Type", "FULL_OBJECT")
	destHeaders.Set("X-Amz-Checksum-Crc64nvme", digest)
	destHeaders.Set(xhttp.AmzObjectLockMode, string(objectlock.RetGovernance))
	destHeaders.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOn))
	destHeaders.Set(objectlock.AmzObjectLockEventHoldDurationDays, "5")
	dest := openstorgo.ObjectInfo{
		ETag: source.ETag, Size: source.Size, VersionID: source.VersionID, LastModified: now,
		ContentType: "text/plain", UserTags: map[string]string{},
		Metadata: map[string][]string{"X-Amz-Meta-Key": {"value"}},
		Headers:  destHeaders, ChecksumAlgorithm: "CRC64NVME", ChecksumCRC64NVME: digest,
		ChecksumMode: "FULL_OBJECT",
	}
	if action := getReplicationAction(source, dest); action != replicateNone {
		t.Fatalf("identical checksum/event-hold action = %v, want none", action)
	}
	dest.ChecksumCRC64NVME = "different"
	if action := getReplicationAction(source, dest); action != replicateAll {
		t.Fatalf("changed checksum action = %v, want full replication", action)
	}
	dest.ChecksumCRC64NVME = digest
	destHeaders.Set(objectlock.AmzObjectLockEventHold, string(objectlock.EventHoldOff))
	if action := getReplicationAction(source, dest); action != replicateMetadata {
		t.Fatalf("changed event-hold action = %v, want metadata replication", action)
	}
}

func TestReplicationModernInvalidLogicalMarkerFailsClosed(t *testing.T) {
	f := newReplicationTestFixture(t, nil)
	now := time.Date(2026, 12, 25, 1, 2, 3, 0, time.UTC)
	data := []byte("marker")
	info := replicationTestSourceInfo(f.bucket, "marker.bin", data, now)
	state := checksum.PartState{Algorithm: checksum.SHA256, Type: checksum.COMPOSITE}
	sum := checksum.SHA256.New()
	sum.Write(data)
	state.Parts = []checksum.PartChecksum{{Number: 1, Size: int64(len(data)), Digest: sum.Sum(nil)}}
	encodedState, _ := checksum.EncodePartState(state)
	info.UserDefined[checksum.PartStateMetadataKey] = encodedState
	info.UserDefined[checksum.LogicalPartStateMetadataKey] = "stale-marker"
	f.source.setObject(info, data)
	f.sys.ReplicateObject(context.Background(), types.ReplicateObjectInfo{ObjectInfo: info, OpType: replication.ObjectReplicationType}, f.source)
	if len(replicationTestRequests(f)) != 0 {
		t.Fatalf("invalid logical marker reached destination: %+v", replicationTestRequests(f))
	}
	for _, metadata := range f.updated {
		if metadata[xhttp.AmzBucketReplicationStatus] == replication.Completed.String() {
			t.Fatalf("invalid logical marker replication marked COMPLETED")
		}
	}
}
