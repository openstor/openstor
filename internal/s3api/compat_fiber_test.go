package s3api

import (
	"io"
	"log"
	"net"
	"net/http"
	"regexp"

	"github.com/gofiber/fiber/v3"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	"github.com/valyala/fasthttp"
)

type objectAPIHandlers = Handler
type routeRule = RouteRule

func registerBucketLevelFuncFiber(objectRules, bucketRules *[]routeRule, api *Handler, apiFunctions ...string) {
	for _, apiFunction := range apiFunctions {
		switch apiFunction {
		case "PostPolicy":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodPost}, "postpolicybucket", true, api.PostPolicyBucketHandler, nil,
				map[string]*regexp.Regexp{xhttp.ContentType: fiberMultipartFormRegex}))
		case "HeadObject":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodHead}, "headobject", false, api.HeadObjectHandler, nil, nil))
		case "GetObject":
			*objectRules = append(*objectRules, s3RouteStream([]string{http.MethodGet}, "getobject", true, api.GetObjectHandler, nil, nil))
		case "PutObject":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodPut}, "putobject", true, api.PutObjectHandler, nil, nil))
		case "DeleteObject":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodDelete}, "deleteobject", false, api.DeleteObjectHandler, nil, nil))
		case "CopyObject":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodPut}, "copyobject", false, api.CopyObjectHandler, nil,
				map[string]*regexp.Regexp{xhttp.AmzCopySource: fiberAmzCopySourceRegex}))
		case "PutBucketPolicy":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodPut}, "putbucketpolicy", false, api.PutBucketPolicyHandler, qm("policy", ""), nil))
		case "PutBucketEncryption":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodPut}, "putbucketencryption", false, api.PutBucketEncryptionHandler, qm("encryption", ""), nil))
		case "DeleteBucketPolicy":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodDelete}, "deletebucketpolicy", false, api.DeleteBucketPolicyHandler, qm("policy", ""), nil))
		case "GetBucketPolicy":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodGet}, "getbucketpolicy", false, api.GetBucketPolicyHandler, qm("policy", ""), nil))
		case "GetBucketLifecycle":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodGet}, "getbucketlifecycle", false, api.GetBucketLifecycleHandler, qm("lifecycle", ""), nil))
		case "PutBucketLifecycle":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodPut}, "putbucketlifecycle", false, api.PutBucketLifecycleHandler, qm("lifecycle", ""), nil))
		case "DeleteBucketLifecycle":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodDelete}, "deletebucketlifecycle", false, api.DeleteBucketLifecycleHandler, qm("lifecycle", ""), nil))
		case "GetBucketLocation":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodGet}, "getbucketlocation", false, api.GetBucketLocationHandler, qm("location", ""), nil))
		case "HeadBucket":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodHead}, "headbucket", false, api.HeadBucketHandler, nil, nil))
		case "DeleteMultipleObjects":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodPost}, "deletemultipleobjects", false, api.DeleteMultipleObjectsHandler, qm("delete", ""), nil))
		case "NewMultipart":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodPost}, "newmultipartupload", false, api.NewMultipartUploadHandler, qm("uploads", ""), nil))
		case "CopyObjectPart":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodPut}, "copyobjectpart", false, api.CopyObjectPartHandler,
				qm("partNumber", "[0-9]+", "uploadId", ".*"),
				map[string]*regexp.Regexp{xhttp.AmzCopySource: fiberAmzCopySourceRegex}))
		case "PutObjectPart":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodPut}, "putobjectpart", true, api.PutObjectPartHandler,
				qm("partNumber", "[0-9]+", "uploadId", ".*"), nil))
		case "ListObjectParts":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodGet}, "listobjectparts", false, api.ListObjectPartsHandler, qm("uploadId", ".*"), nil))
		case "ListMultipartUploads":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodGet}, "listmultipartuploads", false, api.ListMultipartUploadsHandler, qm("uploads", ""), nil))
		case "CompleteMultipart":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodPost}, "completemutipartupload", false, api.CompleteMultipartUploadHandler, qm("uploadId", ".*"), nil))
		case "AbortMultipart":
			*objectRules = append(*objectRules, s3Route([]string{http.MethodDelete}, "abortmultipartupload", false, api.AbortMultipartUploadHandler, qm("uploadId", ".*"), nil))
		case "GetBucketNotification":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodGet}, "getbucketnotification", false, api.GetBucketNotificationHandler, qm("notification", ""), nil))
		case "PutBucketNotification":
			*bucketRules = append(*bucketRules, s3Route([]string{http.MethodPut}, "putbucketnotification", false, api.PutBucketNotificationHandler, qm("notification", ""), nil))
		case "ListenNotification":
			*bucketRules = append(*bucketRules, s3RouteStream([]string{http.MethodGet}, "listennotification", false, api.ListenNotificationHandler, qm("events", ".*"), nil))
		}
	}
}

func registerAPIFunctionsFiber(app *fiber.App, objLayer types.ObjectLayer, apiFunctions ...string) {
	if len(apiFunctions) == 0 {
		registerAPIRouterFiber(app)
		return
	}
	globalObjLayerMutex.Lock()
	globalObjectAPI = objLayer
	globalObjLayerMutex.Unlock()

	api := currentHandler()
	var objectRules, bucketRules []routeRule
	registerBucketLevelFuncFiber(&objectRules, &bucketRules, api, apiFunctions...)
	objectHandler := makeTestS3DispatchHandler(objectRules)
	bucketHandler := makeTestS3DispatchHandler(bucketRules)
	rootDispatch := makeTestS3DispatchHandler([]routeRule{
		s3Route([]string{http.MethodGet}, "listbuckets", false, api.ListBucketsHandler, nil, nil),
	})
	apiGroup := app.Group("", vhostBucketMiddleware)
	apiGroup.Use(s3PathDispatch(objectHandler, bucketHandler))
	app.All("/", func(c fiber.Ctx) error {
		if pathParamBucket(c) != "" {
			return bucketHandler(c)
		}
		return rootDispatch(c)
	})
}

func makeTestS3DispatchHandler(rules []routeRule) fiber.Handler {
	return func(c fiber.Ctx) error {
		if matched, err := dispatchRules(c, rules); matched {
			return err
		}
		return c.SendStatus(fiber.StatusMethodNotAllowed)
	}
}

func fiberHTTPTestHandler(app *fiber.App) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "" {
			r.RequestURI = r.URL.RequestURI()
		}
		fctx := new(fasthttp.RequestCtx)
		fasthttpReq, err := fiberTestFasthttpRequest(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		remoteAddr, _ := net.ResolveTCPAddr("tcp", "127.0.0.1:0")
		serverConn, peerConn := net.Pipe()
		defer serverConn.Close()
		defer peerConn.Close()
		fctx.Init2(&fiberTestConnection{Conn: serverConn, address: remoteAddr}, log.Default(), true)
		fasthttpReq.CopyTo(&fctx.Request)
		if r.ContentLength < 0 {
			fctx.SetUserValue(testContentLengthKey{}, int64(-1))
		} else {
			fctx.SetUserValue(testContentLengthKey{}, r.ContentLength)
		}
		app.Handler()(fctx)
		resp := &fctx.Response
		resp.Header.DisableNormalizing()
		resp.Header.VisitAll(func(key, value []byte) {
			w.Header()[string(key)] = append(w.Header()[string(key)], string(value))
		})
		w.WriteHeader(resp.StatusCode())
		_, _ = w.Write(resp.Body())
	})
}

func fiberTestFasthttpRequest(r *http.Request) (*fasthttp.Request, error) {
	req := new(fasthttp.Request)
	req.Header.SetMethod(r.Method)
	req.SetRequestURI(r.RequestURI)
	req.Header.SetHost(r.Host)
	req.SetHost(r.Host)
	clientContentLength, clientContentLengthSet := r.Header["Content-Length"]
	for k, vv := range r.Header {
		for _, v := range vv {
			req.Header.Add(k, v)
		}
	}
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		req.SetBody(body)
		if !clientContentLengthSet && r.ContentLength >= 0 {
			req.Header.SetContentLength(len(body))
		}
	}
	if clientContentLengthSet && len(clientContentLength) > 0 {
		req.Header.Set("Content-Length", clientContentLength[0])
	}
	return req, nil
}

func initTestAPIEndPoints(objLayer types.ObjectLayer, apiFunctions []string) http.Handler {
	app := newFiberApp()
	app.Use(corsMiddlewareFiber())
	if len(apiFunctions) > 0 {
		registerAPIFunctionsFiber(app, objLayer, apiFunctions...)
	} else {
		globalObjLayerMutex.Lock()
		globalObjectAPI = objLayer
		globalObjLayerMutex.Unlock()
		registerAPIRouterFiber(app)
	}
	return fiberHTTPTestHandler(app)
}

type fiberTestConnection struct {
	net.Conn
	address net.Addr
}

func (c *fiberTestConnection) LocalAddr() net.Addr  { return c.address }
func (c *fiberTestConnection) RemoteAddr() net.Addr { return c.address }

func newFiberApp() *fiber.App { return currentHandler().NewFiberApp() }

func configureServerHandler(endpointServerPools types.EndpointServerPools) (*fiber.App, error) {
	h := currentHandler()
	h = rebuildTestHandler()
	app := h.NewFiberApp()
	h.InstallMiddleware(app)
	h.RegisterRoutes(app)
	return app, nil
}

func configureServerHandlers(endpointServerPools types.EndpointServerPools) (s3App, consoleApp *fiber.App, err error) {
	app, err := configureServerHandler(endpointServerPools)
	if err != nil {
		return nil, nil, err
	}
	return app, nil, nil
}

func registerAdminRouterFiber(app *fiber.App, enableConfigOps, enableIAMOps bool) {}

func qm(pairs ...string) map[string]string { return currentHandler().qm(pairs...) }

func dispatchRules(c fiber.Ctx, rules []RouteRule) (bool, error) {
	return currentHandler().dispatchRules(c, rules)
}

func (r RouteRule) matches(c fiber.Ctx) bool { return currentHandler().matches(r, c) }

func testHandlerWithObjectAPI(fn func() types.ObjectLayer) *Handler {
	h := rebuildTestHandler()
	h.ObjectAPI = fn
	h.Deps.ObjectLayer = nil
	h.Deps.ObjectLayerFunc = fn
	return h
}
