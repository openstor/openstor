package s3api

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"time"

	"github.com/gofiber/fiber/v3"
	openstorgo "github.com/openstor/openstor-sdk/v8"
	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	openstorgopolicy "github.com/openstor/openstor-sdk/v8/pkg/policy"
	"github.com/openstor/openstor/internal/config/compress"
	"github.com/openstor/openstor/internal/crypto"
	xjwt "github.com/openstor/openstor/internal/jwt"
	"github.com/openstor/openstor/internal/storage/types"
	bucketsse "github.com/openstor/openstor/pkg/bucket/encryption"
	"github.com/openstor/openstor/pkg/bucket/lifecycle"
	"github.com/openstor/openstor/pkg/bucket/policy"
	"github.com/valyala/fasthttp"
)

// Test-only free-function shims delegating to the current test handler.

func BucketAccessPolicyToPolicy(p *openstorgopolicy.BucketAccessPolicy) (*policy.Policy, error) {
	return currentHandler().BucketAccessPolicyToPolicy(p)
}

func DecryptObjectInfo(info *types.ObjectInfo, r *http.Request) (bool, error) {
	return currentHandler().DecryptObjectInfo(info, r)
}

func EncryptRequest(content io.Reader, r *http.Request, bucket string, object string, metadata map[string]string) (io.Reader, crypto.ObjectKey, error) {
	return currentHandler().EncryptRequest(content, r, bucket, object, metadata)
}

func IsValidBucketName(bucket string) bool {
	return currentHandler().IsValidBucketName(bucket)
}

func PolicyToBucketAccessPolicy(p *policy.Policy) (*openstorgopolicy.BucketAccessPolicy, error) {
	return currentHandler().PolicyToBucketAccessPolicy(p)
}

func ToS3ETag(etag string) string {
	return currentHandler().ToS3ETag(etag)
}

func allPathParams(c fiber.Ctx) map[string]string {
	return currentHandler().allPathParams(c)
}

func authenticateBearerRequest(req *http.Request) (*xjwt.MapClaims, bool, error) {
	return currentHandler().authenticateBearerRequest(req)
}

func authenticateNode(accessKey string, secretKey string, audience string) (string, error) {
	return currentHandler().authenticateNode(accessKey, secretKey, audience)
}

func bucketConfigRevision(file string, data []byte) string {
	return currentHandler().bucketConfigRevision(file, data)
}

func bucketConfigSupported(file string) bool {
	return currentHandler().bucketConfigSupported(file)
}

func calculateSeedSignature(r *http.Request) (auth.Credentials, string, string, time.Time, APIErrorCode) {
	return currentHandler().calculateSeedSignature(r)
}

func checkAdminRequestAuth(ctx context.Context, r *http.Request, action iampolicy.AdminAction, region string) (auth.Credentials, APIErrorCode) {
	return currentHandler().checkAdminRequestAuth(ctx, r, action, region)
}

func checkCopyPartRangeWithSize(rs *types.HTTPRangeSpec, resourceSize int64) error {
	return currentHandler().checkCopyPartRangeWithSize(rs, resourceSize)
}

func checkPostPolicy(formValues http.Header, postPolicyForm PostPolicyForm) error {
	return currentHandler().checkPostPolicy(formValues, postPolicyForm)
}

func checkRequestAuthType(ctx context.Context, r *http.Request, action policy.Action, bucketName string, objectName string) APIErrorCode {
	return currentHandler().checkRequestAuthType(ctx, r, action, bucketName, objectName)
}

func compareSignatureV4(sig1 string, sig2 string) bool {
	return currentHandler().compareSignatureV4(sig1, sig2)
}

func conditionalCopyWritesSupported() bool {
	return currentHandler().conditionalCopyWritesSupported()
}

func conditionalDeleteSupported() bool {
	return currentHandler().conditionalDeleteSupported()
}

func conditionalMatchWritesSupported() bool {
	return currentHandler().conditionalMatchWritesSupported()
}

func conditionalWriteOptions(r *http.Request) (bool, APIErrorCode) {
	return currentHandler().conditionalWriteOptions(r)
}

func conditionalWritesSupported() bool {
	return currentHandler().conditionalWritesSupported()
}

func configurationRequestConfig(header *fasthttp.RequestHeader) fasthttp.RequestConfig {
	return currentHandler().configurationRequestConfig(header)
}

func contains(slice interface{}, elem interface{}) bool {
	return currentHandler().contains(slice, elem)
}

func containsReservedMetadata(header http.Header) bool {
	return currentHandler().containsReservedMetadata(header)
}

func corsMiddlewareFiber() fiber.Handler {
	return currentHandler().corsMiddlewareFiber()
}

func decryptObjectInfo(key []byte, bucket string, object string, metadata map[string]string) ([]byte, error) {
	return currentHandler().decryptObjectInfo(key, bucket, object, metadata)
}

func deleteTransitionedObject(ctx context.Context, api types.ObjectLayer, bucketName string, object string, lcOpts lifecycle.ObjectOpts, restoredObject bool, isDeleteTierOnly bool, expected ...types.ObjectInfo) error {
	return currentHandler().deleteTransitionedObject(ctx, api, bucketName, object, lcOpts, restoredObject, isDeleteTierOnly, expected...)
}

func doesPolicySignatureMatch(formValues http.Header) (auth.Credentials, APIErrorCode) {
	return currentHandler().doesPolicySignatureMatch(formValues)
}

func doesPresignedSignatureMatch(hashedPayload string, r *http.Request, region string, stype serviceType) APIErrorCode {
	return currentHandler().doesPresignedSignatureMatch(hashedPayload, r, region, stype)
}

func doesV4PresignParamsExist(query url.Values) APIErrorCode {
	return currentHandler().doesV4PresignParamsExist(query)
}

func dumpRequest(r *http.Request) string {
	return currentHandler().dumpRequest(r)
}

func encodeResponse(response interface{}) []byte {
	return currentHandler().encodeResponse(response)
}

func enforceSourceHeaderIAM(ctx context.Context, r *http.Request, bucket string, object string) error {
	return currentHandler().enforceSourceHeaderIAM(ctx, r, bucket, object)
}

func excludeForCompression(header http.Header, object string, cfg compress.Config) bool {
	return currentHandler().excludeForCompression(header, object, cfg)
}

func extractMetadataFromMime(ctx context.Context, v textproto.MIMEHeader, m map[string]string) error {
	return currentHandler().extractMetadataFromMime(ctx, v, m)
}

func extractSignedHeaders(signedHeaders []string, r *http.Request) (http.Header, APIErrorCode) {
	return currentHandler().extractSignedHeaders(signedHeaders, r)
}

func fiberRequest(c fiber.Ctx) (*http.Request, error) {
	return currentHandler().fiberRequest(c)
}

func filterReservedMetadataFiber(c fiber.Ctx) error {
	return currentHandler().filterReservedMetadataFiber(c)
}

func generateCompleteMultipartUploadResponse(bucket string, key string, location string, etag string) (CompleteMultipartUploadResponse, error) {
	return currentHandler().generateCompleteMultipartUploadResponse(bucket, key, location, etag)
}

func generateMultiDeleteResponse(quiet bool, deletedObjects []types.DeletedObject, errs []DeleteError) DeleteObjectsResponse {
	return currentHandler().generateMultiDeleteResponse(quiet, deletedObjects, errs)
}

func getAPIError(code APIErrorCode) APIError {
	return currentHandler().getAPIError(code)
}

func getAPIErrorResponse(ctx context.Context, err APIError, resource string, requestID string, hostID string) APIErrorResponse {
	return currentHandler().getAPIErrorResponse(ctx, err, resource, requestID, hostID)
}

func getCanonicalRequest(extractedSignedHeaders http.Header, payload string, queryStr string, urlPath string, method string) string {
	return currentHandler().getCanonicalRequest(extractedSignedHeaders, payload, queryStr, urlPath, method)
}

func getCompressedOffsets(objectInfo types.ObjectInfo, offset int64) (int64, int64, int) {
	return currentHandler().getCompressedOffsets(objectInfo, offset)
}

func getConditionValues(r *http.Request, lc string, username string, claims map[string]interface{}) map[string][]string {
	return currentHandler().getConditionValues(r, lc, username, claims)
}

func getContentSha256Cksum(r *http.Request, stype serviceType) string {
	return currentHandler().getContentSha256Cksum(r, stype)
}

func getCopySource(r *http.Request) (string, string) {
	return currentHandler().getCopySource(r)
}

func getDefaultOpts(header http.Header, copySource bool, metadata map[string]string) (types.ObjectOptions, error) {
	return currentHandler().getDefaultOpts(header, copySource, metadata)
}

func getListObjectsV1Args(values url.Values) (string, string, string, int, string, APIErrorCode) {
	return currentHandler().getListObjectsV1Args(values)
}

func getListObjectsV2Args(values url.Values) (string, string, string, string, bool, int, string, APIErrorCode) {
	return currentHandler().getListObjectsV2Args(values)
}

func getMD5Hash(data []byte) string {
	return currentHandler().getMD5Hash(data)
}

func getMD5Sum(data []byte) []byte {
	return currentHandler().getMD5Sum(data)
}

func getObjectLocation(r *http.Request, domains []string, bucket string, object string) string {
	return currentHandler().getObjectLocation(r, domains, bucket, object)
}

func getObjectResources(values url.Values) (string, int, int, string, APIErrorCode) {
	return currentHandler().getObjectResources(values)
}

func getOpenStorMode() string {
	if globalIsDistErasure {
		return globalOpenStorModeDistErasure
	}
	if globalIsErasure {
		return globalOpenStorModeErasure
	}
	return globalOpenStorModeFS
}

func getOpts(ctx context.Context, r *http.Request, bucket string, object string) (types.ObjectOptions, error) {
	return currentHandler().getOpts(ctx, r, bucket, object)
}

func getRedirectPostRawQuery(objInfo types.ObjectInfo) (string, error) {
	return currentHandler().getRedirectPostRawQuery(objInfo)
}

func getRequestAuthType(r *http.Request) authType {
	return currentHandler().getRequestAuthType(r)
}

func getResource(path string, host string, domains []string) (string, error) {
	return currentHandler().getResource(path, host, domains)
}

func getScope(t time.Time, region string) string {
	return currentHandler().getScope(t, region)
}

func getSignature(signingKey []byte, stringToSign string) string {
	return currentHandler().getSignature(signingKey, stringToSign)
}

func getSignedHeaders(signedHeaders http.Header) string {
	return currentHandler().getSignedHeaders(signedHeaders)
}

func getSigningKey(secretKey string, t time.Time, region string, stype serviceType) []byte {
	return currentHandler().getSigningKey(secretKey, t, region, stype)
}

func getStringToSign(canonicalRequest string, t time.Time, scope string) string {
	return currentHandler().getStringToSign(canonicalRequest, t, scope)
}

func getURLScheme(tls bool) string {
	return currentHandler().getURLScheme(tls)
}

func guardUnsupportedObjectWriteConditions(api string, next func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	return currentHandler().guardUnsupportedObjectWriteConditions(api, next)
}

func guessIsRPCReq(req *http.Request) bool {
	return currentHandler().guessIsRPCReq(req)
}

func hasAnyOpenStorSourceHeader(h http.Header) bool {
	return currentHandler().hasAnyOpenStorSourceHeader(h)
}

func hasReservedMetadataPrefix(key string) bool {
	return currentHandler().hasReservedMetadataPrefix(key)
}

func iamPolicyClaimNameOpenID() string {
	return currentHandler().iamPolicyClaimNameOpenID()
}

func isHTTPHeaderSizeTooLarge(header http.Header) bool {
	return currentHandler().isHTTPHeaderSizeTooLarge(header)
}

func isMaxObjectSize(size int64) bool {
	return currentHandler().isMaxObjectSize(size)
}

func isMaxPartID(partID int) bool {
	return currentHandler().isMaxPartID(partID)
}

func isOpenStorMetaBucketName(bucket string) bool {
	return currentHandler().isOpenStorMetaBucketName(bucket)
}

func isReqAuthenticated(ctx context.Context, r *http.Request, region string, stype serviceType) APIErrorCode {
	return currentHandler().isReqAuthenticated(ctx, r, region, stype)
}

func isRequestPostPolicySignatureV4(r *http.Request) bool {
	return currentHandler().isRequestPostPolicySignatureV4(r)
}

func isValidRegion(reqRegion string, confRegion string) bool {
	return currentHandler().isValidRegion(reqRegion, confRegion)
}

func lcp(strs []string, pre bool) string {
	return currentHandler().lcp(strs, pre)
}

func lifecycleTransitionSupported(p1 types.ObjectLayer) bool {
	return currentHandler().lifecycleTransitionSupported(p1)
}

func makeS3DispatchHandler(rules []RouteRule) fiber.Handler {
	return currentHandler().makeS3DispatchHandler(rules)
}

func mustGetRequestID(t time.Time) string {
	return currentHandler().mustGetRequestID(t)
}

func newEncryptMetadata(key []byte, bucket string, object string, metadata map[string]string, sseS3 bool) (crypto.ObjectKey, error) {
	return currentHandler().newEncryptMetadata(key, bucket, object, metadata, sseS3)
}

func newFiberRequestCtx(reqCtx *fasthttp.RequestCtx) *fiberRequestCtx {
	return currentHandler().newFiberRequestCtx(reqCtx)
}

func newS2CompressReader(r io.Reader, on int64) io.ReadCloser {
	return currentHandler().newS2CompressReader(r, on)
}

func objectIfMatchETag(bucket string, object string, current types.ObjectInfo) (string, error) {
	return currentHandler().objectIfMatchETag(bucket, object, current)
}

func parseCopyPartRangeSpec(rangeString string) (*types.HTTPRangeSpec, error) {
	return currentHandler().parseCopyPartRangeSpec(rangeString)
}

func parseCredentialHeader(credElement string, region string, stype serviceType) (credentialHeader, APIErrorCode) {
	return currentHandler().parseCredentialHeader(credElement, region, stype)
}

func parseHexUint(v []byte) (uint64, error) {
	return currentHandler().parseHexUint(v)
}

func parseLocationConstraint(r *http.Request) (string, APIErrorCode) {
	return currentHandler().parseLocationConstraint(r)
}

func parseObjectIfMatch(values []string) (*types.ObjectIfMatchCondition, APIErrorCode) {
	return currentHandler().parseObjectIfMatch(values)
}

func parsePostPolicyForm(r io.Reader) (PostPolicyForm, error) {
	return currentHandler().parsePostPolicyForm(r)
}

func parsePreSignV4(query url.Values, region string, stype serviceType) (preSignValues, APIErrorCode) {
	return currentHandler().parsePreSignV4(query, region, stype)
}

func parseS3ChunkExtension(buf []byte) ([]byte, []byte) {
	return currentHandler().parseS3ChunkExtension(buf)
}

func parseSignV4(v4Auth string, region string, stype serviceType) (signValues, APIErrorCode) {
	return currentHandler().parseSignV4(v4Auth, region, stype)
}

func parseSignature(signElement string) (string, APIErrorCode) {
	return currentHandler().parseSignature(signElement)
}

func parseSignedHeader(signedHdrElement string) ([]string, APIErrorCode) {
	return currentHandler().parseSignedHeader(signedHdrElement)
}

func partNumberToRangeSpec(oi types.ObjectInfo, partNumber int) *types.HTTPRangeSpec {
	return currentHandler().partNumberToRangeSpec(oi, partNumber)
}

func pathParamBucket(c fiber.Ctx) string {
	return currentHandler().pathParamBucket(c)
}

func pathParamObject(c fiber.Ctx) string {
	return currentHandler().pathParamObject(c)
}

func publicBucketTarget(t admin.BucketTarget) admin.BucketTarget {
	return currentHandler().publicBucketTarget(t)
}

func putOpts(ctx context.Context, r *http.Request, bucket string, object string, metadata map[string]string) (types.ObjectOptions, error) {
	return currentHandler().putOpts(ctx, r, bucket, object, metadata)
}

func putTransitionOpts(oi types.ObjectInfo) (openstorgo.PutObjectOptions, error) {
	return currentHandler().putTransitionOpts(oi)
}

func queryRules(keys ...string) map[string]string {
	return currentHandler().queryRules(keys...)
}

func readCRLF(reader io.Reader) error {
	return currentHandler().readCRLF(reader)
}

func readChunkLine(b *bufio.Reader) ([]byte, []byte, error) {
	return currentHandler().readChunkLine(b)
}

func registerAPIRouterFiber(app *fiber.App) {
	currentHandler().registerAPIRouterFiber(app)
}

func rejectUnsupportedSSEForm(h http.Header) APIErrorCode {
	return currentHandler().rejectUnsupportedSSEForm(h)
}

func rejectUnsupportedSSEHeaders(h http.Header) APIErrorCode {
	return currentHandler().rejectUnsupportedSSEHeaders(h)
}

func rejectUnsupportedSSERequest(r *http.Request) APIErrorCode {
	return currentHandler().rejectUnsupportedSSERequest(r)
}

func reqSignatureV4Verify(r *http.Request, region string, stype serviceType) APIErrorCode {
	return currentHandler().reqSignatureV4Verify(r, region, stype)
}

func requestInputBytesRead(c fiber.Ctx) int64 {
	return currentHandler().requestInputBytesRead(c)
}

func restQueries(keys ...string) []string {
	return currentHandler().restQueries(keys...)
}

func s3EncodeName(name string, encodingType string) string {
	return currentHandler().s3EncodeName(name, encodingType)
}

func s3PathDispatch(objectHandler fiber.Handler, bucketHandler fiber.Handler) fiber.Handler {
	return currentHandler().s3PathDispatch(objectHandler, bucketHandler)
}

func s3Route(methods []string, api string, traceHdrs bool, h func(http.ResponseWriter, *http.Request), queries map[string]string, headerRegex map[string]*regexp.Regexp) RouteRule {
	return currentHandler().s3Route(methods, api, traceHdrs, h, queries, headerRegex)
}

func s3RouteStream(methods []string, api string, traceHdrs bool, h func(http.ResponseWriter, *http.Request), queries map[string]string, headerRegex map[string]*regexp.Regexp) RouteRule {
	return currentHandler().s3RouteStream(methods, api, traceHdrs, h, queries, headerRegex)
}

func setCommonHeaders(w http.ResponseWriter) {
	currentHandler().setCommonHeaders(w)
}

func setCrossDomainPolicy(h http.Handler) http.Handler {
	return currentHandler().setCrossDomainPolicy(h)
}

func setObjectCopyWriteConditions(r *http.Request, opts *types.ObjectOptions) APIErrorCode {
	return currentHandler().setObjectCopyWriteConditions(r, opts)
}

func setObjectHeaders(w http.ResponseWriter, objInfo types.ObjectInfo, rs *types.HTTPRangeSpec, opts types.ObjectOptions) error {
	return currentHandler().setObjectHeaders(w, objInfo, rs, opts)
}

func setPathVars(c fiber.Ctx, bucket string, object string) {
	currentHandler().setPathVars(c, bucket, object)
}

func setPutObjHeaders(w http.ResponseWriter, objInfo types.ObjectInfo, isDelete bool) error {
	return currentHandler().setPutObjHeaders(w, objInfo, isDelete)
}

func setRequestValidityHandlerFiber(c fiber.Ctx) error {
	return currentHandler().setRequestValidityHandlerFiber(c)
}

func setSSETLSHandler(h http.Handler) http.Handler {
	return currentHandler().setSSETLSHandler(h)
}

func setURLVarsOnRequest(r *http.Request, vars map[string]string) *http.Request {
	return currentHandler().setURLVarsOnRequest(r, vars)
}

func signV4TrimAll(input string) string {
	return currentHandler().signV4TrimAll(input)
}

func skipContentSha256Cksum(r *http.Request) bool {
	return currentHandler().skipContentSha256Cksum(r)
}

func startProfiler(profilerType string) (OpenStorProfiler, error) {
	return currentHandler().startProfiler(profilerType)
}

func streamCompletionOf(c fiber.Ctx) *streamCompletion {
	return currentHandler().streamCompletionOf(c)
}

func sumHMAC(key []byte, data []byte) []byte {
	return currentHandler().sumHMAC(key, data)
}

func toAPIError(ctx context.Context, err error) APIError {
	return currentHandler().toAPIError(ctx, err)
}

func toAPIErrorCode(ctx context.Context, err error) APIErrorCode {
	return currentHandler().toAPIErrorCode(ctx, err)
}

func toOpenStorHandler(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return currentHandler().toOpenStorHandler(h)
}

func toOpenStorStreamHandler(h func(http.ResponseWriter, *http.Request)) OpenStorHandler {
	return currentHandler().toOpenStorStreamHandler(h)
}

func trimAwsChunkedContentEncoding(contentEnc string) string {
	return currentHandler().trimAwsChunkedContentEncoding(contentEnc)
}

func unescapePath(p string) (string, error) {
	return currentHandler().unescapePath(p)
}

func urlVar(r *http.Request, key string) string {
	return currentHandler().urlVar(r, key)
}

func validConditionalBucketPolicy(data []byte) bool {
	return currentHandler().validConditionalBucketPolicy(data)
}

func validConditionalBucketXML(data []byte, file string) bool {
	return currentHandler().validConditionalBucketXML(data, file)
}

func validateAdminSignature(ctx context.Context, r *http.Request, region string) (auth.Credentials, map[string]interface{}, bool, APIErrorCode) {
	return currentHandler().validateAdminSignature(ctx, r, region)
}

func validateBucketSSEConfig(r interface{ Read([]byte) (int, error) }) (*bucketsse.BucketSSEConfig, error) {
	return currentHandler().validateBucketSSEConfig(r)
}

func validateFormFieldSize(ctx context.Context, formValues http.Header) error {
	return currentHandler().validateFormFieldSize(ctx, formValues)
}

func vhostBucketMiddleware(c fiber.Ctx) error {
	return currentHandler().vhostBucketMiddleware(c)
}

func withCopySourceVersionID(r *http.Request, versionID string) *http.Request {
	return currentHandler().withCopySourceVersionID(r, versionID)
}

func withObjectTags(r *http.Request, objectTags string) *http.Request {
	return currentHandler().withObjectTags(r, objectTags)
}

func withRequestObjectTags(r *http.Request, requestTags string) *http.Request {
	return currentHandler().withRequestObjectTags(r, requestTags)
}

func writeErrorResponse(ctx context.Context, w http.ResponseWriter, err APIError, reqURL *url.URL) {
	currentHandler().writeErrorResponse(ctx, w, err, reqURL)
}

func writeSuccessResponseHeadersOnlyFiber(c fiber.Ctx) {
	currentHandler().writeSuccessResponseHeadersOnlyFiber(c)
}

func writeSuccessResponseXML(w http.ResponseWriter, response []byte) {
	currentHandler().writeSuccessResponseXML(w, response)
}

func xmlDecoder(body io.Reader, v interface{}, size int64) error {
	return currentHandler().xmlDecoder(body, v, size)
}

func newEncryptReader(content io.Reader, key []byte, bucket string, object string, metadata map[string]string, sseS3 bool) (io.Reader, crypto.ObjectKey, error) {
	return currentHandler().newEncryptReader(content, key, bucket, object, metadata, sseS3)
}

func rotateKey(oldKey []byte, newKey []byte, bucket string, object string, metadata map[string]string) error {
	return currentHandler().rotateKey(oldKey, newKey, bucket, object, metadata)
}
