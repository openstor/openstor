// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.

package s3api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor-sdk/v8/pkg/signer"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
)

func consoleReviewSignedRequest(t *testing.T, signature, method, target string, user auth.Credentials, headers map[string]string) *http.Request {
	t.Helper()
	var request *http.Request
	var err error
	switch signature {
	case "presigned":
		request, err = newTestRequest(method, target, 0, strings.NewReader(""))
		if err == nil {
			for key, value := range headers {
				request.Header.Set(key, value)
			}
			request = signer.PreSignV4(*request, user.AccessKey, user.SecretKey, "", globalServerRegion, 60)
		}
	default:
		request, err = newTestSignedRequestV4(method, target, 0, strings.NewReader(""), user.AccessKey, user.SecretKey, headers)
	}
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func consoleReviewUser(t *testing.T, obj types.ObjectLayer, name, document string) auth.Credentials {
	t.Helper()
	serverState.iam.InitStore(obj)
	user := auth.Credentials{AccessKey: name, SecretKey: name + "-secret"}
	if err := serverState.iam.CreateUser(user.AccessKey, admin.UserInfo{SecretKey: user.SecretKey, Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	parsed, err := iampolicy.ParseConfig(strings.NewReader(document))
	if err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.SetPolicy(name, *parsed); err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.PolicyDBSet(user.AccessKey, name, false); err != nil {
		t.Fatal(err)
	}
	return user
}

func TestConsoleVersionAuthorizationCopyDestinationTagsHTTPStorage(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		user := consoleReviewUser(t, obj, "review-copy-tags", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::`+bucket+`/dest-*"],"Condition":{"StringEquals":{"s3:RequestObjectTag/environment":"prod"}}},{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/source-*"]}]}`)
		cases := []struct {
			name, sourceTag, headerTag, directive string
			want                                  int
		}{
			{"default-dev", "dev", "prod", "", 403},
			{"copy-dev", "dev", "prod", "COPY", 403},
			{"copy-prod", "prod", "dev", "COPY", 200},
			{"default-prod", "prod", "", "", 200},
			{"replace-prod", "dev", "prod", "REPLACE", 200},
			{"replace-dev", "prod", "dev", "REPLACE", 403},
			{"replace-empty", "prod", "", "REPLACE", 403},
		}
		for _, signature := range []string{"v4", "presigned"} {
			for index, test := range cases {
				t.Run(backend+"/"+signature+"/"+test.name, func(t *testing.T) {
					source, destination := fmt.Sprintf("source-%s-%d", signature, index), fmt.Sprintf("dest-%s-%d", signature, index)
					if _, err := obj.PutObject(ctx, bucket, source, mustGetPutObjReader(t, strings.NewReader("tag data"), 8, "", ""), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: "environment=" + test.sourceTag}}); err != nil {
						t.Fatal(err)
					}
					headers := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/" + source}
					if test.headerTag != "" {
						headers[xhttp.AmzObjectTagging] = "environment=" + test.headerTag
					}
					if test.directive != "" {
						headers[xhttp.AmzTagDirective] = test.directive
					}
					response := httptest.NewRecorder()
					router.ServeHTTP(response, consoleReviewSignedRequest(t, signature, http.MethodPut, "http://openstor.test/"+bucket+"/"+destination, user, headers))
					if response.Code != test.want {
						t.Fatalf("want %d got %d %s", test.want, response.Code, response.Body.String())
					}
					if test.want == 403 {
						if _, err := obj.GetObjectInfo(ctx, bucket, destination, types.ObjectOptions{}); !types.IsErrObjectNotFound(err) {
							t.Fatalf("denied copy created object: %v", err)
						}
						return
					}
					stored, err := obj.GetObjectTags(ctx, bucket, destination, types.ObjectOptions{})
					if err != nil || stored.String() != "environment=prod" {
						t.Fatalf("authorized copy wrote tags=%v err=%v", stored, err)
					}
				})
			}
		}
	}, nil)
}

func TestConsoleVersionAuthorizationRangeHTTPStorage(t *testing.T) {
	defer DetectTestLeak(t)()
	ExecObjectLayerAPITest(t, func(obj types.ObjectLayer, backend, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		ctx := context.Background()
		user := consoleReviewUser(t, obj, "review-range-tags", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::`+bucket+`/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/environment":"prod"}}}]}`)
		for _, tag := range []string{"prod", "dev"} {
			if _, err := obj.PutObject(ctx, bucket, tag, mustGetPutObjReader(t, strings.NewReader("tag data"), 8, "", ""), types.ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: "environment=" + tag}}); err != nil {
				t.Fatal(err)
			}
		}
		for _, signature := range []string{"v4", "presigned"} {
			for _, test := range []struct {
				name, object, rangeHeader string
				want                      int
			}{
				{"authorized-range", "prod", "bytes=0-2", 206},
				{"authorized-invalid-range", "prod", "bytes=999-", 416},
				{"denied-invalid-range", "dev", "bytes=999-", 403},
			} {
				t.Run(backend+"/"+signature+"/"+test.name, func(t *testing.T) {
					response := httptest.NewRecorder()
					router.ServeHTTP(response, consoleReviewSignedRequest(t, signature, http.MethodGet, "http://openstor.test/"+bucket+"/"+test.object, user, map[string]string{xhttp.Range: test.rangeHeader}))
					if response.Code != test.want {
						t.Fatalf("want %d got %d %s", test.want, response.Code, response.Body.String())
					}
					if test.want == 206 && response.Body.String() != "tag" {
						t.Fatalf("incorrect range: %s", response.Body.String())
					}
				})
			}
		}
	}, nil)
}

type consoleReviewUnknownObjectLayer struct{ types.ObjectLayer }
