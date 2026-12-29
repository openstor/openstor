// Copyright 2026 soulteary. Licensed under the Apache License, Version 2.0.
package adminapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	"github.com/openstor/openstor/internal/storage/types"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

func TestSTSNativeParentSignedRouteStatusAndPolicy(t *testing.T) {
	skipIfWindowsAdminErasureTestBed(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	serverState.iam.InitStore(bed.objLayer)
	s3App := newFiberApp()
	registerAPIRouterFiber(s3App)
	s3Router := fiberHTTPTestHandler(s3App)
	const parent = "signed-sts-parent"
	if err = serverState.iam.CreateUser(parent, admin.UserInfo{SecretKey: "signed-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.SetPolicy("signed-sts-policy", iampolicy.ReadOnly); err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.PolicyDBSet(parent, "signed-sts-policy", false); err != nil {
		t.Fatal(err)
	}
	child, err := serverauth.GetNewCredentialsWithMetadata(map[string]interface{}{iamPolicyClaimNameOpenID(): "signed-sts-policy", expClaim: time.Now().Add(time.Hour).Unix()}, serverState.activeCred.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	child.ParentUser = parent
	if err = serverState.iam.SetTempUser(child.AccessKey, child, "signed-sts-policy"); err != nil {
		t.Fatal(err)
	}
	const bucket = "signed-sts-native"
	if err = bed.objLayer.MakeBucketWithLocation(ctx, bucket, types.BucketOptions{}); err != nil {
		t.Fatal(err)
	}
	request := func(want int) {
		t.Helper()
		req, e := newTestSignedRequestV4(http.MethodGet, "/"+bucket+"?location", 0, bytes.NewReader(nil), child.AccessKey, child.SecretKey, map[string]string{"X-Amz-Security-Token": child.SessionToken})
		if e != nil {
			t.Fatal(e)
		}
		recorder := httptest.NewRecorder()
		s3Router.ServeHTTP(recorder, req)
		if recorder.Code != want {
			t.Fatalf("signed native STS status=%d expected=%d", recorder.Code, want)
		}
	}
	request(200)
	if err = serverState.iam.SetUserStatus(parent, admin.AccountDisabled); err != nil {
		t.Fatal(err)
	}
	request(403)
	if err = serverState.iam.SetUserStatus(parent, admin.AccountEnabled); err != nil {
		t.Fatal(err)
	}
	request(200)
	if err = serverState.iam.PolicyDBSet(parent, "", false); err != nil {
		t.Fatal(err)
	}
	request(403)
	if err = serverState.iam.PolicyDBSet(parent, "signed-sts-policy", false); err != nil {
		t.Fatal(err)
	}
	request(200)
	if err = serverState.iam.DeleteUser(parent); err != nil {
		t.Fatal(err)
	}
	request(403)
	if err = serverState.iam.CreateUser(parent, admin.UserInfo{SecretKey: "signed-parent-secret", Status: admin.AccountEnabled}); err != nil {
		t.Fatal(err)
	}
	if err = serverState.iam.PolicyDBSet(parent, "signed-sts-policy", false); err != nil {
		t.Fatal(err)
	}
	request(403)
}
