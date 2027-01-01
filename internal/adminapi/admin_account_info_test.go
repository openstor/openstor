/*
 * OpenStor Cloud Storage, (C) 2025-2026 soulteary, https://github.com/openstor/openstor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 */

package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/openstor/openstor/internal/iam"

	"github.com/openstor/openstor-sdk/v8/pkg/admin"
	"github.com/openstor/openstor-sdk/v8/pkg/auth"
	iampolicy "github.com/openstor/openstor-sdk/v8/pkg/iampolicy"
	storagelock "github.com/openstor/openstor/internal/storage/lock"
	"github.com/openstor/openstor/internal/storage/types"
	xhttp "github.com/openstor/openstor/internal/xhttp"
	serverauth "github.com/openstor/openstor/pkg/auth"
)

// AccountInfo only reads the bucket list and the optional usage snapshot. Keep
// those storage inputs deterministic while exercising real SigV4, JWT and IAM.
type accountInfoTestObjectLayer struct {
	types.ObjectLayer

	buckets []types.BucketInfo
}

func (o accountInfoTestObjectLayer) ListBuckets(context.Context) ([]types.BucketInfo, error) {
	return o.buckets, nil
}

func (o accountInfoTestObjectLayer) GetObjectNInfo(_ context.Context, bucket, object string, _ *types.HTTPRangeSpec, _ http.Header, _ types.LockType, _ types.ObjectOptions) (*types.GetObjectReader, error) {
	return nil, types.ObjectNotFound{Bucket: bucket, Object: object}
}

func (o accountInfoTestObjectLayer) NewNSLock(bucket string, objects ...string) storagelock.RWLocker {
	return storagelock.NewNSLockMap(false).NewNSLock(nil, bucket, objects...)
}

func (o accountInfoTestObjectLayer) PutObject(context.Context, string, string, *types.PutObjReader, types.ObjectOptions) (types.ObjectInfo, error) {
	return types.ObjectInfo{}, nil
}

func (o accountInfoTestObjectLayer) DeleteObject(_ context.Context, bucket, object string, _ types.ObjectOptions) (types.ObjectInfo, error) {
	return types.ObjectInfo{}, types.ObjectNotFound{Bucket: bucket, Object: object}
}

func TestAccountInfoOwnerAndScopedPrincipals(t *testing.T) {
	// These server globals are shared with the other handler tests, so this
	// fixture must remain serial and restore every global it replaces.
	globalObjLayerMutex.Lock()
	savedObjectAPI := globalObjectAPI
	globalObjLayerMutex.Unlock()
	savedIAM, savedNotification := serverState.iam, serverState.notify
	savedCred := serverState.activeCred
	t.Cleanup(func() {
		globalObjLayerMutex.Lock()
		globalObjectAPI = savedObjectAPI
		globalObjLayerMutex.Unlock()
		serverState.iam, serverState.notify = savedIAM, savedNotification
		serverState.activeCred = savedCred
	})

	serverState.activeCred = auth.Credentials{AccessKey: "account-info-root", SecretKey: "account-info-root-secret"}
	serverState.notify = newTestNotifySys()
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	objectAPI := accountInfoTestObjectLayer{buckets: []types.BucketInfo{
		{Name: "read-bucket", Created: created},
		{Name: "write-bucket", Created: created},
		{Name: "hidden-bucket", Created: created},
	}}
	globalObjLayerMutex.Lock()
	globalObjectAPI = objectAPI
	globalObjLayerMutex.Unlock()
	serverState.iam = newTestIAMSystem()
	// No persistence or background goroutines are needed for this handler.
	serverState.iam.InitStore(objectAPI)
	testIAMEnsureLoaded(serverState.iam)

	const scopedDoc = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::read-bucket"]},
		{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::write-bucket/*"]},
		{"Effect":"Deny","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::read-bucket/*"]},
		{"Effect":"Deny","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::write-bucket"]}
	]}`
	const sessionDoc = `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:ListBucket"],"Resource":["arn:aws:s3:::read-bucket"]}
	]}`
	scopedPolicy := *parseTestPolicy(t, scopedDoc)
	testIAMPolicyDocs(serverState.iam)["account-info-scoped"] = scopedPolicy
	testIAMPolicyDocs(serverState.iam)["account-info-parent"] = iampolicy.ReadWrite
	// A mutable canned policy must not replace the root's built-in policy.
	testIAMPolicyDocs(serverState.iam)["consoleAdmin"] = scopedPolicy
	regular := auth.Credentials{AccessKey: "account-info-user", SecretKey: "account-info-user-secret"}
	parent := auth.Credentials{AccessKey: "account-info-parent", SecretKey: "account-info-parent-secret"}
	regularID := iam.NewUserIdentity(regular)
	regularID.ParentEpoch = "account-info-user-epoch"
	testIAMUsers(serverState.iam)[regular.AccessKey] = regularID
	testIAMUserPolicy(serverState.iam)[regular.AccessKey] = iam.NewMappedPolicy("account-info-scoped")
	parentID := iam.NewUserIdentity(parent)
	parentID.ParentEpoch = "account-info-parent-epoch"
	testIAMUsers(serverState.iam)[parent.AccessKey] = parentID
	testIAMUserPolicy(serverState.iam)[parent.AccessKey] = iam.NewMappedPolicy("account-info-parent")

	request := func(t *testing.T, cred auth.Credentials, wantOwner bool) *httptest.ResponseRecorder {
		t.Helper()
		headers := map[string]string{}
		if cred.IsTemp() {
			headers[xhttp.AmzSecurityToken] = cred.SessionToken
		}
		req, err := newTestSignedRequestV4(http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/accountinfo", 0, nil, cred.AccessKey, cred.SecretKey, headers)
		if err != nil {
			t.Fatal(err)
		}
		_, _, owner, authErr := validateAdminSignature(req.Context(), req, "")
		if authErr != ErrNone || owner != wantOwner {
			t.Fatalf("fixture authentication: code=%v owner=%v, want owner=%v", authErr, owner, wantOwner)
		}
		rec := httptest.NewRecorder()
		adminAPIHandlers{}.AccountInfoHandler(rec, req)
		return rec
	}
	readAccount := func(t *testing.T, cred auth.Credentials, owner bool) admin.AccountInfo {
		t.Helper()
		rec := request(t, cred, owner)
		if rec.Code != http.StatusOK {
			t.Fatalf("AccountInfo status=%d body=%s", rec.Code, rec.Body.String())
		}
		var info admin.AccountInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &info); err != nil {
			t.Fatal(err)
		}
		if info.AccountName != cred.AccessKey {
			t.Fatalf("account name=%q, want requesting principal %q", info.AccountName, cred.AccessKey)
		}
		return info
	}
	assertAccess := func(t *testing.T, info admin.AccountInfo, want map[string]admin.AccountAccess) {
		t.Helper()
		got := make(map[string]admin.AccountAccess)
		for _, bucket := range info.Buckets {
			if _, exists := got[bucket.Name]; exists {
				t.Fatalf("duplicate bucket %q", bucket.Name)
			}
			if !bucket.Created.Equal(created) {
				t.Fatalf("bucket %q creation time=%v", bucket.Name, bucket.Created)
			}
			got[bucket.Name] = bucket.Access
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("bucket access=%v, want %v", got, want)
		}
	}
	assertPolicy := func(t *testing.T, got, want iampolicy.Policy) {
		t.Helper()
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		wantJSON, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("policy=%s, want %s", gotJSON, wantJSON)
		}
	}

	t.Run("root", func(t *testing.T) {
		info := readAccount(t, serverState.activeCred, true)
		assertAccess(t, info, map[string]admin.AccountAccess{
			"read-bucket":   {Read: true, Write: true},
			"write-bucket":  {Read: true, Write: true},
			"hidden-bucket": {Read: true, Write: true},
		})
		assertPolicy(t, info.Policy, iampolicy.Admin)
		if _, found := testIAMUsers(serverState.iam)[serverState.activeCred.AccessKey]; found {
			t.Fatal("root credential was inserted into IAM")
		}
	})
	// Pin the original cause: root is still deliberately absent from IAM.
	if _, err := serverState.iam.PolicyDBGet(serverState.activeCred.AccessKey, false); !errors.Is(err, types.ErrNoSuchUser) {
		t.Fatalf("root IAM lookup=%v, want errNoSuchUser", err)
	}

	t.Run("regular-user", func(t *testing.T) {
		info := readAccount(t, regular, false)
		assertAccess(t, info, map[string]admin.AccountAccess{
			"read-bucket": {Read: true}, "write-bucket": {Write: true},
		})
		assertPolicy(t, info.Policy, scopedPolicy)
	})

	newSessionCred := func(t *testing.T, service bool, mismatchedClaim bool) auth.Credentials {
		t.Helper()
		claims := map[string]interface{}{
			iampolicy.SessionPolicyName: base64.StdEncoding.EncodeToString([]byte(sessionDoc)),
		}
		if service {
			claims[parentClaim] = parent.AccessKey
			if mismatchedClaim {
				claims[parentClaim] = serverState.activeCred.AccessKey
			}
			claims[iamPolicyClaimNameSA()] = "embedded-policy"
		} else {
			claims[expClaim] = time.Now().Add(time.Hour).Unix()
			claims[iamPolicyClaimNameOpenID()] = "account-info-parent"
			if mismatchedClaim {
				claims[iamPolicyClaimNameOpenID()] = "account-info-scoped"
			}
		}
		cred, err := serverauth.GetNewCredentialsWithMetadata(claims, serverState.activeCred.SecretKey)
		if err != nil {
			t.Fatal(err)
		}
		cred.ParentUser = parent.AccessKey
		if service {
			testIAMUsers(serverState.iam)[cred.AccessKey] = iam.NewUserIdentity(cred)
		} else {
			cred, err = serverState.iam.SetTempUserWithCredentials(cred.AccessKey, cred, "account-info-parent", iam.ParentProof{SecretKey: parent.SecretKey})
			if err != nil {
				t.Fatal(err)
			}
		}
		return cred
	}
	for _, service := range []bool{false, true} {
		name := "sts"
		if service {
			name = "service-account"
		}
		t.Run(name+"/session-policy", func(t *testing.T) {
			cred := newSessionCred(t, service, false)
			info := readAccount(t, cred, false)
			assertAccess(t, info, map[string]admin.AccountAccess{"read-bucket": {Read: true}})
		})
		t.Run(name+"/mismatched-subject-claim", func(t *testing.T) {
			cred := newSessionCred(t, service, true)
			info := readAccount(t, cred, false)
			assertAccess(t, info, map[string]admin.AccountAccess{})
		})
	}

	t.Run("root-invalid-signature", func(t *testing.T) {
		req, err := newTestSignedRequestV4(http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/accountinfo", 0, nil, serverState.activeCred.AccessKey, "wrong-account-info-secret", nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		adminAPIHandlers{}.AccountInfoHandler(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("invalid root signature status=%d body=%s", rec.Code, rec.Body.String())
		}
	})
}
