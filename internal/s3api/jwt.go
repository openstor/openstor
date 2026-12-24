/*
 * MinIO Cloud Storage, (C) 2016-2020 MinIO, Inc.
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
	"errors"
	"net/http"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	jwtreq "github.com/golang-jwt/jwt/v5/request"
	"github.com/openstor/openstor/internal/iam"
	xjwt "github.com/openstor/openstor/internal/jwt"
	"github.com/openstor/openstor/internal/storage/types"
)

const (
	jwtAlgorithm = "Bearer"

	// Inter-node JWT token expiry is 15 minutes.
	defaultInterNodeJWTExpiry = 15 * time.Minute
)

var (
	errInvalidAccessKeyID = errors.New("The access key ID you provided does not exist in our records")
	errAuthentication     = iam.ErrAuthentication
	errNoAuthToken        = errors.New("JWT token missing")
)

func (s3 *Handler) authenticateNode(accessKey, secretKey, audience string) (string, error) {
	claims := xjwt.NewStandardClaims()
	claims.SetExpiry(types.UTCNow().Add(defaultInterNodeJWTExpiry))
	claims.SetAccessKey(accessKey)
	claims.SetAudience(audience)

	jwt := jwtgo.NewWithClaims(jwtgo.SigningMethodHS512, claims)
	return jwt.SignedString([]byte(secretKey))
}

// Callback function used for parsing
func (s3 *Handler) bearerTokenKey(claims *xjwt.MapClaims) ([]byte, error) {
	if claims.AccessKey == s3.ActiveCred.AccessKey {
		return []byte(s3.ActiveCred.SecretKey), nil
	}
	ok, _, err := s3.IAM.IsTempUser(claims.AccessKey)
	if err != nil {
		if err == types.ErrNoSuchUser {
			return nil, errInvalidAccessKeyID
		}
		return nil, err
	}
	if ok {
		return []byte(s3.ActiveCred.SecretKey), nil
	}
	cred, ok := s3.IAM.GetUser(claims.AccessKey)
	if !ok {
		return nil, errInvalidAccessKeyID
	}
	return []byte(cred.SecretKey), nil

}

// Check if the request is authenticated.
// Returns nil if the request is authenticated. errNoAuthToken if token missing.
// Returns errAuthentication for all other errors.
func (s3 *Handler) authenticateBearerRequest(req *http.Request) (*xjwt.MapClaims, bool, error) {
	token, err := jwtreq.AuthorizationHeaderExtractor.ExtractToken(req)
	if err != nil {
		if err == jwtreq.ErrNoTokenInRequest {
			return nil, false, errNoAuthToken
		}
		return nil, false, err
	}
	claims := xjwt.NewMapClaims()
	if err := xjwt.ParseWithClaims(token, claims, s3.bearerTokenKey); err != nil {
		return claims, false, errAuthentication
	}
	owner := claims.AccessKey == s3.ActiveCred.AccessKey
	return claims, owner, nil
}

func (s3 *Handler) newAuthToken(audience string) string {
	cred := s3.ActiveCred
	token, err := s3.authenticateNode(cred.AccessKey, cred.SecretKey, audience)
	s3.Logger.CriticalIf(s3.Context, err)
	return token
}
