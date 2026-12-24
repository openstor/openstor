/*
 * MinIO Cloud Storage, (C) 2020 MinIO, Inc.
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

package jwt

// This file is a re-implementation of the original code here with some
// additional allocation tweaks reproduced using GODEBUG=allocfreetrace=1
// original file https://github.com/dgrijalva/jwt-go/blob/master/parser.go
// borrowed under MIT License https://github.com/dgrijalva/jwt-go/blob/master/LICENSE

import (
	"crypto"
	"crypto/hmac"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v5"
	jsoniter "github.com/json-iterator/go"
)

// SigningMethodHMAC - Implements the HMAC-SHA family of signing methods signing methods
// Expects key type of []byte for both signing and validation

type SigningMethodHMAC struct {
	Name string
	Hash crypto.Hash
}

func signingMethod(name string) (*SigningMethodHMAC, bool) {
	switch name {
	case "HS256":
		return &SigningMethodHMAC{Name: "HS256", Hash: crypto.SHA256}, true
	case "HS384":
		return &SigningMethodHMAC{Name: "HS384", Hash: crypto.SHA384}, true
	case "HS512":
		return &SigningMethodHMAC{Name: "HS512", Hash: crypto.SHA512}, true
	default:
		return nil, false
	}
}

// StandardClaims are standard JWT claims with an OpenStor "accessKey" field.
// The fields and JSON encoding remain wire-compatible with existing tokens.
type StandardClaims struct {
	AccessKey string `json:"accessKey,omitempty"`
	Issuer    string `json:"iss,omitempty"`
	Subject   string `json:"sub,omitempty"`
	Audience  string `json:"aud,omitempty"`
	ExpiresAt int64  `json:"exp,omitempty"`
	NotBefore int64  `json:"nbf,omitempty"`
	IssuedAt  int64  `json:"iat,omitempty"`
	ID        string `json:"jti,omitempty"`
}

func numericDate(seconds int64) *jwtgo.NumericDate {
	if seconds == 0 {
		return nil
	}
	return jwtgo.NewNumericDate(time.Unix(seconds, 0))
}

func (c *StandardClaims) GetExpirationTime() (*jwtgo.NumericDate, error) {
	if c == nil {
		return nil, nil
	}
	return numericDate(c.ExpiresAt), nil
}
func (c *StandardClaims) GetIssuedAt() (*jwtgo.NumericDate, error) {
	if c == nil {
		return nil, nil
	}
	return numericDate(c.IssuedAt), nil
}
func (c *StandardClaims) GetNotBefore() (*jwtgo.NumericDate, error) {
	if c == nil {
		return nil, nil
	}
	return numericDate(c.NotBefore), nil
}
func (c *StandardClaims) GetIssuer() (string, error) {
	if c == nil {
		return "", nil
	}
	return c.Issuer, nil
}
func (c *StandardClaims) GetSubject() (string, error) {
	if c == nil {
		return "", nil
	}
	return c.Subject, nil
}
func (c *StandardClaims) GetAudience() (jwtgo.ClaimStrings, error) {
	if c == nil || c.Audience == "" {
		return nil, nil
	}
	return jwtgo.ClaimStrings{c.Audience}, nil
}

// NewStandardClaims initializes standard OpenStor claims.
func NewStandardClaims() *StandardClaims { return &StandardClaims{} }

// SetIssuer sets issuer for these claims.
func (c *StandardClaims) SetIssuer(issuer string) { c.Issuer = issuer }

// SetAudience sets audience for these claims.
func (c *StandardClaims) SetAudience(aud string) { c.Audience = aud }

// SetExpiry sets expiry in unix epoch seconds.
func (c *StandardClaims) SetExpiry(t time.Time) { c.ExpiresAt = t.Unix() }

// SetAccessKey sets access key as JWT subject and "accessKey" field.
func (c *StandardClaims) SetAccessKey(accessKey string) {
	c.Subject = accessKey
	c.AccessKey = accessKey
}

// Valid validates standard claims and the required OpenStor access key/subject.
func (c *StandardClaims) Valid() error {
	if err := jwtgo.NewValidator().Validate(c); err != nil {
		return err
	}
	if c.AccessKey == "" && c.Subject == "" {
		return fmt.Errorf("%w: accessKey/sub missing", jwtgo.ErrTokenInvalidClaims)
	}
	return nil
}

// MapClaims is the map-backed claims type with the legacy AccessKey field.
type MapClaims struct {
	AccessKey string `json:"accessKey,omitempty"`
	jwtgo.MapClaims
}

func (c *MapClaims) GetAccessKey() string {
	if c == nil {
		return ""
	}
	return c.AccessKey
}

func NewMapClaims() *MapClaims {
	return &MapClaims{MapClaims: jwtgo.MapClaims{}}
}

func (c *MapClaims) Lookup(key string) (value string, ok bool) {
	if c == nil {
		return "", false
	}
	vinterface, ok := c.MapClaims[key]
	if ok {
		value, ok = vinterface.(string)
	}
	return
}

func (c *MapClaims) SetExpiry(t time.Time) { c.MapClaims["exp"] = t.Unix() }

func (c *MapClaims) SetAccessKey(accessKey string) {
	c.MapClaims["sub"] = accessKey
	c.MapClaims["accessKey"] = accessKey
	c.AccessKey = accessKey
}

func (c *MapClaims) VerifyIssuer(cmp string, req bool) bool {
	issuer, err := c.GetIssuer()
	if err != nil {
		return false
	}
	if issuer == "" {
		return !req
	}
	return issuer == cmp
}

func (c *MapClaims) VerifyAudience(cmp string, req bool) bool {
	aud, err := c.GetAudience()
	if err != nil {
		return false
	}
	if len(aud) == 0 {
		return !req
	}
	for _, value := range aud {
		if value == cmp {
			return true
		}
	}
	return false
}

func (c *MapClaims) VerifyExpiresAt(cmp int64, req bool) bool {
	expires, err := c.GetExpirationTime()
	if err != nil {
		return false
	}
	if expires == nil {
		return !req
	}
	return expires.Unix() >= cmp
}

func (c *MapClaims) VerifyIssuedAt(cmp int64, req bool) bool {
	issued, err := c.GetIssuedAt()
	if err != nil {
		return false
	}
	if issued == nil {
		return !req
	}
	return issued.Unix() <= cmp
}

func (c *MapClaims) VerifyNotBefore(cmp int64, req bool) bool {
	notBefore, err := c.GetNotBefore()
	if err != nil {
		return false
	}
	if notBefore == nil {
		return !req
	}
	return notBefore.Unix() <= cmp
}

func (c *MapClaims) Valid() error {
	if err := jwtgo.NewValidator().Validate(jwtgo.MapClaims(c.MapClaims)); err != nil {
		return err
	}
	if c.AccessKey == "" {
		return fmt.Errorf("%w: accessKey/sub missing", jwtgo.ErrTokenInvalidClaims)
	}
	return nil
}

func (c *MapClaims) Map() map[string]interface{} {
	if c == nil {
		return nil
	}
	return c.MapClaims
}

func (c *MapClaims) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.MapClaims)
}

func malformedError(inner error) error {
	return fmt.Errorf("%w: %v", jwtgo.ErrTokenMalformed, inner)
}

func ParseWithStandardClaims(tokenStr string, claims *StandardClaims, key []byte) error {
	if key == nil {
		return fmt.Errorf("%w: no key was provided", jwtgo.ErrTokenUnverifiable)
	}
	buf := make([]byte, base64.RawURLEncoding.DecodedLen(len(tokenStr))+32)
	signer, err := ParseUnverifiedStandardClaims(tokenStr, claims, buf)
	if err != nil {
		return err
	}
	i := strings.LastIndex(tokenStr, ".")
	if i < 0 {
		return jwtgo.ErrTokenSignatureInvalid
	}
	n, err := base64Decode(tokenStr[i+1:], buf)
	if err != nil {
		return err
	}
	hasher := hmac.New(signer.Hash.New, key)
	hasher.Write([]byte(tokenStr[:i]))
	if !hmac.Equal(buf[:n], hasher.Sum(nil)) {
		return jwtgo.ErrTokenSignatureInvalid
	}
	if claims.AccessKey == "" && claims.Subject == "" {
		return fmt.Errorf("%w: accessKey/sub missing", jwtgo.ErrTokenInvalidClaims)
	}
	return claims.Valid()
}

type jwtHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

func ParseUnverifiedStandardClaims(tokenString string, claims *StandardClaims, buf []byte) (*SigningMethodHMAC, error) {
	if strings.Count(tokenString, ".") != 2 {
		return nil, jwtgo.ErrTokenSignatureInvalid
	}
	i := strings.Index(tokenString, ".")
	j := strings.LastIndex(tokenString, ".")
	n, err := base64Decode(tokenString[:i], buf)
	if err != nil {
		return nil, malformedError(err)
	}
	header := jwtHeader{}
	jsonCodec := jsoniter.ConfigCompatibleWithStandardLibrary
	if err = jsonCodec.Unmarshal(buf[:n], &header); err != nil {
		return nil, malformedError(err)
	}
	n, err = base64Decode(tokenString[i+1:j], buf)
	if err != nil {
		return nil, malformedError(err)
	}
	if err = jsonCodec.Unmarshal(buf[:n], claims); err != nil {
		return nil, malformedError(err)
	}
	signer, ok := signingMethod(header.Algorithm)
	if ok {
		return signer, nil
	}
	return nil, fmt.Errorf("%w: signing method (%s) is unavailable", jwtgo.ErrTokenUnverifiable, header.Algorithm)
}

func ParseWithClaims(tokenStr string, claims *MapClaims, fn func(*MapClaims) ([]byte, error)) error {
	if fn == nil {
		return fmt.Errorf("%w: no Keyfunc was provided", jwtgo.ErrTokenUnverifiable)
	}
	buf := make([]byte, base64.RawURLEncoding.DecodedLen(len(tokenStr))+32)
	signer, err := ParseUnverifiedMapClaims(tokenStr, claims, buf)
	if err != nil {
		return err
	}
	i := strings.LastIndex(tokenStr, ".")
	if i < 0 {
		return jwtgo.ErrTokenSignatureInvalid
	}
	n, err := base64Decode(tokenStr[i+1:], buf)
	if err != nil {
		return err
	}
	var ok bool
	claims.AccessKey, ok = claims.Lookup("accessKey")
	if !ok {
		claims.AccessKey, ok = claims.Lookup("sub")
		if !ok {
			return fmt.Errorf("%w: accessKey/sub missing", jwtgo.ErrTokenInvalidClaims)
		}
	}
	key, err := fn(claims)
	if err != nil {
		return err
	}
	hasher := hmac.New(signer.Hash.New, key)
	hasher.Write([]byte(tokenStr[:i]))
	if !hmac.Equal(buf[:n], hasher.Sum(nil)) {
		return jwtgo.ErrTokenSignatureInvalid
	}
	return claims.Valid()
}

// base64Decode returns the bytes represented by the base64 string s.
func base64Decode(s string, buf []byte) (int, error) {
	return base64.RawURLEncoding.Decode(buf, []byte(s))
}

// ParseUnverifiedMapClaims - WARNING: Don't use this method unless you know what you're doing
//
// This method parses the token but doesn't validate the signature. It's only
// ever useful in cases where you know the signature is valid (because it has
// been checked previously in the stack) and you want to extract values from
// it.
func ParseUnverifiedMapClaims(tokenString string, claims *MapClaims, buf []byte) (*SigningMethodHMAC, error) {
	if strings.Count(tokenString, ".") != 2 {
		return nil, jwtgo.ErrTokenSignatureInvalid
	}

	i := strings.Index(tokenString, ".")
	j := strings.LastIndex(tokenString, ".")

	n, err := base64Decode(tokenString[:i], buf)
	if err != nil {
		return nil, malformedError(err)
	}

	var header = jwtHeader{}
	var json = jsoniter.ConfigCompatibleWithStandardLibrary
	if err = json.Unmarshal(buf[:n], &header); err != nil {
		return nil, malformedError(err)
	}

	n, err = base64Decode(tokenString[i+1:j], buf)
	if err != nil {
		return nil, malformedError(err)
	}

	if err = json.Unmarshal(buf[:n], &claims.MapClaims); err != nil {
		return nil, malformedError(err)
	}

	signer, ok := signingMethod(header.Algorithm)
	if ok {
		return signer, nil
	}
	return nil, fmt.Errorf("%w: signing method (%s) is unavailable", jwtgo.ErrTokenUnverifiable, header.Algorithm)
}
