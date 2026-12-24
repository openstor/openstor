// MinIO Cloud Storage, (C) 2020 MinIO, Inc.
// Modifications and additions (C) 2025-2026 soulteary, https://github.com/openstor/openstor
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !fips
// +build !fips

package openid

import (
	"crypto"

	jwtgo "github.com/golang-jwt/jwt/v5"

	// Needed for SHA3 to work - See: https://golang.org/src/crypto/crypto.go?s=1034:1288
	_ "golang.org/x/crypto/sha3" // There is no SHA-3 FIPS-140 2 compliant implementation
)

func init() {
	rs3256 := &jwtgo.SigningMethodRSA{Name: "RS3256", Hash: crypto.SHA3_256}
	jwtgo.RegisterSigningMethod(rs3256.Alg(), func() jwtgo.SigningMethod {
		return rs3256
	})

	rs3384 := &jwtgo.SigningMethodRSA{Name: "RS3384", Hash: crypto.SHA3_384}
	jwtgo.RegisterSigningMethod(rs3384.Alg(), func() jwtgo.SigningMethod {
		return rs3384
	})

	rs3512 := &jwtgo.SigningMethodRSA{Name: "RS3512", Hash: crypto.SHA3_512}
	jwtgo.RegisterSigningMethod(rs3512.Alg(), func() jwtgo.SigningMethod {
		return rs3512
	})
}
