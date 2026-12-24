/*
 * MinIO Cloud Storage, (C) 2018-2019 MinIO, Inc.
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

package config

// Configuration errors
func ErrInvalidFSOSyncValue(err error) Err {
	return newErrFn(
		"Invalid O_SYNC value",
		"Please check the passed value",
		"Can only accept `on` and `off` values. To enable O_SYNC for fs backend, set this value to `on`",
	)(err)
}
func ErrOverlappingDomainValue(err error) Err {
	return newErrFn(
		"Overlapping domain values",
		"Please check the passed value",
		"OPENSTOR_DOMAIN only accepts non-overlapping domain values",
	)(err)
}
func ErrInvalidDomainValue(err error) Err {
	return newErrFn(
		"Invalid domain value",
		"Please check the passed value",
		"Domain can only accept DNS compatible values",
	)(err)
}
func ErrInvalidErasureSetSize(err error) Err {
	return newErrFn(
		"Invalid erasure set size",
		"Please check the passed value",
		"Erasure set can only accept any of [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] values",
	)(err)
}
func ErrInvalidRotatingCredentialsBackendEncrypted(err error) Err {
	return newErrFn(
		"Invalid rotating credentials",
		"Please set correct rotating credentials in the environment for decryption",
		`Detected encrypted config backend, correct old access and secret keys should be specified via environment variables OPENSTOR_ROOT_USER_OLD and OPENSTOR_ROOT_PASSWORD_OLD to be able to re-encrypt the OpenStor config, user IAM and policies with new credentials`,
	)(err)
}
func ErrInvalidCredentialsBackendEncrypted(err error) Err {
	return newErrFn(
		"Invalid credentials",
		"Please set correct credentials in the environment for decryption",
		`Detected encrypted config backend, correct access and secret keys should be specified via environment variables OPENSTOR_ROOT_USER and OPENSTOR_ROOT_PASSWORD to be able to decrypt the OpenStor config, user IAM and policies`,
	)(err)
}
func ErrMissingCredentialsBackendEncrypted(err error) Err {
	return newErrFn(
		"Credentials missing",
		"Please set your credentials in the environment",
		`Detected encrypted config backend, access and secret keys should be specified via environment variables OPENSTOR_ROOT_USER and OPENSTOR_ROOT_PASSWORD to be able to decrypt the OpenStor config, user IAM and policies`,
	)(err)
}
func ErrInvalidCredentials(err error) Err {
	return newErrFn(
		"Invalid credentials",
		"Please provide correct credentials",
		`Access key length should be at least 3, and secret key length at least 8 characters`,
	)(err)
}
func ErrEnvCredentialsMissingDistributed(err error) Err {
	return newErrFn(
		"Credentials missing",
		"Please set your credentials in the environment",
		`In distributed server mode, access and secret keys should be specified via environment variables OPENSTOR_ROOT_USER and OPENSTOR_ROOT_PASSWORD respectively`,
	)(err)
}
func ErrInvalidErasureEndpoints(err error) Err {
	return newErrFn(
		"Invalid endpoint(s) in erasure mode",
		"Please provide correct combination of local/remote paths",
		"For more information, please refer to https://github.com/openstor/openstor/blob/main/docs/erasure/README.md",
	)(err)
}
func ErrInvalidNumberOfErasureEndpoints(err error) Err {
	return newErrFn(
		"Invalid total number of endpoints for erasure mode",
		"Please provide an even number of endpoints greater or equal to 4",
		"For more information, please refer to https://github.com/openstor/openstor/blob/main/docs/erasure/README.md",
	)(err)
}
func ErrStorageClassValue(err error) Err {
	return newErrFn(
		"Invalid storage class value",
		"Please check the value",
		`OPENSTOR_STORAGE_CLASS_STANDARD: Format "EC:<Default_Parity_Standard_Class>" (e.g. "EC:3"). This sets the number of parity disks for OpenStor server in Standard mode. Objects are stored in Standard mode, if storage class is not defined in Put request
OPENSTOR_STORAGE_CLASS_RRS: Format "EC:<Default_Parity_Reduced_Redundancy_Class>" (e.g. "EC:3"). This sets the number of parity disks for OpenStor server in Reduced Redundancy mode. Objects are stored in Reduced Redundancy mode, if Put request specifies RRS storage class
Refer to the link https://github.com/openstor/openstor/tree/master/docs/erasure/storage-class for more information`,
	)(err)
}
func ErrUnexpectedBackendVersion(err error) Err {
	return newErrFn(
		"Backend version seems to be too recent",
		"Please update to the latest OpenStor version",
		"",
	)(err)
}
func ErrInvalidAddressFlag(err error) Err {
	return newErrFn(
		"--address input is invalid",
		"Please check --address parameter",
		`--address binds to a specific ADDRESS:PORT, ADDRESS can be an IPv4/IPv6 address or hostname (default port is ':9000')
	Examples: --address ':443'
		  --address '172.16.34.31:9000'
		  --address '[fe80::da00:a6c8:e3ae:ddd7]:9000'`,
	)(err)
}
func ErrInvalidFSEndpoint(err error) Err {
	return newErrFn(
		"Invalid endpoint for standalone FS mode",
		"Please check the FS endpoint",
		`FS mode requires only one writable disk path
Example 1:
   $ openstor server /data/openstor/`,
	)(err)
}
func ErrUnsupportedBackend(err error) Err {
	return newErrFn(
		"Unable to write to the backend",
		"Please ensure your disk supports O_DIRECT",
		"",
	)(err)
}
func ErrUnableToWriteInBackend(err error) Err {
	return newErrFn(
		"Unable to write to the backend",
		"Please ensure OpenStor binary has write permissions for the backend",
		`Verify if OpenStor binary is running as the same user who has write permissions for the backend`,
	)(err)
}
func ErrPortAlreadyInUse(err error) Err {
	return newErrFn(
		"Port is already in use",
		"Please ensure no other program uses the same address/port",
		"",
	)(err)
}
func ErrPortAccess(err error) Err {
	return newErrFn(
		"Unable to use specified port",
		"Please ensure OpenStor binary has 'cap_net_bind_service=+ep' permissions",
		`Use 'sudo setcap cap_net_bind_service=+ep /path/to/openstor' to provide sufficient permissions`,
	)(err)
}
func ErrSSLUnexpectedError(err error) Err {
	return newErrFn(
		"Invalid TLS certificate",
		"Please check the content of your certificate data",
		`Only PEM (x.509) format is accepted as valid public & private certificates`,
	)(err)
}
func ErrSSLUnexpectedData(err error) Err {
	return newErrFn(
		"Invalid TLS certificate",
		"Please check your certificate",
		"",
	)(err)
}
func ErrSSLNoPassword(err error) Err {
	return newErrFn(
		"Missing TLS password",
		"Please set the password to environment variable `OPENSTOR_CERT_PASSWD` so that the private key can be decrypted",
		"",
	)(err)
}
func ErrNoCertsAndHTTPSEndpoints(err error) Err {
	return newErrFn(
		"HTTPS specified in endpoints, but no TLS certificate is found on the local machine",
		"Please add TLS certificate or use HTTP endpoints only",
		"Refer to https://github.com/openstor/openstor/blob/main/docs/tls/README.md for information about how to load a TLS certificate in your server",
	)(err)
}
func ErrCertsAndHTTPEndpoints(err error) Err {
	return newErrFn(
		"HTTP specified in endpoints, but the server in the local machine is configured with a TLS certificate",
		"Please remove the certificate in the configuration directory or switch to HTTPS",
		"",
	)(err)
}
func ErrSSLWrongPassword(err error) Err {
	return newErrFn(
		"Unable to decrypt the private key using the provided password",
		"Please set the correct password in environment variable `OPENSTOR_CERT_PASSWD`",
		"",
	)(err)
}
func ErrUnexpectedError(err error) Err {
	return newErrFn(
		"Unexpected error",
		"Please report this issue at https://github.com/openstor/openstor/issues",
		"",
	)(err)
}
func ErrInvalidCompressionIncludesValue(err error) Err {
	return newErrFn(
		"Invalid compression include value",
		"Please check the passed value",
		"Compress extensions/mime-types are delimited by `,`. For eg, OPENSTOR_COMPRESS_MIME_TYPES=\"A,B,C\"",
	)(err)
}
func ErrInvalidReplicationWorkersValue(err error) Err {
	return newErrFn(
		"Invalid value for replication workers",
		"",
		"OPENSTOR_API_REPLICATION_WORKERS: should be > 0",
	)(err)
}
