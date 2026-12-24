# OpenStor server-side encryption

OpenStor supports local server-side encryption only:

- **SSE-C**: the client supplies an AES-256 customer key in the request headers, with its MD5 checksum. The key is never persisted.
- **SSE-S3 (`AES256`)**: the server encrypts objects with a local object key wrapped by the local master key configured through `OPENSTOR_KMS_MASTER_KEY` (`KEY_ID:64_HEX_CHARS`). Bucket default encryption accepts only `AES256`.

SSE-KMS and external KMS connectors (Vault, KES, or other services) are removed. Requests using `aws:kms`, any `aws:kms:*` variant, unknown algorithms, or KMS-only headers such as `X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id` and `X-Amz-Server-Side-Encryption-Context` are rejected with `501 NotImplemented` before any object or metadata write. KMS fields in POST policy forms and bucket default encryption are rejected the same way.

OpenStor also uses the local master key to envelope-encrypt remote bucket-target metadata. AWS SigV4 is the only supported request signature version.
