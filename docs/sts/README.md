# OpenStor STS

OpenStor supports temporary credentials through the S3 STS API:

- `AssumeRoleWithWebIdentity` and `AssumeRoleWithClientGrants` with OIDC providers configured under `identity_openid`
- Native `AssumeRole`

Configure OIDC and the OpenStor server first, then use the STS endpoint described in [OpenID identity providers](../security/README.md) or [Client Grants](client-grants.md). Configure native IAM users, groups, and policies with the Admin API at `/openstor/admin/v3/...` or `openstor-cli admin`.

`AssumeRoleWithLDAPIdentity` is removed. Requests with that action are rejected with HTTP 400 `InvalidParameterValue`. Gateway and etcd-based STS documentation is historical and not part of OpenStor.
