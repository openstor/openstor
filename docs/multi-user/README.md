# OpenStor Multi-user Quickstart Guide

OpenStor supports long-term IAM users in addition to the root credentials supplied at startup. A new user has no S3 permissions until a policy is attached directly or through an enabled group. This guide uses [OpenStor CLI](https://github.com/openstor/openstor-cli) to create users, groups and policies.

## Prerequisites

- Install [OpenStor](../../README.md) and the current [OpenStor CLI](https://github.com/openstor/openstor-cli).
- Use root credentials, or an IAM account authorized for the corresponding administration operations.
- For gateway IAM or federation, see the [etcd guide](../sts/README.md). Available administration operations depend on the gateway backend and its configuration.

The examples use a single listener on port 9000. Configure an administrator alias:

```sh
openstor-cli alias set myopenstor http://localhost:9000 "$OPENSTOR_ROOT_USER" "$OPENSTOR_ROOT_PASSWORD" --api S3v4 --path on
```

If the server has a separate Admin listener on port 9001 via `--console-address`, add `--admin-url http://localhost:9001` when setting the alias, using the actual deployment address. The management URL is a root URL without `/openstor/` or `/openstor/admin/v3`. Configure S3/Admin CA trust separately when needed. This is an Admin endpoint; browser access uses the standalone [OpenStor Console](https://github.com/openstor/openstor-cli/blob/main/docs/console.md). OpenStor CLI uses OpenStor's `/openstor/admin/v3` management protocol.

## Create a user with a policy

The built-in S3 policies are `writeonly`, `readonly` and `readwrite`; they apply across all buckets. `diagnostics` grants selected administration diagnostics, and `consoleAdmin` grants all administration and S3 operations. Use a custom policy when access should be limited to one bucket or prefix.

Create `getonly.json`. This policy permits object downloads from `my-bucketname`; it does not permit listing the bucket or uploading objects.

```sh
cat > getonly.json <<'EOF'
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": ["s3:GetObject"],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::my-bucketname/*"]
    }
  ]
}
EOF
```

Upload the policy, create the user, and attach the policy:

```sh
openstor-cli admin policy add myopenstor getonly getonly.json
export OPENSTOR_TEST_USER_PASSWORD="$(openssl rand -hex 32)"
# Save this password in your secret store before creating the account.
openstor-cli admin user add myopenstor newuser "$OPENSTOR_TEST_USER_PASSWORD"
openstor-cli admin policy set myopenstor getonly user=newuser
```

Restore `OPENSTOR_TEST_USER_PASSWORD` from the saved value when using another shell. To test downloading, first create the bucket and an object using the administrator alias:

```sh
openstor-cli mb myopenstor/my-bucketname
printf 'hello OpenStor\n' > my-objectname
openstor-cli cp my-objectname myopenstor/my-bucketname/my-objectname
openstor-cli alias set myopenstor-newuser http://localhost:9000 newuser "$OPENSTOR_TEST_USER_PASSWORD" --api S3v4 --path on
openstor-cli cat myopenstor-newuser/my-bucketname/my-objectname
```

## Create a group

```sh
openstor-cli admin group add myopenstor newgroup newuser
openstor-cli admin policy set myopenstor getonly group=newgroup
```

Policies from direct user attachments and enabled group memberships are evaluated together. Disabling a group disables access granted through that group; it does not disable its users or their directly attached policies.

## Inspect and change access

```sh
openstor-cli admin user list myopenstor
openstor-cli admin user info myopenstor newuser
openstor-cli admin group list myopenstor
openstor-cli admin group info myopenstor newgroup
```

To replace a direct policy attachment with the built-in upload policy:

```sh
openstor-cli admin policy set myopenstor writeonly user=newuser
openstor-cli admin policy set myopenstor writeonly group=newgroup
```

`writeonly` is a built-in policy. A policy named `putonly` must be created explicitly before it can be attached.

## Disable, enable and remove accounts

Disable and re-enable a user or group:

```sh
openstor-cli admin user disable myopenstor newuser
openstor-cli admin user enable myopenstor newuser
openstor-cli admin group disable myopenstor newgroup
openstor-cli admin group enable myopenstor newgroup
```

Remove the user from the group before removing the empty group and user:

```sh
openstor-cli admin group remove myopenstor newgroup newuser
openstor-cli admin group remove myopenstor newgroup
openstor-cli admin user remove myopenstor newuser
```

### Policy Variables
You can use policy variables in the *Resource* element and in string comparisons in the *Condition* element.

You can use a policy variable in the Resource element, but only in the resource portion of the ARN. This portion of the ARN appears after the 5th colon (:). You can't use a variable to replace parts of the ARN before the 5th colon, such as the service or account. The following policy might be attached to a group. It gives each of the users in the group read and write access to user-specific objects (their own "home directory") in OpenStor.

```
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": ["s3:ListBucket"],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::mybucket"],
      "Condition": {"StringLike": {"s3:prefix": ["${aws:username}/*"]}}
    },
    {
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::mybucket/${aws:username}/*"]
    }
  ]
}
```

If the user is authenticating using an STS credential which was authorized from OpenID connect we allow all `jwt:*` variables specified in the JWT specification, custom `jwt:*` or extensions are not supported.

List of policy variables for OpenID based STS.
```
"jwt:sub"
"jwt:iss"
"jwt:aud"
"jwt:jti"
"jwt:upn"
"jwt:name"
"jwt:groups"
"jwt:given_name"
"jwt:family_name"
"jwt:middle_name"
"jwt:nickname"
"jwt:preferred_username"
"jwt:profile"
"jwt:picture"
"jwt:website"
"jwt:email"
"jwt:gender"
"jwt:birthdate"
"jwt:phone_number"
"jwt:address"
"jwt:scope"
"jwt:client_id"
```

Following example shows OpenID users with read and write access to an OpenID user-specific directory (their own "home directory") in OpenStor.
```
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": ["s3:ListBucket"],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::mybucket"],
      "Condition": {"StringLike": {"s3:prefix": ["${jwt:preferred_username}/*"]}}
    },
    {
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::mybucket/${jwt:preferred_username}/*"]
    }
  ]
}
```

If the user is authenticating using an STS credential which was authorized from AD/LDAP we allow `ldap:*` variables, currently only supports `ldap:user`. Following example shows LDAP users read and write access to an LDAP user-specific directory (their own "home directory") in OpenStor.
```
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Action": ["s3:ListBucket"],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::mybucket"],
      "Condition": {"StringLike": {"s3:prefix": ["${ldap:user}/*"]}}
    },
    {
      "Action": [
        "s3:GetObject",
        "s3:PutObject"
      ],
      "Effect": "Allow",
      "Resource": ["arn:aws:s3:::mybucket/${ldap:user}/*"]
    }
  ]
}
```

#### Common information available in all requests

- *aws:CurrentTime* - This can be used for conditions that check the date and time.
- *aws:EpochTime* - This is the date in epoch or Unix time, for use with date/time conditions.
- *aws:PrincipalType* - This value indicates whether the principal is an account (Root credential), user (OpenStor user), or assumed role (STS)
- *aws:SecureTransport* - This is a Boolean value that represents whether the request was sent over TLS.
- *aws:SourceIp* - This is the requester's IP address, for use with IP address conditions. If running behind Nginx like proxies, OpenStor preserve's the source IP.

```
{
  "Version": "2012-10-17",
  "Statement": {
    "Effect": "Allow",
    "Action": "s3:ListBucket*",
    "Resource": "arn:aws:s3:::mybucket",
    "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}
  }
}
```

- *aws:UserAgent* - This value is a string that contains information about the requester's client application. This string is generated by the client and can be unreliable. You can only use this context key from `openstor-cli` or OpenStor SDKs which standardize the User-Agent string.
- *aws:username* - This is a string containing the friendly name of the current user, this value would point to STS temporary credential in `AssumeRole`ed requests, instead use `jwt:preferred_username` in case of OpenID connect and `ldap:user` in case of AD/LDAP connect. *aws:userid* is an alias to *aws:username* in OpenStor.


## Explore Further
- [OpenStor CLI usage guide](https://github.com/openstor/openstor-cli/blob/main/docs/usage.md)
- [OpenStor STS Quickstart Guide](../sts/README.md)
- [OpenStor Admin Multi-user Guide](admin/README.md)
