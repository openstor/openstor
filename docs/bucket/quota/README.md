# Bucket Quota Configuration Quickstart Guide

![quota](https://raw.githubusercontent.com/openstor/openstor/main/docs/bucket/quota/bucketquota.png)

Buckets can be configured to have one of two types of quota configuration - FIFO and Hard quota.

- `Hard` quota disallows writes to the bucket after configured quota limit is reached.
- `FIFO` quota automatically deletes oldest content until bucket usage falls within configured limit while permitting writes.

> NOTE: Bucket quotas are not supported under gateway or standalone single disk deployments.

## Prerequisites
- Install OpenStor - [OpenStor Quickstart Guide](https://github.com/openstor/openstor#quick-start).
- [Use `openstor-cli` with OpenStor Server](https://github.com/openstor/openstor-cli#readme)

## Set bucket quota configuration

### Set a hard quota of 1GB for a bucket `mybucket` on OpenStor object storage:

```sh
$ openstor-cli admin bucket quota myopenstor/mybucket --hard 1gb
```

### Set FIFO quota of 5GB for a bucket "mybucket" on OpenStor to allow automatic deletion of older content to ensure bucket usage remains within 5GB

```sh
$ openstor-cli admin bucket quota myopenstor/mybucket --fifo 5gb
```

### Verify the quota configured on `mybucket` on OpenStor

```sh
$ openstor-cli admin bucket quota myopenstor/mybucket
```

### Clear bucket quota configuration for `mybucket` on OpenStor

```sh
$ openstor-cli admin bucket quota myopenstor/mybucket --clear
```
