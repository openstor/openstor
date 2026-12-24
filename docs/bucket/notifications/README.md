# OpenStor bucket notifications

OpenStor supports persistent bucket notifications with **Webhook** targets only. Configure deployment-level Webhook targets with `notify_webhook` settings or `OPENSTOR_NOTIFY_WEBHOOK_*` environment variables, then attach bucket notification rules to the target ARN.

Event notifications use the standard S3 `Records` JSON structure; OpenStor sets `eventSource` to `openstor:s3`. Target ARNs use the OpenStor namespace, for example `arn:openstor:sqs::1:webhook`.

Use `openstor admin config set` (or the Admin API at `/openstor/admin/v3/...`) to configure `notify_webhook` targets. The Webhook target supports endpoint, optional authorization token, client certificate/key for mTLS, and a persistent queue directory/limit for retrying delivery.

```sh
openstor admin config set local/ notify_webhook:1 \
  enable=on endpoint="https://webhook.example/openstor/events" \
  auth_token="replace-with-secret" queue_dir="" queue_limit="0"
```

Ephemeral `listen-notification` is also available as an OpenStor extension for `watch` and `mirror --watch` workflows. Other notification targets (Elasticsearch, MySQL, PostgreSQL, Redis) are not part of OpenStor.
