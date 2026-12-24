# OpenStor 桶通知

OpenStor 仅支持 **Webhook** 持久桶通知。使用 `notify_webhook` 配置或 `OPENSTOR_NOTIFY_WEBHOOK_*` 环境变量配置部署级 Webhook 目标，然后把桶通知规则绑定到目标 ARN。

事件通知消息采用标准 S3 `Records` JSON 结构；`eventSource` 为 `openstor:s3`。ARN 使用 OpenStor 命名空间，例如 `arn:openstor:sqs::1:webhook`。

使用 `openstor-cli admin config set` 或 `/openstor/admin/v3/...` 配置 Webhook 目标。Webhook 目标支持 endpoint、可选授权令牌、mTLS 客户端证书/私钥，以及持久队列目录与队列上限。

```sh
openstor-cli admin config set local/ notify_webhook:1 \
  enable=on endpoint="https://webhook.example/openstor/events" \
  auth_token="replace-with-secret" queue_dir="" queue_limit="0"
```

`listen-notification` 作为 OpenStor 扩展保留，用于 `watch` 与 `mirror --watch` 工作流。Elasticsearch、MySQL、PostgreSQL、Redis 等通知目标已从 OpenStor 移除。
