# OpenStor 文档

[项目 README](../../README_zh_CN.md) · [English](../documentation.md)

OpenStor 是服务端；[OpenStor CLI 与 Console](https://github.com/openstor/openstor-cli) 提供命令行与浏览器操作，[OpenStor SDK](https://github.com/openstor/openstor-sdk) 是 Go S3 客户端。

## 部署与运维

- [Docker 指南](docker/README.md)
- [纠删码](erasure/README.md)与[分布式部署](../distributed/README.md)
- [服务限制](openstor-limits.md)

## 身份、加密与对象功能

- [用户与 IAM](../multi-user/README.md)、[管理接口](../multi-user/admin/README.md)、[临时凭据（STS）](../sts/README.md)
- [服务端加密](../security/README.md)：仅本地 SSE-S3 与 SSE-C
- [桶通知](../bucket/notifications/README.md)（仅 Webhook）与[复制](../bucket/replication/README.md)
- [版本管理](../bucket/versioning/README.md)、[生命周期](../bucket/lifecycle/README.md)、[保留策略](../bucket/retention/README.md)、[配额](../bucket/quota/README.md)
- [压缩](../compression/README.md)与 [ILM 远端层](../bucket/lifecycle/README.md)

历史发布与评审记录保留在 `docs/releases/`、`docs/history/` 等目录中，不进入当前导航或发布归档。
