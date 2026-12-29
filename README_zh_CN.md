<div align="center">

[![OpenStor — S3-compatible object storage](./.github/openstor-banner.svg)](https://github.com/openstor/openstor)

# OpenStor

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8.svg?logo=go&logoColor=white)](./go.mod)
[![Go checks](https://github.com/openstor/openstor/actions/workflows/go.yml/badge.svg)](https://github.com/openstor/openstor/actions/workflows/go.yml)
[![Release](https://github.com/openstor/openstor/actions/workflows/release.yml/badge.svg)](https://github.com/openstor/openstor/actions/workflows/release.yml)

English · [简体中文](./README_zh_CN.md)

</div>

OpenStor 是独立维护的 S3 兼容对象存储服务端。

它提供 FS 与 Erasure 后端、静态端点的分布式 Erasure、多个 Server Pools、仅使用 AWS SigV4 的标准 S3、版本管理、Object Lock、基础 lifecycle 与 `<Days>` `RestoreObject`、Admin v3、原生 IAM、service accounts、OIDC、Replication、ILM 远端层、仅 Webhook 的持久通知、`listen-notification`，以及本地 SSE-S3/SSE-C 加密。

OpenStor 是基于 Apache 许可对象存储代码重建的 greenfield 项目，与 any upstream project 无关联，也未获得其认可或赞助。原始版权声明与归属保留在 [`LICENSE`](./LICENSE)、[`NOTICE`](./NOTICE) 和 [`CREDITS`](./CREDITS)。

## 快速开始

设置非默认凭据后，用 Docker 启动单节点服务：

```sh
export OPENSTOR_ROOT_USER=openstor-admin
OPENSTOR_ROOT_PASSWORD="$(openssl rand -hex 32)"
export OPENSTOR_ROOT_PASSWORD
docker run --rm \
  -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001 \
  -e OPENSTOR_ROOT_USER -e OPENSTOR_ROOT_PASSWORD \
  -v /mnt/data:/data \
  ghcr.io/openstor/openstor:latest server --admin-address ":9001" /data
```

端口 `9000` 提供 S3 API，拆分监听时端口 `9001` 提供 Admin API。S3 API 只接受 AWS SigV4。

## 安装

### Docker

服务端容器镜像发布为 `ghcr.io/openstor/openstor`。

```sh
docker pull ghcr.io/openstor/openstor:latest
```

挂载本地数据目录：

```sh
docker run --rm \
  -p 127.0.0.1:9000:9000 \
  -e OPENSTOR_ROOT_USER -e OPENSTOR_ROOT_PASSWORD \
  -v /mnt/data:/data \
  ghcr.io/openstor/openstor:latest server /data
```

启动前请设置已保存的 `OPENSTOR_ROOT_USER` 与 `OPENSTOR_ROOT_PASSWORD`。密钥文件、非 root Compose 配置和容器安全说明见 [Docker 安全说明](./README_DOCKER_SECURITY.md)。

### 源码构建

安装 Git、Make 与 Go 1.27.5 或更新版本，然后构建运行：

```sh
git clone https://github.com/openstor/openstor.git
cd openstor
make build
mkdir -p "$HOME/openstor-data"
./openstor server "$HOME/openstor-data"
```

发布二进制命名为 `openstor-<os>-<arch>`，并通过 `openstor-<TAG>-checksums.txt` 校验。

## 配置

### 管理监听器

默认情况下 S3 API 与 Admin API 共用 `--address` 绑定的监听器。使用 `--admin-address` 可把 Admin API 暴露到独立监听器。

```sh
openstor server --address ":9000" --admin-address ":9001" /data
```

管理监听器提供 `/openstor/admin/v3/...`。浏览器访问由独立的 [OpenStor Dashboard](https://github.com/openstor/dashboard) 仓库中的 `dashboard` 应用提供；服务端不内嵌 Web UI。

### 为 Admin 监听器使用独立 TLS 证书

S3 监听器与管理监听器可以使用独立 TLS 密钥对和 CA 信任。

- S3 监听器始终使用 `--certs-dir`；管理监听器在提供 `--admin-certs-dir` 时使用独立证书。

```sh
openstor server \
  --address ":9000" \
  --admin-address ":9001" \
  --certs-dir /etc/openstor/certs/s3 \
  --admin-certs-dir /etc/openstor/certs/admin \
  /data
```

### 加密与拓扑

- 本地 SSE-S3 使用 `OPENSTOR_KMS_MASTER_KEY`，格式为 `KEY_ID:64_HEX_CHARS`；支持 SSE-C 与 SSE-S3（`AES256`）。
- SSE-KMS、外部 KMS 服务、Gateway 后端、LDAP、外部 OPA、SigV2、etcd/CoreDNS 联邦、Disk Cache 与非 Webhook 通知驱动均不属于 OpenStor，会被明确拒绝。
- Erasure set 包含 4–16 块磁盘；静态端点支持单机/分布式 Erasure 与多个 Server Pools。详见[纠删码](https://openstor.dev/topics/erasure/)、[分布式部署](https://openstor.dev/topics/distributed/)与[服务限制](https://openstor.dev/topics/limits/)。

## 验证

使用启动时配置的 root 凭据。其他 S3 客户端以及 OpenStor CLI/SDK 可通过 SigV4 访问 S3 端点；Admin 操作使用 `/openstor/admin/v3/...`。

- [OpenStor CLI](https://github.com/openstor/openstor-cli)
- [OpenStor Dashboard](https://github.com/openstor/dashboard)
- [OpenStor Go SDK](https://github.com/openstor/openstor-sdk)

## 文档

- [文档索引](https://openstor.dev/topics/zh-cn/)
- [Docker 指南](https://openstor.dev/topics/docker/)
- [纠删码](https://openstor.dev/topics/erasure/)
- [分布式部署](https://openstor.dev/topics/distributed/)
- [用户与 IAM](https://openstor.dev/topics/multi-user/)
- [临时凭据（STS）](https://openstor.dev/topics/sts/)
- [Webhook 桶通知](https://openstor.dev/topics/notifications/)
- [复制](https://openstor.dev/topics/replication/)
- [版本管理](https://openstor.dev/topics/versioning/)
- [生命周期](https://openstor.dev/topics/lifecycle/)
- [保留策略](https://openstor.dev/topics/retention/)
- [安全](https://openstor.dev/topics/security/)
- [贡献指南（英文）](./CONTRIBUTING.md)
- [发布验证](https://openstor.dev/topics/releasing/)


## 贡献

欢迎通过 <https://github.com/openstor/openstor> 提交 issue 与 pull request。提交前请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。

## 许可证与来源

OpenStor 使用 [Apache License, Version 2.0](./LICENSE)。归属与第三方声明保留在 [`NOTICE`](./NOTICE) 与 [`CREDITS`](./CREDITS)。“OpenStor”是 any upstream project 的商标；OpenStor 与 any upstream project 无关联，也未获得其认可或赞助。
