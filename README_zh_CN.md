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

OpenStor 是基于 Apache 许可对象存储代码重建的 greenfield 项目，与任何上游项目均无关联，也未获得其认可或赞助。原始版权声明与归属保留在 [`LICENSE`](./LICENSE)、[`NOTICE`](./NOTICE) 和 [`CREDITS`](./CREDITS)。

## 快速开始

设置非默认凭据后，用 Docker 启动单节点服务：

```sh
export OPENSTOR_ROOT_USER=openstor-admin
OPENSTOR_ROOT_PASSWORD="$(openssl rand -hex 32)"
export OPENSTOR_ROOT_PASSWORD
docker run --rm \
  -p 127.0.0.1:9000:9000 -p 127.0.0.1:9001:9001 \
  -e OPENSTOR_ROOT_USER -e OPENSTOR_ROOT_PASSWORD \
  -e OPENSTOR_CONSOLE_PUBLIC_URL=http://127.0.0.1:9001 \
  -e OPENSTOR_CONSOLE_S3_PUBLIC_URL=http://127.0.0.1:9000 \
  -v /mnt/data:/data \
  ghcr.io/openstor/openstor:latest server --console-address ":9001" /data
```

端口 `9000` 提供 S3 API，拆分监听时端口 `9001` 提供 Admin API 与内嵌 Console。S3 API 只接受 AWS SigV4。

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

### 发布产物与 Console pin

编译之前，`buildscripts/build-release.py` 会校验所 pin 的 Console 压缩包 SHA-256、全部内嵌静态文件以及生成的资产身份文件。默认下载持久 pin URL；`--console-asset <path>` 可指定本地压缩包用于离线或预演构建。更新 pin 时，对应的 OpenStor Console 资产必须已存在于持久 release URL，并且先通过以下非修改性预检：

```sh
python3 buildscripts/fetch-console-asset.py --check --verify-extracted
```

`--check --verify-extracted` 会下载（或用 `--asset <path>` 读取）该 pin 的压缩包，校验其 SHA-256 与必需成员，并在不修改任何本地文件的前提下确认 `internal/console/web/static/` 与 `asset_identity.go` 与该压缩包逐字节一致。

服务端 draft 包含四个平台二进制、最终 manifest、完整 checksum 文件、`LICENSE`、`NOTICE`、`CREDITS`、`openstor-<TAG>-sbom.spdx.json` SBOM 以及未签名的 `openstor-<TAG>-provenance.json` in-toto/SLSA 证明。发布前，发布器会复核这些文件的 checksum、源 tag、GHCR digest 与不变的 draft 状态后原样发布。容器镜像只发布到 GHCR；不存在 Docker Hub 或三应用联合发布门禁。

Console 仓库拥有完整的前端依赖 SBOM；服务端不自行生成该清单，而是要求 pin 压缩包必须携带 `index.html`、`LICENSE`、`NOTICE`、`CREDITS`、`provenance.json`、`sbom.json`、`THIRD_PARTY_NOTICES.txt`，以及内置字体许可证 `licenses/Archivo-OFL.txt`、`licenses/Geist-OFL.txt` 与 `licenses/Geist-Mono-OFL.txt`。manifest 同时记录上游 RustFS 基线和 OpenStor Console 的 repository/tag/commit。

## 配置

### 管理监听器

`--address` 绑定的 S3 监听器提供 S3、STS、节点间 RPC、健康与指标。可选的原生管理监听器由 `--console-address` 启用，提供 `/openstor/admin/v3/...`、`/openstor/console/` 下的内嵌静态 Console、`/openstor/console/api/oidc/*` 下的 OIDC 浏览器路由，以及公开的 `/openstor/console/runtime-config.json` bootstrap。省略 `--console-address` 时不存在管理监听器，也不存在 Admin API；S3 监听器从不挂载 Admin 或 Console。

纯 HTTP 本地回环访问应把两个监听器都绑定到显式回环地址：

```sh
openstor server --address "127.0.0.1:9000" --console-address "127.0.0.1:9001" /data
```

浏览器访问使用服务端内嵌的静态 Console，不存在独立的 Console 后端。配置 `OPENSTOR_CONSOLE_PUBLIC_URL` 与 `OPENSTOR_CONSOLE_S3_PUBLIC_URL`，使其分别等于浏览器实际使用的管理源与 S3/STS 源。非回环部署两者都必须使用 HTTPS。若使用通配地址的非 TLS 监听（如 `--address ":9000" --console-address ":9001"`），服务端在两者未显式配置为字面回环 HTTP URL（例如 `http://127.0.0.1:9001` 与 `http://127.0.0.1:9000`）时会拒绝启动；缺省配置不会为非回环访问回退到回环源。

### 为管理监听器使用独立 TLS 证书

S3 监听器与管理监听器可以使用独立 TLS 密钥对。

- S3 监听器使用 `--certs-dir`；管理监听器在提供 `--console-certs-dir` 时使用独立证书，否则复用 S3 TLS 密钥对。

```sh
openstor server \
  --address ":9000" \
  --console-address ":9001" \
  --certs-dir /etc/openstor/certs/s3 \
  --console-certs-dir /etc/openstor/certs/console \
  /data
```

### 加密与拓扑

- 本地 SSE-S3 使用 `OPENSTOR_KMS_MASTER_KEY`，格式为 `KEY_ID:64_HEX_CHARS`；支持 SSE-C 与 SSE-S3（`AES256`）。
- SSE-KMS、外部 KMS 服务、Gateway 后端、LDAP、外部 OPA、SigV2、etcd/CoreDNS 联邦、Disk Cache 与非 Webhook 通知驱动均不属于 OpenStor，会被明确拒绝。
- Erasure set 包含 4–16 块磁盘；静态端点支持单机/分布式 Erasure 与多个 Server Pools。详见[纠删码](https://openstor.dev/topics/erasure/)、[分布式部署](https://openstor.dev/topics/distributed/)与[服务限制](https://openstor.dev/topics/limits/)。

## 验证

使用启动时配置的 root 凭据。其他 S3 客户端以及 OpenStor CLI/SDK 可通过 SigV4 访问 S3 端点；Admin 操作使用 `/openstor/admin/v3/...`。

- [OpenStor CLI](https://github.com/openstor/openstor-cli)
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

OpenStor 使用 [Apache License, Version 2.0](./LICENSE)。归属与第三方声明保留在 [`NOTICE`](./NOTICE) 与 [`CREDITS`](./CREDITS)。OpenStor 与任何上游项目均无关联，也未获得其认可或赞助。
