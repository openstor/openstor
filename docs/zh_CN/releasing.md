# 发布 OpenStor

OpenStor 发布使用不可变 UTC 时间戳标签 `RELEASE.YYYY-MM-DDTHH-MM-SSZ`。发布流程逐步构建经验证的稳定草稿、由人工发布未改变且通过验收的字节，并按需分别执行稳定版推广。草稿、发布和推广共享 `openstor-cli-stable-promotion` 并发锁，发布和推广必须人工触发。

1. 准备：更新 `RELEASE_NOTES.md`。`release-notes.py` 从选定的标签提交读取说明，并将相对 Markdown 链接绑定到该提交；不使用自动 PR/提交摘要，也不追加历史迁移公告。要求目标提交上的 `go.yml`、`codeql.yml` 和发布检查成功。
2. 构建草稿：`prepare-release-tag.py` 创建标签并触发 `release.yml`。流程构建四个平台（`linux/amd64`、`linux/arm64`、`darwin/arm64`、`windows/amd64`）二进制和校验和，进行 Linux amd64 冒烟测试，拒绝覆盖已有版本镜像，推送固定版本 Linux amd64/arm64 镜像并校验 GHCR 摘要，记录 `release-manifest.json` 与镜像摘要，上传草稿后重新下载并逐字节核对。
3. 打包验收与发布：对实际的 OpenStor CLI 与 OpenStor 草稿标签运行 OpenStor CLI 仓库 main 分支的 `console-release-acceptance.yml`，审核运行、资产/程序/镜像身份、当前 profile 和摘要。随后在 `publish-release.yml` 手动提供 `tag`、`acceptance_run_id` 与 `attestation_sha256`；`release-stage.py publish` 校验草稿字节、镜像摘要和已发布的 CLI 配对，不重新构建或替换资产，也不更新 latest。
4. 稳定版推广：对已验证的已发布稳定版本单独运行 Stable release promotion。仅允许最新时间戳稳定版更新 `latest`；先校验并更新镜像摘要别名，再更新 GitHub latest。
5. 核验：检查四个二进制、`openstor-<tag>-checksums.txt`、`release-manifest.json`、发布说明和源/镜像身份。清单不是签名。可用 `docker run --rm "ghcr.io/openstor/openstor:$TAG" --version` 检查版本；启动和 S3 检查需配置 `OPENSTOR_ROOT_USER` 与 `OPENSTOR_ROOT_PASSWORD`。详见[容器凭据](../../README_DOCKER_SECURITY.md)和 [OpenStor CLI 打包验收](https://github.com/openstor/openstor-cli/blob/main/docs/console-release-acceptance.md)。

失败时重跑原工作流的失败任务以复用镜像输出；不得覆盖部分已发布的版本镜像。已验收字节变化必须使用新标签并重新验收；不得修改验收摘要或放宽校验。历史无清单版本被拒绝，非时间戳标签不参与 latest 排序。
