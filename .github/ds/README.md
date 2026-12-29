# DS 镜像发布与手动部署

流程仅用于 `DSLZL/new-api`。官方来源为 `QuantumNous/new-api`。工作流从默认分支读取受信任的协调脚本。变更工作流或特权脚本时应先审查差异，限制主分支写入者，禁止未审核代码访问发布环境。

## 首发前检查

1. 验证 `main` 包含已验收的 `819d5665d`，逐项审查之后的 DS 差异。以 GitHub 仓库变量 `DS_BOOTSTRAP_SHA` 记录最终完整 SHA。上游 `v1.0.0-rc.53` 的首发基准包含两个已纳入的后续官方提交与 fork 的 Waffo 改动。首发前不得合入其他上游代码。
2. `DS_MODE` 未设置时不运行。设为 `stage` 后，从 `main` 推送或手动启动 `DS releases`。检查 Linux 的前后端全量测试、SQLite、MySQL、PostgreSQL 的实际运行结果及两种原生平台的启动验证。该模式不写 Git 引用、包或发布记录，定时事件跳过。保留同一成功运行的 `oci-amd64` 和 `oci-arm64`，核实归档、平台、来源、版本、提交、SBOM 与构建证明。

   `DS_ROLLBACK_RUN` 指向同一上游版本下已验收且保有两种归档的上一次暂存运行。`rehearse` 在只读运行器内启动回环注册表，复用正式组装函数核对两种架构，验证一次性签名并拒绝错误公钥，随后用隔离 Compose 升级和回滚。一次性密钥只用于本机演练，不作为正式签名信任根。
3. 存储或迁移变更要在真实三库复核。依照项目规则留存各库版本、命令、新建和从最新发布版升级的结果，至少两次启动，验证数据、约束、索引和幂等性。涉及共享日志路径时单独验证日志库。只有审查这些证据后，维护者才可将 `DS_MIGRATION_REVIEWED_TREE` 设为该候选的 `git rev-parse HEAD^{tree}`。输入变化后重新验证。三库的自动测试始终执行。
4. 在 fork 设置中保留 `ci.yml`，停用继承的 Docker、Electron、Release 和 GitCode 发布任务，复核新增工作流。为 `upstream-sync` 环境只允许受保护的 `main` 分支。将现有 App 安装授权给本仓库，在该环境设置变量 `UPSTREAM_SYNC_APP_ID` 和密钥 `UPSTREAM_SYNC_APP_PRIVATE_KEY`。令牌只给当前仓库内容及 PR 写权限，工作流变更需人工处理。不要把私钥交给候选测试。

配置 App 后，可以从 `main` 运行 `DS releases` 并只勾选 `check_app`。这条路径只验证短期令牌的仓库范围和 PR 访问能力，不运行发布作业。

## 同名包的一次性切换

此步骤由有权操作该包的维护者在单独批准的维护窗口执行，常规工作流没有整包重置操作。核对原包所有者、ID、关联、下载限制、现有使用者和所有写入路径。停写后备份标签、清单、层、签名和证明，在独立位置验证匿名拉取和恢复。任一项无法证明时保留原包。

经授权才解除旧包的关联并删除确认过的旧包，保留旧仓库。以已核对的暂存 OCI 内容在原名称下建立公开的新包，验证来源为本 fork、双架构拉取、摘要和管理权限。名称复用后不能假设平台能恢复原包。失败时暂停，使用已演练的独立副本，不得自动重删同名包。

在受保护环境中写入 `DS_PACKAGE_ID` 和首发 `DS_STAGED_RUN`。仅在已验收新包和 App 权限后将仓库 `DS_MODE` 设为 `live`。首次手动运行沿用同一提交的暂存产物。检查原生清单和索引签名、匿名拉取、首发 Git 标签与 Release、`ds-status/status.json`。首次之后每小时第 17 分钟检查官方 Latest，另须确认一次真实定时事件。

### 恢复旧版固定引用

切换前从使用方记录完整索引摘要。旧标签可从备份的 `versions.json` 查回当时的摘要。恢复时使用独立注册表，逐项还原并回读清单、内容对象、签名标签和证明，保留原始字节。在运维机将 `RECOVERY_IMAGE` 设为已恢复的镜像路径，将 `OLD_INDEX` 设为含 `sha256:` 的旧索引摘要。先核对摘要和两个平台，再按实际需要改动使用方的镜像地址。

```sh
set -eu
ref="${RECOVERY_IMAGE:?}@${OLD_INDEX:?}"
test "$(crane digest "$ref")" = "$OLD_INDEX"
crane manifest "$ref" | jq -e '[.manifests[].platform | select(.os == "linux") | .architecture] | unique == ["amd64","arm64"]'
```

使用方必须能访问恢复地址并验证原签名。若恢复注册表只在运维机回环地址监听，先复制到用户可达的独立仓库，迁移对应的签名和证明并再次核验。将 Compose 的 `image` 固定到该路径和原索引摘要，按下文执行数据兼容性检查和手动回退。不要让恢复流程改写新包的 `latest`。

## 维护与恢复

- 每个待验证的提交并行运行一个 Go 任务和三个 Vitest 分片。Go 任务先检查前端类型并构建嵌入资源，再验证四个 Go 模块和三种数据库。分片使用最近的 `ds-web-times` 耗时记录分配文件，新文件或无记录时按大小估算。排查时下载对应的 `verify-candidate-*` 或 `verify-baseline-*` 报告。所有分片必须来自预期提交，并且完整测试清单中的每个文件都恰好执行一次。
- 冲突、测试保护或特权改动会产生一份修复 PR。保留双方提交，在修复分支解决冲突，审核变更并移除临时 `.github/ds-repair.json`（如有）。使用保留历史的合并，单独关闭 PR 不会解除阻塞。通过后重新获取最新目标。
- 临时故障查看 Actions 日志及 `attempt`。当 `pending` 存在时，校验登记的目标和旧指向，禁止手动移标或清理。重新运行将先处理未完成的发布。状态未知时可固定为上一份成功记录的摘要。
- 保留每个上游版本的首发、最终与最近十份成功构建，保护共享清单和签名。清理默认仅预览，检查清单及权限后才可将环境变量 `DS_CLEANUP` 设为 `enabled`。身份、分页或引用不确定时停止。移除 `DS_MODE` 可停止后续自动运行。

## 生产由运维人员手动升级

在生产自己的 Compose 覆盖配置中使用下列镜像。保留原服务配置、网络、数据与日志挂载。

```yaml
services:
  new-api:
    image: ghcr.io/dslzl/new-api:latest
```

先记录在用索引摘要、版本和完整提交，验证数据备份和迁移兼容性。用实际部署的 Compose 文件组合执行以下命令。

```sh
docker compose pull new-api
docker compose up -d --no-deps new-api
docker compose ps new-api
docker compose exec -T new-api wget -qO- http://127.0.0.1:3000/api/status
```

核对 `build_version`、`build_revision`、容器健康及拉取的索引摘要。回退时先确认旧程序可读当前数据，再将覆盖配置固定为 `ghcr.io/dslzl/new-api@sha256:<已验证的索引摘要>`，重新拉取、重建和检查。数据库如需恢复须单独按备份流程执行。CI 不连接生产服务器。
