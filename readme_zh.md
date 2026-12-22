# PawOps

PawOps 是一套用 Go 编写的自托管运维 MCP 系统，由控制面单二进制 `paw-cp` 和部署在每台被纳管 Linux 主机上的出站式 agent `pawd` 组成。控制面同时提供 MCP 服务端、内置 Web 控制台、agent 任务通道和客户端部署包生成能力。

**English documentation:** [readme.md](readme.md)

## 核心特性

- **节点只出站**：被纳管主机不开任何入站端口；`pawd` 通过长轮询、心跳与 `paw-cp` 通信。
- **模块化 MCP 工具**：11 个独立注册模块、42 个工具；CP 与 agent 两侧都可通过 `features` 按模块启停。
- **人工审批闸门**：非查询/破坏性 MCP 调用会在 CP 状态机中创建审批单；由人在控制台批准，调用方再用一次性 nonce 显式执行。
- **内置 Web 控制台**：单页应用，无框架、无 CDN、无外部字体；覆盖主机、脚本、进程、上传下载、客户端部署、前端/后端上线、数据库、容器、审批、事件、账号、角色、口令等视图。
- **纵深防御**：CP 侧 dispatch 统一做权限、能力、白名单与审批校验；agent 按下发白名单二次校验；结果统一脱敏并写审计；截断必须显式标记。
- **只读数据库访问**：MySQL、PostgreSQL、Oracle 查询经过 SQL 闸门与只读事务；数据源密码加密存储。
- **发布管理**：前端与后端目录/单文件上线，支持 zip 校验、每日备份、保留数量、仅最新副本回退、发布标识与控制台批量上传。
- **进程与容器管理**：控制台管理进程启停脚本；Docker/Kubernetes 只读查询。
- **单文件部署包**：按架构生成 `pawd` 部署包，内嵌一次性注册凭据，可选 systemd 脚本。

## 架构

```text
 MCP 客户端 ── Bearer token ──► /mcp      ┐
 浏览器 ────── 会话/Basic ────► /console  │
 Agent pawd ── 只出站 ────────► /v1/*     ├── paw-cp（Go 单二进制）
 管理 API ──── Basic Auth ────► /admin/*  │      ├── SQLite（modernc.org/sqlite）
 nginx TLS ───────────────────► :8443     ┘      ├── 内嵌 Web 静态资源
                                                  └── 生成的 agent 部署包

 被纳管 Linux 主机：pawd（只出站）
   ├── 长轮询领取任务 / 回报结果 / 心跳
   ├── 白名单二次校验（读、写、执行、拒绝、脚本目录）
   ├── cron / 指标 / 容器标签采集
   └── handler：fs、file、exec、script、fe、be、container、process
```

### 目录结构

```text
cmd/paw-cp/             控制面入口（init / serve / enroll）
cmd/pawd/               agent 入口
internal/module/        模块契约、纯函数闸门/白名单、modtest 测试辅助
internal/core/          共享基础设施（store、auth、rbac、approval、dispatch 等）
internal/agent/         agent 轮询、guard 与各功能执行层
internal/modules/       11 个 MCP 模块、_template、all.go 装配
internal/web/           控制台 API、会话、发布/进程/数据库/容器接口、assets/
internal/proto/         CP 与 agent 载荷结构
internal/cronparse/     crontab 解析与脚本路径/日志/参数提取
deploy/nginx-paw.conf   TLS 反向代理示例
CONTRACT.md             模块契约（v5）
FEATURES.md             英文功能清单与验证状态
readme.md               英文项目说明
AGENT.md                开发记忆与实现说明
```

## 环境要求

- Go 1.26 及以上（`go.mod` 声明 `go 1.26.11`）。
- 运行 `paw-cp` / `pawd` 的目标系统为 Linux；`Makefile` 在 POSIX shell 或 Git Bash 下运行。
- 可选：nginx 用于终止 TLS。不需要 Node.js 运行时、外部数据库或前端构建步骤。

## 快速开始

### 1. 构建

```sh
make build          # 生成 bin/paw-cp 与 bin/pawd
make packages       # 交叉编译 packages/pawd-linux-amd64 与 pawd-linux-arm64
```

### 2. 初始化并启动控制面

```sh
./bin/paw-cp init -config ./paw-cp.json -db ./paw-cp.db -listen 127.0.0.1:18443
./bin/paw-cp serve -config ./paw-cp.json
```

`init` 会创建 SQLite 数据库、执行迁移、以 `0600` 权限写入 `paw-cp.json`，并**只显示一次**管理员用户名、管理员口令与 bootstrap token。请立即保存，之后不会再次显示。不要提交 `paw-cp.json`、`paw-cp.db*` 或生成的凭据。

控制台地址为 `http://127.0.0.1:18443/console`（或通过 TLS 反向代理访问）。MCP 端点为 `/mcp`，需要在控制台「口令管理」页创建 Bearer token。

### 3. 纳管一台主机

在控制台「客户端部署」页（仅管理员）生成部署包，或用 CLI 签发一次性注册凭据：

```sh
./bin/paw-cp enroll -config ./paw-cp.json -machine-id demo-host -ttl 30m
```

生成的 tar.gz 包含：

```text
pawd
start.sh
stop.sh
```

在目标主机解压后执行 `./start.sh`。脚本会检查架构、写入 `agent.json`、使用一次性凭据向 CP 注册，并在注册成功后抹除该凭据。默认使用 `nohup` + PID 文件管理进程；部署页可选 systemd 复选框（默认不勾选），勾选后生成 systemd 服务脚本。`PAW_DIR` 为脚本/部署包所在目录。

## 配置说明

### 控制面配置（`paw-cp.json`）

| 字段 | 说明 |
|---|---|
| `listen` | CP 监听地址。未启用 TLS 时 `serve` 会强制压到 `127.0.0.1`，对外由 TLS 反向代理接入。 |
| `tls.cert`、`tls.key` | 可选，由 CP 自己终止 TLS 时使用。 |
| `db` | SQLite 数据库路径。 |
| `admin.user`、`admin.password_sha256` | 管理员兼容凭据；密码哈希同时存于 CP 数据库。 |
| `public.url`、`public.cert` | 生成 agent 部署包时写入的对外地址与证书路径（如 `https://192.0.2.10:8443`）。 |
| `packages_dir` | 存放 `pawd-linux-amd64` / `pawd-linux-arm64` 的目录（默认 `./packages`）。 |
| `db_key` | 数据库数据源密码的 AES-256-GCM 密钥，也可用环境变量 `PAW_CP_DB_KEY`。 |
| `poll_wait` | agent 长轮询等待时间，默认 `25s`，最大 `25s`。 |
| `heartbeat_interval` | agent 心跳间隔，默认 `30s`。 |
| `task_deadline` | 任务超时，默认 `10s`，最大 `30s`。 |
| `features` | 按模块名开关功能；未列出=启用，显式 `false`=关闭。 |

额外启动参数：

```sh
./bin/paw-cp serve -config ./paw-cp.json -reset-admin-password-file ./new-password.txt
```

密码文件权限应受限；新密码需符合密码策略；命令同时更新 CP 数据库与兼容配置字段，且不打印密码。

### Agent 状态文件（`agent.json`）

由节点本地生成和维护：

| 字段 | 说明 |
|---|---|
| `cp`、`caFingerprint` | 控制面地址与 CA 证书指纹。 |
| `machineId`、`secret` | 主机身份与长期注册密钥。 |
| `enrollToken` | 一次性注册凭据；注册成功后清空。 |
| `features` | agent 侧按模块开关；未列出=启用。 |
| `fileBackupKeep` | 上传下载历史副本保留数量（1–50，默认 5）。 |
| `feBackupKeep`、`feConfigs` | 前端上线保留数量与目标配置清单。 |
| `beDirBackupKeep`、`beDirConfigs` | 后端目录上线保留数量与目标配置清单。 |
| `beFileBackupKeep`、`beFileConfigs` | 后端单文件上线保留数量与目标配置清单。 |
| `processConfigs` | 进程管理配置清单。 |

涉及客户端主机的配置以主机文件为权威来源，CP 不落库。CP 侧例外：自身账号/角色/会话/token 权限、数据库数据源、容器标签，以及审计/任务/指标/cron 采集记录。

## MCP 工具与模块

所有 MCP 工具使用 Bearer 认证。Token 权限是账号菜单权限的子集，MCP 有效权限 = 账号权限 ∩ token 权限。只读工具标记 `ReadOnly=true`；非查询工具会改变状态或需要人工审批。

| 模块 | 工具 | 说明 |
|---|---|---|
| `machine` | `machine.list`、`machine.describe`、`machine.disk`、`machine.fleet_summary`、`machine.query_perms.get`、`machine.query_perms.set` | 主机/机队/磁盘/查询命令权限。`set` 为非查询，恒需审批。 |
| `fs` | `fs.stat`、`fs.list`、`fs.read`、`fs.range`、`fs.tail`、`fs.grep` | 只读文件访问，受 `paths.read` 与 `denyPaths` 约束。 |
| `metrics` | `metrics.query`、`metrics.top` | 时间窗指标查询与排名。 |
| `operation` | `operation.get`、`operation.list`、`operation.wait`、`operation.execute`、`operation.abandon` | 审批单生命周期；`execute` 与 `abandon` 非只读，但审批在建单时已完成。 |
| `exec` | `exec.run` | 非查询、破坏性；当前策略恒需人工审批。只接受白名单可执行文件与 `argv` 数组，绝不接受命令字符串。 |
| `script` | `script.cron.list`、`script.cron.set_meta`、`script.cron.run` | crontab 解析脚本列表、描述修改、重跑；两个写工具恒需审批。 |
| `file` | `file.settings.get`、`file.backups`、`file.download`、`file.upload`、`file.restore` | 上传下载、幂等跳过、每日备份与保留；上传/回退恒需审批。 |
| `fe` | `fe.config.list`、`fe.upload`、`fe.rollback` | 前端包上线；升级/回退恒需审批，且目标必须在主机配置清单中。 |
| `be` | `be.file.config.list`、`be.dir.config.list`、`be.file.upload`、`be.file.rollback`、`be.dir.upload`、`be.dir.rollback` | 后端目录/单文件上线；四个写操作恒需审批。 |
| `container` | `container.docker.query`、`container.k8s.query` | Docker/Kubernetes 只读查询；要求主机标签、`container` 能力与固定命令白名单。 |
| `db` | `db.source.list`、`db.query`、`db.explain` | 只读数据库查询；数据源 CRUD 仅在控制台。 |

### 审批流程

1. 调用需要审批的工具，CP 创建 pending 审批单并返回审批单号拒绝本次调用。
2. 人工在控制台「审批管理」页批准或拒绝。
3. 调用 `operation.execute` 执行已批准单子；使用单内固化参数与一次性 nonce。
4. 超过 30 分钟 TTL 的单子由后台 janitor 与查询前清理转为 `expired`。

审批动作不暴露为 MCP 工具，模型无法批准自己发起的请求。

## Web 控制台

内置控制台包含 6 个导航分组、14 个菜单视图与个人中心：

- **资产**：主机信息、脚本管理、进程管理、上传下载
- **部署**：客户端部署（仅管理员）
- **发布**：前端上线、后端上线
- **数据与容器**：数据库管理、容器管理
- **审计与审批**：审批管理、事件管理
- **账号与口令**：账号管理（仅管理员）、角色管理（仅管理员）、口令管理
- **个人中心**：从右上角「设置」菜单进入（个人中心、退出登录）

主要交互：

- 主机详情展示系统信息、资源曲线（默认 7 天）、实时 `df` 磁盘、白名单编辑与查询命令权限。
- 前端上线、后端上线、数据库管理、账号管理、角色管理采用按钮 + 弹窗表单。
- 发布页与上传下载使用可搜索主机 combo，列表查询为服务端模糊过滤。
- 前端上线、后端上线、进程管理均提供「单机操作 / 批量操作」页签。
- 密码框带明文/密文切换按钮；Token 权限矩阵可折叠为多列网格。
- 界面采用冷色运维工作台风格，不加载任何外部资源。

## 安全模型

- **dispatch 闸门**：工具解析 → token scope → 账号上限 → 节点能力 → 白名单预检 → 审批 → 执行 → 脱敏 → 审计。
- **fail-closed**：审计写入失败则调用作废；依赖缺失启动失败；审批未实现则拒绝；模块关闭后拒绝执行。
- **白名单**：`paths.read`、`writeRoots`、`execDirs`、`denyPaths`、`managedScriptDir`；禁止把根目录与系统常规目录设为白名单根；`denyPaths` 优先；乐观锁版本更新，节点 ack 后才算生效。
- **agent 二次校验**：每次任务按当前白名单重新校验；路径检查解析符号链接并阻止越界。
- **exec 无命令字符串**：`exec.run` 只接收可执行文件条目与参数数组；查询命令通道还需主机勾选的查询命令。
- **审批状态机**：pending/approved/rejected/expired，固化参数，一次性 nonce，30 分钟 TTL。
- **脱敏与审计**：dispatch 统一脱敏并写 append-only 审计；控制台写操作执行前写 `started`，结束后写最终结果。
- **Web 安全**：HttpOnly 会话 Cookie、CSRF 校验（拒绝跨站写请求与非 JSON/octet-stream 类型）、PBKDF2-HMAC-SHA256 密码哈希、管理员 Basic Auth 兼容。
- **传输安全**：未启用 TLS 时 CP 强制回环监听；对外用 nginx 终止 TLS（`deploy/nginx-paw.conf`）；agent 只出站。
- **数据库安全**：只读 DQL、SQL AST/词法闸门、只读事务、行/字节/超时限制、AES-256-GCM 加密数据源密码、接口不回显密码。
- **发布安全**：zip 路径校验、条目/大小限制、tar.gz 备份校验、仅最新副本回退、同主机标识唯一、批量操作不信任前端路径/脚本/标识。
- **显式截断**：所有受限结果设置 `Truncated=true`，不静默裁剪。

## 数据与备份

- CP SQLite 迁移：`core_001` 到 `core_016`（主机、注册凭据、MCP token、任务、审计、cron 条目、指标、用户、审批、传输、主机 IP、查询命令权限、cron 参数、脚本元数据、文件上传、机器标签、数据源、RBAC、多角色）。
- 模块迁移由各模块通过 `module.LoadMigrations` 加载，按模块名与序号顺序执行。
- 上传下载备份命名 `bak_<文件名>_<yyyymmdd>`，同一天最多备份一次；保留数量来自 `agent.json` 的 `fileBackupKeep`。
- 前端/后端目录上线使用 `.paw-fe/backups/`（后端目录复用同一引擎），保留 `bak_<目录名>_<yyyymmdd>.tar.gz`、`_bak`、`_rbak`；上线记录在 `.paw-fe/records/`。
- 后端单文件上线使用 `<文件名>_<yyyymmdd>` 备份，记录在 `.paw-be/records/`。

## 开发与测试

```sh
go build ./...
go vet ./...
go test ./...
gofmt -l cmd internal
```

当前测试用例：**573 个通过**。

常用 Make 目标：

```sh
make build       # 本机 bin/paw-cp 与 bin/pawd
make packages    # linux/amd64 与 linux/arm64 pawd 部署包
make test        # go test ./...
make vet         # go vet ./...
make fmt         # gofmt -l -w cmd internal
```

前端语法检查（可选）：

```sh
node -e "new Function(require('fs').readFileSync('internal/web/assets/console.js','utf8')); console.log('JS OK')"
```

新增或修改模块前先读 [CONTRACT.md](CONTRACT.md)。模块之间禁止互相 import；权限校验、脱敏与审计只在 dispatch 做；模块测试必须调用 `modtest.RunContract`。

## 使用 nginx 部署

参考 [deploy/nginx-paw.conf](deploy/nginx-paw.conf)：nginx 在 8443 终止 TLS，将 `/console`、`/mcp`、`/admin`、`/v1` 反代到回环监听的 CP。在 `paw-cp.json` 配置 `public.url` 与 `public.cert`，使生成的 agent 部署包包含正确的外网地址与证书指纹。agent 长轮询等待 25 秒、任务超时 10 秒，示例中反向代理超时为 300 秒。

## 当前状态与已知限制

- PostgreSQL 与 Oracle 路径已由单测覆盖（驱动编译、DSN、SQL 闸门、错误路径）；目前仅 MySQL 有真机验证。
- 数据库写操作（INSERT/UPDATE/DELETE/DDL）刻意不开放，仅支持只读 DQL。
- `exec.log.*` 节点日志落盘与分页读取尚未实现。
- 每 token / 每机并发与 QPS 节流尚未实现。
- 进程管理、批量发布上传、客户端部署、账号/角色管理、数据源 CRUD 仅在控制台提供，不暴露 MCP。
- 批量发布只支持批量上传上线，不支持批量回退。
- 尚未完成的界面交互：审批「一次一张 + TTL 倒计时」、脚本按主机分组与 cron 登记入口、Token 签发表单与可达矩阵、深色模式。

## 文档

- [FEATURES.md](FEATURES.md) — 完整英文功能清单与验证结果
- [readme.md](readme.md) — 英文项目说明
- [CONTRACT.md](CONTRACT.md) — 模块契约与冻结接口（v5）
- [AGENT.md](AGENT.md) — 开发记忆与实现说明
- [deploy/nginx-paw.conf](deploy/nginx-paw.conf) — TLS 反向代理示例
