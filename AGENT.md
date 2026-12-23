# AGENT.md

本文件是后续开发者的项目记忆入口，按当前代码重新生成。先读本页，再按需读 `CONTRACT.md`、`FEATURES.md`、`readme_zh.md`。

## 1. 项目概览

PawOps 是一套用 Go 编写的运维 MCP 系统：

- **`paw-cp`（控制面）**：单二进制，提供 MCP 服务端（`/mcp`）、Web 控制台（`/console`）、agent 通道（`/v1/*`）、兼容管理 API（`/admin/*`）与部署入口（`/deploy` 302 到 `/console#deploy`）。数据存本地 SQLite（纯 Go 驱动 `modernc.org/sqlite`）。
- **`pawd`（节点 agent）**：部署在被纳管 Linux 主机上，**只出站**、不开入站端口；通过长轮询领任务、心跳上报能力/白名单版本/标签；执行前按 CP 下发白名单做二次校验。
- **模块化**：11 个 MCP 模块、42 个工具，按模块注册，增删只改 `internal/modules/all/all.go` 等少量位置。
- **控制台**：单页应用，原生 HTML/CSS/JS，无框架、无 CDN、无外部字体；静态资源通过 `//go:embed assets` 打进 `paw-cp`。
- **当前规模**：637 个测试用例通过；控制台 14 个菜单视图 + 个人中心，6 个导航分组。

## 2. 目录结构

| 路径 | 作用 |
|---|---|
| `cmd/paw-cp/` | CP 入口：`init` / `serve` / `enroll`，MCP 挂载、HTTP 路由、依赖装配 |
| `cmd/pawd/` | agent 入口：注册、心跳、长轮询、任务 handler、定时采集 |
| `internal/module/` | 模块契约与纯函数闸门（`Gate`、`Whitelist`、`Page`、`modtest`） |
| `internal/core/` | 共享基础设施：`store`、`config`、`auth`、`rbac`、`approval`、`audit`、`dispatch`、`transport`、`masking`、`querycmd`、`safepath`、`fleet`、`metricstore`、`dbquery`、`sqlgate`、`dbcrypto`、`ferelease`、`berelelease`、`releasebatch`、`processctl`、`agentpkg` 等 |
| `internal/agent/` | 节点执行层：`poll`、`guard`、`fsop`、`fileop`、`execop`、`scriptop`、`rerunop`、`cronop`、`diskop`、`diskusage`、`procscan`、`metrics`、`feop`、`beop`、`containerop`、`processop`、`procscript` |
| `internal/modules/` | 11 个 MCP 模块与 `_template`、`all` 装配 |
| `internal/web/` | 控制台 HTTP API、会话/权限、发布/进程/数据库/容器接口、静态资源 `assets/` |
| `internal/proto/` | CP 与 agent 的任务载荷/结果结构 |
| `internal/cronparse/` | crontab 解析与脚本路径/日志/参数提取 |
| `deploy/nginx-paw.conf` | nginx TLS 反代示例 |
| `CONTRACT.md` | 模块契约（当前 v5）；新增/修改模块前必读 |
| `FEATURES.md` | 英文功能清单与验证状态 |
| `readme.md` / `readme_zh.md` | 英文 / 中文项目说明 |
| `Makefile` | `build` / `packages` / `test` / `vet` / `fmt` / `clean` |

## 3. 构建、运行与验证

要求：Go 1.26+（`go.mod` 为 `go 1.26.11`），Linux 运行目标；`Makefile` 在 POSIX shell 或 Git Bash 下运行。

```sh
# 全量验证（开工与收尾都跑）
go build ./... && go vet ./... && go test ./... && gofmt -l cmd internal

# 构建本机二进制到 bin/
make build

# 交叉编译 agent 部署包到 packages/（linux/amd64 + linux/arm64）
make packages

# 控制面初始化与启动
./bin/paw-cp init  -config ./paw-cp.json -db ./paw-cp.db -listen 127.0.0.1:18443
./bin/paw-cp serve -config ./paw-cp.json

# 无浏览器时签发一次性注册凭据
./bin/paw-cp enroll -config ./paw-cp.json -machine-id demo-host -ttl 30m

# 从文件重置管理员口令（不打印密码，同时更新数据库与兼容配置字段）
./bin/paw-cp serve -config ./paw-cp.json -reset-admin-password-file ./new-password.txt

# 节点启动
./pawd -config ./agent.json
```

注意：

- `paw-cp init` 只在首次创建时打印管理员用户名、管理员口令与 bootstrap token 明文，**只显示一次**；不要把 `paw-cp.json`、`paw-cp.db*`、`agent.json`、证书私钥、`packages/` 提交到仓库。
- `serve` 未启用 TLS 时会把监听地址强制压到 `127.0.0.1`；对外部署由 nginx 终止 TLS（见 `deploy/nginx-paw.conf`），在 `paw-cp.json` 配 `public.url` / `public.cert`。
- 控制台与 MCP 都要求认证：控制台仅使用登录会话（HttpOnly Cookie，24 小时绝对过期 + 4 小时无操作超时；仅页面访问或带 `X-Paw-Activity: 1` 的请求刷新活跃时间，后台轮询带 `0`），不再接受 Basic Auth；`/admin` 兼容管理接口保留 Basic Auth；MCP 使用 Bearer token。
- 管理端写请求受 CSRF 防护约束：`Content-Type` 只允许 `application/json` 或 `application/octet-stream`（或为空），并拒绝跨站 `Origin` / `Sec-Fetch-Site`。

### CP 配置字段（`paw-cp.json`）

`listen`、`tls.cert/key`、`db`、`admin.user/password_sha256`、`public.url/cert`、`packages_dir`、`db_key`（或环境变量 `PAW_CP_DB_KEY`）、`poll_wait`（≤25s）、`heartbeat_interval`、`task_deadline`（≤30s）、`features`（按模块名开关，未列出=启用，显式 `false` 才关闭）。

### Agent 状态文件（`agent.json`）

`cp`、`caFingerprint`、`machineId`、`secret`、`enrollToken`（注册后清空）、`features`、`fileBackupKeep`、`feBackupKeep`/`feConfigs`、`beDirBackupKeep`/`beDirConfigs`、`beFileBackupKeep`/`beFileConfigs`、`processConfigs`。

## 4. 模块与工具

`internal/modules/all/all.go` 用 blank import 注册全部模块，`Wire` / `WireRuntime` 注入依赖；`rbac` 为每个工具登记菜单归属，未登记会在启动/测试失败。

| 模块 | 工具 | 说明 |
|---|---|---|
| `machine` | `machine.list`、`machine.describe`、`machine.disk`、`machine.fleet_summary`、`machine.query_perms.get`、`machine.query_perms.set` | 主机/机队/磁盘/查询命令权限；`set` 非查询、恒需审批 |
| `fs` | `fs.stat`、`fs.list`、`fs.read`、`fs.range`、`fs.tail`、`fs.grep` | 只读文件运维，受 `paths.read` 与 `denyPaths` 约束 |
| `metrics` | `metrics.query`、`metrics.top` | 指标查询与排名（1 分钟/5 分钟桶） |
| `operation` | `operation.get`、`operation.list`、`operation.wait`、`operation.execute`、`operation.abandon` | 审批单查询/等待/执行/放弃；`execute` 与 `abandon` 非只读，但审批已在建单时完成 |
| `exec` | `exec.run` | 非查询、破坏性；`ApprovalPolicy`（当前策略恒返回 Always，仍需人工审批；查询命令通道只决定是否绕过 `execDirs`，并要求主机勾选该查询命令） |
| `script` | `script.cron.list`、`script.cron.set_meta`、`script.cron.run` | crontab 解析列表、描述修改、重跑；后两者非查询、恒需审批 |
| `file` | `file.settings.get`、`file.backups`、`file.download`、`file.upload`、`file.restore` | 上传下载页同源；上传/回退非查询、恒需审批 |
| `fe` | `fe.config.list`、`fe.upload`、`fe.rollback` | 前端上线；升级/回退非查询、恒需审批 |
| `be` | `be.file.config.list`、`be.dir.config.list`、`be.file.upload`、`be.file.rollback`、`be.dir.upload`、`be.dir.rollback` | 后端上线目录/单文件；四个写操作非查询、恒需审批 |
| `container` | `container.docker.query`、`container.k8s.query` | 只读容器查询；要求主机标签与 `container` 能力，命令走固定白名单 |
| `db` | `db.source.list`、`db.query`、`db.explain` | 只读数据库查询；数据源配置只在控制台 |

**Agent handler 与能力**：`pawd` 从已注册 handler 前缀反推并上报能力（当前为 `be`、`container`、`diskusage`、`exec`、`fe`、`file`、`fs`、`process`、`procscan`、`script`）；`cron` 与 `metrics` 由定时采集循环上报，不作为任务 capability。`features.<name>=false` 会同时隐藏对应 handler 与能力；`container` 关闭时主动上报空标签清理服务端旧标签。

## 5. 核心机制与不可破坏的约束

1. **模块隔离**：模块之间禁止互相 import；跨模块关联放 CP/界面层。模块只依赖 `internal/module` 与 `internal/core/*`。
2. **权限、脱敏、审计只在 dispatch 做**：模块 handler 不重复检查权限，也不自行脱敏；敏感字段可在 `Tool.Sensitive` 声明。
3. **审批闸门在 dispatch**：`ApprovalNone` 放行、`ApprovalAlways` 建单、`ApprovalPolicy` 由模块 `Policy` 决定；审批在 CP 状态机中流转，人工在控制台批准/拒绝，执行需要显式 `operation.execute`（一次性 nonce）；TTL 30 分钟，后台 janitor + 查询前清理。MCP 不暴露 approve/reject。
4. **`exec` 只收 `{machineId, execEntry, argv[]}`**：绝不接受 shell 命令字符串；白名单中的可执行文件与参数由 CP/agent 双侧校验。只读查询命令受主机 `QueryPerms`（`machine.query_perms`）控制。
5. **白名单权威在 CP、二次校验在 agent**：字段为 `paths.read`、`writeRoots`、`execDirs`、`denyPaths`、`managedScriptDir`；变更递增 `whitelist_version`，节点 ack 后 `applied_version` 才追平；`denyPaths` 优先；根目录与系统常规目录禁止设为白名单根。
6. **截断必须显式**：所有可能超限的返回必须设置 `Truncated=true`，绝不静默裁剪；`Text` 上限 64 KiB；MCP 文件内联上限 1 MiB（部分工具如 `file.download` 为 32 KiB）。
7. **涉及客户端主机的配置存主机**：`agent.json` 中的备份保留数、`feConfigs`/`beDirConfigs`/`beFileConfigs`/`processConfigs` 等由节点持有，CP 不落库；**例外**：CP 自身的账号/角色/会话/token 权限、数据源配置（`datasources`，密码 AES-256-GCM 加密）、容器标签（`machine_tags`）、审计/任务/指标/cron 采集结果存 CP SQLite。
8. **功能开关默认全开**：CP 与 agent 各自维护 `features`，未列出即启用，显式 `false` 关闭。
9. **审计 fail-closed**：工具调用、被拒调用、审批状态变化都写审计；审计写失败则调用作废；控制台写操作执行前先写 `started` 审计。
10. **迁移**：core 内置迁移 `core_001`~`core_016` 先跑，再按模块名字典序跑模块迁移；文件名必须 `<module>_NNN_desc.sql` 且序号连续；删除模块不自动删表。
11. **新增/修改模块**：复制 `internal/modules/_template`（注意下划线目录会被 `go build ./...` 跳过，改完要手工复制成正常目录验证）；改 `Name`/`SubPerms`/`Tools`；需要持久化的加迁移；在 `internal/modules/all/all.go` 加 import 并注入依赖；agent 侧模块加 handler 并自动上报能力；单测必须调用 `modtest.RunContract(t, Name)`，并补充本模块路径；更新 `rbac` 菜单归属与文档。
12. **契约变更**：先改 `CONTRACT.md` 并升版本号，再同步改 dispatch、模块与测试。

## 6. 认证与权限模型

- 控制台账号可绑定多个角色；账号最大权限 = 所有启用角色权限的并集（禁用角色不贡献权限，全部禁用则不能登录）。
- 角色/Token 权限均为「菜单 × 查询/编辑」；内置管理员可管理账号、角色、客户端部署；这些管理菜单不进入角色分配、不暴露 MCP。
- 口令（Token）一账号只保留一个有效 token，有效期一年；权限必须 ⊆ 账号最大权限，可继续收紧；MCP 有效权限 = 账号权限展开 ∩ token 权限展开；旧模块子权限 token 标记 legacy 并按映射继续可用。
- 密码哈希使用 PBKDF2-HMAC-SHA256 加盐；管理员旧 SHA-256 兼容并自动升级；管理员密码哈希同时存于 CP 数据库并保留配置旧字段兼容。
- `internal/core/rbac` 是唯一权限目录；新增 MCP 工具必须登记菜单映射。

## 7. 功能域要点

- **前端/后端上线**：zip 使用 `archive/zip`（Store/Deflate/Zip64、反斜杠、GBK/GB18030）；必须包含目标目录，拒绝根目录散落文件；覆盖前生成 `.paw-fe/backups/bak_<目录>_<yyyymmdd>.tar.gz`，同一天只备份一次，`_bak`/`_rbak` 同在 `.paw-fe/backups/`；只允许回退最新一份历史副本；保留数 `feBackupKeep`/`beDirBackupKeep`/`beFileBackupKeep` 在 `agent.json`。
- **发布标识与批量**：三类配置（`feConfigs`/`beDirConfigs`/`beFileConfigs`）均要求 `mark`（1–64 字，同主机忽略大小写唯一，旧配置兼容）；批量操作只在控制台，只支持批量上传，不支持批量回退；勾选项必须全部有标识且标识完全相同；服务端按 `(machineId,id)` 重解析目标，不信任前端路径/脚本/标识；单次最多 20 条、前端 5 条分片、CP 并发 4、临时文件用后即删；部分失败返回 200 逐项结果；幂等跳过保留原备注。
- **单文件后端上线**：停进程脚本 → 创建 `文件名_yyyymmdd` 备份 → 强备份校验与大小波动 ≤30% → 替换 → 启动脚本；失败回滚；二次启动失败返回重要告警。
- **进程管理**：控制台独立菜单，不在 MCP；配置存 `processConfigs`；目录必须在 `writeRoots`，脚本为目录下相对普通文件，禁止绝对路径/`..`/符号链接/真实路径越界；`bash` 在目标目录执行，60 秒超时、64 KiB 输出并显式 `truncated`；启动/停止成功后自动 upsert 配置，空备注/空标识不覆盖已有值；批量启停单次最多 20 条、全局并发 8、前端 10 条分片。
- **容器管理**：Docker/Kubernetes 只读查询，固定白名单（日志固定末尾 200 行、K8s 带 `--request-timeout=5s`，排除 secrets/configmaps 与写操作）；agent 启动即探测、每 5 分钟探测，通过心跳上报 `machine_tags`；查询前要求对应标签与 `container` 能力。
- **数据库管理**：只读 DQL；MySQL 用 vitess AST + 词法 + 只读事务；PostgreSQL 用 `postgresql-parser` + 词法 + 只读事务；Oracle 用 `go-ora/v2` 纯 Go + 词法 + `SET TRANSACTION READ ONLY`（拒绝 EXPLAIN）；限制 5000 行 / 4 MiB / 30 秒 / 256 列 / SQL 64 KiB；数据源 CRUD 与测试连接仅在控制台，密码不回显。
- **客户端部署**：仅内置管理员，不暴露 MCP；`POST /console/api/deploy/package` 现场打包 `pawd + start.sh + stop.sh`，内嵌回连地址、证书指纹与一次性注册凭据；默认 nohup + pidfile，不启用 systemd（复选框可选、默认不勾选）；`PAW_DIR` 取脚本/包所在目录；`start.sh` 注册后抹除一次性凭据。
- **上传下载**：`file.*` 与控制台共用节点 `file.*` handler；幂等跳过、一天一次备份 `bak_<文件名>_<yyyymmdd>`、保留数来自 `agent.json` 的 `fileBackupKeep`（默认 5）；临时 `.part` 超过 24 小时清理；`pawd` 无写回 `agent.json` 通道，所以控制台修改保留数接口只读（PUT 405）。
- **磁盘容量分析**：控制台主机详情“磁盘使用情况（df）”区块内的手动分析，不暴露 MCP；必须先在下拉框选择挂载点（默认 `选择挂载点`，不自动选中，未选时按钮禁用），选择后点击分析；节点 `diskusage.scan.start/status` 异步扫描，启动载荷 `{"mountPoint":"/..."}`，结果仅存 agent 内存（5 分钟 TTL），不落库；只扫描选中的单个本地文件系统（排除 tmpfs/伪/网络文件系统，不跨挂载点），结果 `mountPoint` 与 `filesystems` 只含选中挂载点；实际占用 `Blocks×512`、硬链接 `(dev,ino)` 去重、不跟随符号链接；目录 TOP10 按 ≥90% 单子目录下钻、纯聚合父目录/直接文件不足 10% 的父目录不展示、允许同父多个大子目录；文件 TOP10 统一排序；使用率 = 项大小 / 选中文件系统总容量 ×100%；单机单任务、90 秒超时、100 万条目/20 万目录上限，截断显式标记；CP 侧 `POST/GET /console/api/machines/{id}/disk/usage` 按 `machines.edit/query` 鉴权，POST 校验绝对路径且禁止 `..`，审计 `disk.usage.scan` 含 `mountPoint=...`；独立开关 `features.diskusage`（CP 与 agent 默认开）。
- **进程解析**：控制台主机详情“进程解析”区块内的手动分析，不暴露 MCP、不落库；节点 `procscan.snapshot` 读取 `/proc` 做 1 秒采样，CPU% = 进程增量 / 整机总增量 × 100（0–100），内存% = RSS / MemTotal × 100；CPU/内存各 TOP10，详情取两者第一名（同 PID 合并）；不读取 `environ`，`cmdline` 4KB 截断并脱敏常见密码/token 参数；权限不足时字段留空并写入 `unavailable` 与中文 `warnings`（如 `无权限读取 PID 1234 的可执行文件（当前节点进程权限不足）`），不使整次解析失败，前端展示警告与“无权限读取”；CP `GET /console/api/machines/{id}/processes` 需 `machines.query`，节点超时 5 秒，独立开关 `features.procscan`（CP + agent 默认开，能力 `procscan`）。
- **机队磁盘过滤**：机队汇总磁盘卡片“排除系统目录”按钮切换 `GET /console/api/fleet/summary?diskExcludeSystem=1`（默认关闭）；开启时排除 `/`、`/boot`、`/dev`、`/proc`、`/sys`、`/run`、`/tmp`、`/var`、`/usr`、`/opt`、`/home`（含子挂载）及 tmpfs/伪文件系统，过滤后再取最高使用率；过滤后无挂载点的主机 `value=nil`、排名 0、前端显示 `—`，不回退系统挂载；`DiskCache` 缓存原始 df 行（10 秒），切换过滤复用缓存不重复请求节点；`machine.fleet_summary` MCP 仍走默认不排除行为。

## 8. 测试与已知边界

- 运行全量测试：`go test ./...`（当前 637 个用例）；模块测试使用 `internal/module/modtest.RunContract`，CP 侧多用假 store/假 node 验证编排与失败路径。
- 前端 JS 语法可用 Node 检查：`node -e "new Function(require('fs').readFileSync('internal/web/assets/console.js','utf8')); console.log('JS OK')"`。
- 当前明确未完成：`exec.log.*`（节点日志落盘与分页读取）、每 token/每机并发与 QPS 节流、PostgreSQL/Oracle 真机连接验证（仅 MySQL 有真机验证）、部分 P9 交互（审批一次一张 + TTL 倒计时、脚本按主机分组与 cron 登记入口、Token 签发表单与可达矩阵、深色模式）。
- 已知设计边界：数据库写操作不开放；容器只读；进程管理与批量发布不暴露 MCP；批量发布不做批量回退；`exec.run` 超时杀进程组/输出截断在功能清单中标为未构造用例。
- 不要提交运行期产物或密钥：`paw-cp.json`、`paw-cp.db*`、`agent.json`、`*.crt`、`*.key`、`packages/`、日志等。文档与测试统一使用文档保留 IP（如 `192.0.2.0/24`）和合成示例，不写入真实主机、账号、口令或业务数据。
