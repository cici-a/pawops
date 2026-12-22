# CONTRACT.md — 模块契约

**只读这一份就能写出一个模块。** 这里定的是"模块怎么写"，不是"做什么功能"。做什么在 `PLAN.md` 与各模块 PLAN 里。

本文所有条目都是**冻结**的。改任何一条，都要回头改所有受影响的模块，并在本文里升版本号。判断标准只有一句：

> **改这个会不会逼别的模块跟着改？** 会 → 属于本文；不会 → 属于模块自己的 PLAN。

版本：v5（2026-12-22）

---

## 1. 冻结项总表

| # | 冻结什么 | 改错的代价 |
|---|---|---|
| 1 | `Module` 结构体字段 | 动一个字段 = 全部模块 + dispatch 一起改 |
| 2 | 结果约定（文本 / structuredContent / 分页 / 截断） | 各模块各回各的，客户端没法统一处理 |
| 3 | 错误分类（六层拒绝原因） | 用字符串报错就做不出"哪一层拒的" |
| 4 | 审批闸门位置（在 dispatch 里） | 模块各自实现，语义必然分叉 |
| 5 | 脱敏位置（dispatch 出口统一做） | 模块自己脱敏，迟早漏一个 |
| 6 | 审计记录字段 | 过滤维度定了就改不动 |
| 7 | 白名单下发与节点 ack | 没有 ack 就不知道改动生效没有 |
| 8 | 能力协商与版本偏移 | 不约定就只能全部一起升级 |
| 9 | 迁移注册方式 | 并行开发时编号必然冲突 |

---

## 2. 模块结构体

`internal/module/module.go`：

```go
package module

type Plane int

const (
    PlaneAgent Plane = iota // 下发到节点，经 agent 执行
    PlaneLocal              // CP 本地执行（db / metrics / token / user / audit / operation / machine）
)

type Approval int

const (
    ApprovalNone   Approval = iota // 只读，直接放行
    ApprovalPolicy                 // 由模块的 Policy 决定（如"按脚本分类"）
    ApprovalAlways                 // 恒需人工批准
)

type Module struct {
    Name       string   // 与工具名前缀一致："fs" -> "fs.read"
    Plane      Plane
    Capability string   // agent 侧能力名，与 Name 相同；PlaneLocal 留空
    SubPerms   []string // 本模块的子权限清单，签发 token 时按它勾选
    Tools      []Tool
    Migrations []Migration // 本模块的迁移，按声明顺序执行
}

// Migration 带 SQL 正文，不只是文件名——Go 运行时找不到模块目录下的 .sql 文件，
// 必须由模块自己 //go:embed 读进来。
type Migration struct {
    Name string // 必须形如 <module>_NNN_<desc>.sql
    SQL  string
}

// LoadMigrations 从模块自带的 embed.FS 里读出 dir 下全部 .sql，
// 校验文件名前缀是 <moduleName>_ 且序号连续，按文件名排序返回。
// init 期调用，出错直接 panic。
func LoadMigrations(fsys fs.FS, dir, moduleName string) []Migration

type Tool struct {
    Name        string
    SubPerm     string // 本工具需要的子权限，必须在 Module.SubPerms 里；dispatch 靠它判 DenyScope
    Description string
    ReadOnly    bool
    Destructive bool
    Approval    Approval
    Policy      func(ctx context.Context, c *Call, in any) Approval // ApprovalPolicy 时必填

    // Precheck 在白名单阶段由 dispatch 调用，用来表达"这个入参碰的是哪个白名单条目"。
    // 返回 *DenyError 即拒绝。之所以要钩子而不是声明式字段：脚本类工具的目标路径
    // 由脚本自身决定、不在入参里，声明式的路径检查覆盖不到。
    Precheck func(ctx context.Context, c *Call, in any) error

    Sensitive bool // 已知含敏感内容时标 true，dispatch 会额外按整段打码

    inputType  reflect.Type // 由 AddTool 记录
    outputType reflect.Type
    invoke     func(ctx context.Context, c *Call, raw []byte) (any, error)
}

func (t *Tool) InputType() reflect.Type  // MCP 挂载层据此生成 inputSchema
func (t *Tool) OutputType() reflect.Type
func (t *Tool) RequiresApproval(ctx, c, in) Approval // 声明不完整时取最严，返回 Always
func (t *Tool) Invoke(ctx, c, raw) (any, error)      // 只应由 dispatch 调用

// AddTool 是注册工具的唯一入口。它从泛型参数记录入参出参类型，并把反序列化
// 与调用串起来。手写 Module.Tools 会在 Register 时因为没有 handler 被拒。
func AddTool[In, Out any](m *Module, t Tool, h func(ctx context.Context, c *Call, in In) (Out, error))

// Call 是 dispatch 交给模块的上下文。模块只能读，不能改。
type Call struct {
    ActorUserID string    // 发起人
    TokenID     string    // 发起 token
    MachineID   string    // 目标机；PlaneLocal 时为空
    Whitelist   Whitelist // 目标机的白名单快照
    ApprovalID  string    // 本工具确实走了审批时才有
}

func NewCall(actorUserID, tokenID, machineID string, wl Whitelist, emit func(Progress)) *Call
func (c *Call) Emit(p Progress) // 没接进度通道时是空操作，模块不需要判空

type Whitelist struct {
    Read      []string // paths.read
    Write     []string // writeRoots
    Exec      []string // execDirs / execFiles
    Deny      []string // denyPaths，优先级最高
    ScriptDir string   // managedScriptDir
}

func (w Whitelist) AllowRead(p string) error  // denyPaths 先判，再判是否落在根内
func (w Whitelist) AllowWrite(p string) error
func (w Whitelist) AllowExec(p string) error

func Register(m *Module) // 各模块在自己的 init() 里调用；声明不合法直接 panic
func All() []*Module     // 按模块名排序
func Get(name string) (*Module, bool)
func FindByTool(toolName string) (*Module, *Tool, bool)
func Scope(moduleName, perm string) string // "fs" + "read" -> "fs.read"

**工具名 ≠ 子权限名。** 两者都是 `模块.名字` 形式，极易混：工具 `script.execute` 的子权限是 `execute`，scope 是 `script.execute`——恰好同名；但工具 `machine.enroll` 的子权限若是 `enroll`，scope 也是 `machine.enroll`；而 `dtest.danger` 的子权限是 `write`，scope 是 `dtest.write`，**不是 `dtest.danger`**。签发 token 时勾的是 scope，不是工具名。写测试时按工具名造 scope，会得到一个"看起来有权限却始终被拒"的假象。
```

**模块名与工具名的硬约束**：工具名必须是 `<Module.Name>.<子名>`。dispatch 靠前缀反查模块，前缀不符在 `Register` 时 panic（启动期就炸，不要拖到运行期）。

**零外部依赖**：`internal/module` 只用标准库，不引入任何 JSON Schema 库——schema 由 MCP 挂载层用 `InputType()` 生成。这样契约的测试可以离线跑，不会被依赖下载卡住。

**闸门是纯函数**：`Gate.Check(m, t, machineID)` 只吃事实快照（token scopes / 用户上限 / 能力清单），不做 IO；白名单判定是 `Whitelist.AllowRead/AllowWrite/AllowExec`，同样纯。dispatch 负责取数据、调它们、写审计。所以契约能在没有数据库的情况下被完整单测。

**v3/v4 认证与权限上限**：控制台 token 权限对外以“菜单 × 查询/编辑”勾选（`internal/core/rbac`），签发时只能取账号最大权限的子集，有效期一年且一账号只保留一个有效 token（新建即吊销旧 token）。账号可绑定多个角色，账号最大权限是所有启用角色权限的并集（v4）；不再存在个人缩减项或账号级查询命令缩减；主机详情查询命令权限仍是只读查询命令的唯一开关。认证层把菜单权限展开成 `module.subperm` 的 token scopes 与用户 ceiling 后交给同一个 `Gate.Check`，因此 dispatch 闸门顺序不变。旧 `module.subperm` token 标记 legacy，按同一目录映射成菜单权限继续可用；无法映射的 scope 一律拒绝。所有已注册 MCP 工具必须登记菜单归属，否则启动与测试失败。

**v5 发布配置标识与批量上传**：前端上线、后端目录上线、后端单文件上线的目标配置新增 `mark` 标识（`trim` 后 1–64 字，同主机忽略大小写唯一，不同主机可同名）；旧配置无标识保持可读、可单机上传/回退，但不可参与批量操作，编辑时必须补填。`FeConfigItem`/`FeConfigPutIn`/`FeDeployIn` 与 `BeFileConfig`/`BeFileConfigPutIn`/`BeFileUploadOpenIn`/`BeFileDeployIn` 增加 `mark`，上传自动入清单时空标识不覆盖已有标识。控制台新增 `GET /console/api/{fe,be/dir,be/file}/batch/configs` 与 `POST /console/api/{fe,be/dir,be/file}/batch/upload`（批量仅上传并上线；服务端按 `(machineId,id)` 重新解析配置，校验所有勾选项标识非空且完全相同，否则拒绝；单次最多 20 条、CP 并发 4、文件流式临时落盘、部分失败 200 逐项返回；不落 CP 数据库、不新增菜单/RBAC、不暴露 MCP）。

**测试辅助**：`internal/module/modtest` 提供 `RunContract(t, moduleName)` 与 `Tools(t, moduleName)`。前者对模块的每个工具跑**四条**闸门用例——scope 不足、用户上限不含、能力缺失（仅 `PlaneAgent`）、全部齐备放行；后者取工具清单用于声明检查。每个模块的单测都必须调 `RunContract`，权限相关的东西不靠人工想，靠它跑。

---

## 3. 结果约定

```go
type Result struct {
    Text       string        // 给人看的摘要，一句话
    Structured any           // 与 OutputSchema 一致，机器可读
    Truncated  bool          // 是否被截断
    NextCursor string        // 列表类工具的分页游标，空表示到底
    Resource   *ResourceLink // 大内容只回引用，不回正文
}

type ResourceLink struct {
    URI      string // paw://<machineId>/<module>/<path>
    MIMEType string
    Size     int64
    SHA256   string
}

// Page 是会截断或分页的模块的输出类型。
//
// 模块自己知道截断了没有，dispatch 不该猜。Handler 返回 Page[T] 时，dispatch
// 通过 Paged 接口取出 Truncated 与 NextCursor 填进 Result；返回普通 struct
// 则视为不分页、未截断。这样"截断必须显式标记"才是机制，不是靠模块自觉。
type Page[T any] struct {
    Items      []T
    NextCursor string
    Truncated  bool
}

func (p Page[T]) PageInfo() (nextCursor string, truncated bool)

type Paged interface {
    PageInfo() (nextCursor string, truncated bool)
}

规则：

1. **单次返回的 `Text` 不超过 64 KiB。** 超了必须二选一：分页（`NextCursor`）或转 `ResourceLink`。
2. **列表类工具必须有 `NextCursor`。** 没有分页的列表工具不接受。
3. **截断必须 `Truncated=true`。** 静默裁剪是缺陷，不是优化。
4. **`Structured` 必须与 `OutputSchema` 一致。** 同时 `Text` 要给一份人可读的版本，便于不支持结构化内容的客户端。
5. **字节内联有上限。** 工具入参/出参里的文件内容以 base64 内联，单次上限 1 MiB（原始字节），超限报错；更大的文件走管理端「上传下载」页（Basic Auth），不作为 MCP 工具暴露。

---

## 4. 错误分类（六层）

```go
type DenyLayer string

const (
    DenyScope      DenyLayer = "scope"      // token 没勾这个子权限
    DenyUser       DenyLayer = "user"       // 用户权限上限不含
    DenyWhitelist  DenyLayer = "whitelist"  // 目标机白名单不含
    DenyCapability DenyLayer = "capability" // 目标机 agent 无此能力
    DenyApproval   DenyLayer = "approval"   // 审批未通过 / 已过期 / 已用
    DenyNode       DenyLayer = "node"       // 节点侧二次校验拒绝
    DenyRate       DenyLayer = "rate"       // 节流
)

type DenyError struct {
    Layer  DenyLayer
    Detail string // 只给人看，不回给模型
    Public string // 回给模型的文案，必须自己写清是哪一层、怎么解决
}
```

**为什么必须分类**：界面上的"可达矩阵"和"为什么不让做"全靠它。字符串报错做不到。

**文案规则**：

- 可以说"这个 token 没勾 `exec.run`"、"该路径不在白名单内"——帮模型自己纠正。
- **不许回显白名单全量内容。** 低权限 token 不该看到别人机器的配置。
- `DenyNode` 的文案只说"节点侧拒绝了这次请求"，细节进审计，不回给模型。

---

## 5. 审批闸门（在 dispatch 里，不在模块里）

**dispatch 住在 `internal/core/dispatch`，不在 `internal/module`。** 它要查 tokens、查 approvals、写 audit，这些都是 `internal/core/*`；而 core 反过来要 import `internal/module` 用类型。放一起就是循环依赖。`internal/module` 只放纯类型与纯函数（`Gate.Check`、`Whitelist.Allow*`、`Page`），保证能被离线单测。

dispatch 的固定顺序，模块无法跳过：

```
1. 解析工具名 -> 模块
2. DenyScope：token 是否勾了该工具对应的子权限
3. DenyUser：用户上限是否包含该子权限
4. DenyCapability：PlaneAgent 时，目标机是否上报了该 capability
5. DenyWhitelist：按工具声明的 whitelist 需求预检（模块可提供 Precheck 钩子）
6. 审批：ApprovalNone 放行 / ApprovalAlways 建单 / ApprovalPolicy 调 Policy
7. 调模块 Handler
8. 脱敏
9. 写审计
```

**模块不许自己判断要不要审批。** 只能在 `Tool.Approval` 里声明 `None/Always/Policy`，`Policy` 时提供 `Policy` 函数返回 `ApprovalNone` 或 `ApprovalAlways`——**没有"跳过审批"这个选项**。

---

## 6. 脱敏（dispatch 出口统一做）

- 位置：dispatch 第 8 步，对 `Result.Text` 与 `Result.Structured` 的字符串字段统一执行。
- 规则表在 `internal/core/masking`，模块**不许自行脱敏，也不许假设已脱敏**。
- 现有规则：口令、证件号、手机号、IP、以及 `-p` / `--password` / `PASSWORD=` 三种命令行口令形式。
- 模块若明知某字段含敏感内容，在 `Tool` 上标 `Sensitive bool`，dispatch 会额外按整段打码。

---

## 7. 审计记录

每一条工具调用、每一条被拒的调用、每一次审批状态变更，都写一条：

```
id, ts,
actor_user_id, token_id,        -- 谁
machine_id, module, tool,       -- 做什么
params_summary,                 -- 脱敏后的参数摘要文本，截断 512 字节（不是纯 hash）
approval_id,                    -- 走过审批才有
deny_layer,                     -- 被拒时是哪一层
result_code, duration_ms, bytes_out,
```

**append-only**：只插入，不更新，不删除。清理靠整表按时间分区归档，不是 `DELETE`。

---

## 8. 白名单下发与节点 ack

CP 是白名单的权威来源，agent 侧二次校验。两边都要拒。

```
CP:  machines.whitelist (JSON) + whitelist_version (int, 每次变更 +1)
     |
     |  下发（随长轮询响应或独立 push）
     v
agent: 应用到本地 -> 回 POST /v1/whitelist.ack {version}
     |
     v
CP:  machines.applied_version
```

- **`applied_version < whitelist_version` 就是"未生效"。** 界面必须显示，不许当成已生效。
- 节点离线时改动只存 CP，恢复后才下发。这是设计行为，不是故障。
- agent 启动时若 `applied_version` 落后，先拉白名单再接受任务。

---

## 9. 能力协商与版本偏移

- agent 注册时上报 `capabilities: ["fs","transfer","exec","script","cron"]` 与 `agentVersion`。
- CP 调用前检查 `capability ∈ 目标机 capabilities`，缺了就 `DenyCapability`。
- **capability 名恒等于 `Module.Name`。** 新增模块不改已有 capability 的语义。
- 老 agent 不认识新模块 → 它不上报该 capability → 调用被拒并提示"该节点 agent 版本不支持 `<module>`，需升级"。**不会崩，也不会静默失败。**
- CP 与 agent 各自独立升级，`capability` 名单是唯一的跨版本契约。

---

## 10. 迁移注册

```
internal/modules/<name>/migrations/<name>_001_init.sql
internal/modules/<name>/migrations/<name>_002_<desc>.sql
```

- 文件名必须以 `<模块名>_<三位序号>_` 开头，序号在模块内连续。
- 执行顺序：全局按「模块名字典序 → 序号」。
- 已执行的记录在 `schema_migrations(module, filename, applied_at)`。
- **删除模块不自动 drop 表。** 删模块 = 删 `modules/all/all.go` 的一行 import；表与数据保留，清理是单独动作、单独审批。

---

## 11. 模块隔离

1. **模块之间禁止互相 import。** 编译期就能发现：`go list -deps ./internal/modules/...` 里出现另一个模块即违规。
2. 模块只能依赖 `internal/module` 与 `internal/core/*` 的公开接口。
3. **跨模块的数据关联在 CP 层或界面层做。** 例：脚本页要显示"cron 发现了但没纳管的脚本"，这个 join 在界面层完成，`cron` 与 `script` 互不认识。

---

## 12. 新模块清单

1. `cp -r internal/modules/_template internal/modules/<name>`
2. 改包名、`Name`、`Capability`、`SubPerms`、`Tools`
3. 写迁移 `migrations/<name>_001_init.sql`，表名带模块前缀
4. 在 `internal/modules/all/all.go` 加一行 `_ "paw/internal/modules/<name>"`
5. `PlaneAgent` 的模块：agent 侧实现 capability，并加进 agent 注册上报的 `capabilities`
6. 单测必须调 `modtest.RunContract(t, Name)`（跑 scope 不足、用户上限不含、能力缺失、全部齐备四条），再补几条本模块的声明检查：工具名前缀、`SubPerm` 已声明、没有死权限
7. 子权限的事实来源是 `Module.SubPerms`。`PLAN.md` §6 那张表是从模块声明生成的副本，不手工维护——手工维护必然漂移
8. 出 `<name>-PLAN.md`

## 13. 契约变更流程

1. 先改本文，并在顶部升版本号
2. 列出受影响的模块
3. 改 dispatch 与所有受影响模块，同一次提交里改完
4. 跑全量 `go test ./...`

**不许**在模块 PLAN 里单方面改契约。模块 PLAN 里出现"我打算让 dispatch 支持 X"，直接打回本文。
