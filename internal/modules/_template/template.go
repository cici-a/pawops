// Package template 是一个模块骨架。复制整个目录、改名、改内容，就得到一个可用的新模块。
//
// 目录名以下划线开头，go 工具会忽略它——所以这份骨架不会被编译进二进制，但也
// 意味着 `go build ./...` 不会替你检查它。改完骨架必须手工验证一次：把它复制成
// 一个正常目录、编译、跑测试（步骤见 P1-PLAN.md §2）。
//
// 复制后要改的地方，按顺序：
//  1. 包名 template -> 你的模块名
//  2. Name 常量
//  3. SubPerms
//  4. 工具清单与它们的 Input / Output / Handler
//  5. migrations/ 里的文件名与建表语句
package template

import (
	"context"
	"embed"

	"paw/internal/module"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Name 必须与工具名前缀一致，也与 agent 上报的 capability 名一致。
const Name = "template"

// SubPerms 是本模块的子权限清单。签发 token 时按这份清单勾选，
// 每一个都必须被至少一个工具用到，否则是死权限。
var SubPerms = []string{"list", "read", "write"}

func init() {
	m := &module.Module{
		Name:       Name,
		Plane:      module.PlaneAgent, // 不需要 agent 的模块改成 module.PlaneLocal，并把 Capability 留空
		Capability: Name,
		SubPerms:   SubPerms,
		Migrations: module.LoadMigrations(migrationFS, "migrations", Name),
	}

	// 只读工具：不审批，直接放行。
	module.AddTool(m, module.Tool{
		Name:        "template.get",
		SubPerm:     "read",
		Description: "读一条记录。只读，不需要审批。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, get)

	// 会截断或分页的工具：返回 module.Page[T]，由 dispatch 取出 Truncated 与
	// NextCursor 填进 Result。返回裸切片的列表工具没有地方表达"截断了"。
	module.AddTool(m, module.Tool{
		Name:        "template.list",
		SubPerm:     "list",
		Description: "列记录。只读，可能截断，用 nextCursor 续读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, list)

	// 会改状态的工具：恒需人工批准。
	// 若要不要审批取决于入参（例如按脚本分类），用 ApprovalPolicy + Policy 函数。
	module.AddTool(m, module.Tool{
		Name:        "template.put",
		SubPerm:     "write",
		Description: "写一条记录。会改状态，恒需人工批准。",
		Destructive: true,
		Approval:    module.ApprovalAlways,
	}, put)

	module.Register(m)
}

type GetInput struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	ID        string `json:"id" jsonschema:"记录 id"`
}

type GetOutput struct {
	ID      string `json:"id"`
	Content string `json:"content"`
}

type ListInput struct {
	MachineID  string `json:"machineId" jsonschema:"目标机器的 machineId"`
	Cursor     string `json:"cursor,omitempty" jsonschema:"上一页返回的 nextCursor，首屏留空"`
	MaxEntries int    `json:"maxEntries,omitempty" jsonschema:"本页最多几条，上限 500"`
}

type Item struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type PutInput struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId"`
	ID        string `json:"id" jsonschema:"记录 id"`
	Content   string `json:"content" jsonschema:"要写入的内容，上限 64 KiB"`
}

type PutOutput struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// get 只做业务逻辑。
//
// 权限校验、能力协商、白名单预检、审批闸门、脱敏、审计，全部由 dispatch 在调用前后完成。
// 这里不要重复检查，也不要自己脱敏——重复实现迟早与 dispatch 的规则分叉。
//
// c 里能拿到目标机与白名单快照，用于业务判断（例如"这个路径归哪个目录"），
// 但"允许不允许"的判断不在这里做。
func get(ctx context.Context, c *module.Call, in GetInput) (GetOutput, error) {
	return GetOutput{ID: in.ID}, nil
}

// list 演示分页：返回 module.Page[Item] 而不是裸切片。
//
// 截断必须显式标 Truncated——dispatch 靠它决定 Result.Truncated，调用方靠
// NextCursor 续读。返回 []Item 的话，截断这件事就没有地方表达了。
func list(ctx context.Context, c *module.Call, in ListInput) (module.Page[Item], error) {
	limit := in.MaxEntries
	if limit <= 0 || limit > 500 {
		limit = 500
	}

	items := make([]Item, 0, limit)
	next := ""
	return module.Page[Item]{Items: items, NextCursor: next, Truncated: next != ""}, nil
}

func put(ctx context.Context, c *module.Call, in PutInput) (PutOutput, error) {
	return PutOutput{ID: in.ID}, nil
}
