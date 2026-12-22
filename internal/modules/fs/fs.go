// Package fs 是文件管理模块的 CP 侧声明。
//
// 六个工具全部 PlaneAgent：真正的读操作在节点上执行，dispatch 把调用下发到
// 目标机。本包只声明"有哪些工具、要什么子权限、入参里哪个字段是路径"。
//
// 这里的 Handler 一律返回错误。它是护栏：如果哪天 dispatch 改成对 PlaneAgent
// 工具调 Invoke，会立刻炸出"CP 本地执行"而不是安静地读了 CP 自己的文件系统——
// 那会是一个很难发现的越权。
package fs

import (
	"context"
	"errors"

	"paw/internal/module"
	"paw/internal/proto"
)

// Module 是 fs 模块的注册体。
var Module = &module.Module{
	Name:       "fs",
	Plane:      module.PlaneAgent,
	Capability: "fs",
	SubPerms:   []string{"stat", "list", "read", "tail", "grep", "range"},
}

var errNodeOnly = errors.New("fs: 这是节点侧工具，CP 不该本地执行它")

func init() {
	module.AddTool(Module, module.Tool{
		Name:        "fs.stat",
		SubPerm:     "stat",
		Description: "查看文件或目录的元信息（类型、大小、权限、修改时间、行数）",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    readPrecheck,
	}, func(ctx context.Context, c *module.Call, in proto.StatIn) (proto.StatOut, error) {
		return proto.StatOut{}, errNodeOnly
	})

	module.AddTool(Module, module.Tool{
		Name:        "fs.list",
		SubPerm:     "list",
		Description: "列出目录内容，按名字排序，用 cursor 翻页",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    readPrecheck,
	}, func(ctx context.Context, c *module.Call, in proto.ListIn) (module.Page[proto.Entry], error) {
		return module.Page[proto.Entry]{}, errNodeOnly
	})

	module.AddTool(Module, module.Tool{
		Name:        "fs.read",
		SubPerm:     "read",
		Description: "从指定字节偏移读一段文本，按 UTF-8 边界收尾，用 cursor 续读",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    readPrecheck,
	}, func(ctx context.Context, c *module.Call, in proto.ReadIn) (module.Page[proto.Chunk], error) {
		return module.Page[proto.Chunk]{}, errNodeOnly
	})

	module.AddTool(Module, module.Tool{
		Name:        "fs.range",
		SubPerm:     "range",
		Description: "按字节原样读一段内容，不做 UTF-8 收尾；非文本内容走 Base64",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    readPrecheck,
	}, func(ctx context.Context, c *module.Call, in proto.RangeIn) (module.Page[proto.Chunk], error) {
		return module.Page[proto.Chunk]{}, errNodeOnly
	})

	module.AddTool(Module, module.Tool{
		Name:        "fs.tail",
		SubPerm:     "tail",
		Description: "读取文件末尾若干行，用于看日志最新部分",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    readPrecheck,
	}, func(ctx context.Context, c *module.Call, in proto.TailIn) (proto.TailOut, error) {
		return proto.TailOut{}, errNodeOnly
	})

	module.AddTool(Module, module.Tool{
		Name:        "fs.grep",
		SubPerm:     "grep",
		Description: "按 RE2 正则扫描文件，返回命中行与上下文；用 cursor 续扫",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    readPrecheck,
	}, func(ctx context.Context, c *module.Call, in proto.GrepIn) (module.Page[proto.Match], error) {
		return module.Page[proto.Match]{}, errNodeOnly
	})

	module.Register(Module)
}

// readPrecheck 把入参里的路径交给白名单判定。
//
// 白名单依赖"哪个字段是路径"，而这个只有模块自己知道——所以由模块提供，
// 不让 dispatch 去猜字段名。猜错的结果是白名单形同虚设。
func readPrecheck(ctx context.Context, c *module.Call, in any) error {
	p, ok := pathOf(in)
	if !ok {
		// 认不出的入参类型一律拒。放行一个未知类型等于给白名单开个后门。
		return module.Deny(module.DenyWhitelist,
			"无法从入参里取出路径，拒绝执行",
			"fs.readPrecheck 遇到未知入参类型")
	}
	return c.Whitelist.AllowRead(p)
}

func pathOf(in any) (string, bool) {
	switch v := in.(type) {
	case proto.StatIn:
		return v.Path, true
	case proto.ListIn:
		return v.Path, true
	case proto.ReadIn:
		return v.Path, true
	case proto.RangeIn:
		return v.Path, true
	case proto.TailIn:
		return v.Path, true
	case proto.GrepIn:
		return v.Path, true
	default:
		return "", false
	}
}
