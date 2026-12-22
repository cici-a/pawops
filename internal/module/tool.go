package module

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
)

// Approval 声明一个工具要不要人工批准。
type Approval int

const (
	// ApprovalNone 直接放行，用于只读工具。
	ApprovalNone Approval = iota
	// ApprovalPolicy 由 Policy 函数逐次决定。
	ApprovalPolicy
	// ApprovalAlways 恒需人工批准。
	ApprovalAlways
)

func (a Approval) String() string {
	switch a {
	case ApprovalAlways:
		return "always"
	case ApprovalPolicy:
		return "policy"
	default:
		return "none"
	}
}

// Tool 是一个可被调用的工具。
//
// 模块只声明"是什么"，不决定"能不能调"。能不能调由 dispatch 依次判定：
// scope、用户上限、能力、白名单、审批。模块在 Handler 里重复这些判断是违规的。
type Tool struct {
	// Name 必须是 "<Module.Name>.<子名>"。
	Name string
	// SubPerm 是本工具需要的子权限，必须在 Module.SubPerms 里。
	SubPerm     string
	Description string
	ReadOnly    bool
	Destructive bool
	Approval    Approval

	// Policy 在 Approval 为 ApprovalPolicy 时必填。
	// 返回值只能是 ApprovalNone 或 ApprovalAlways——没有"跳过审批"这个选项。
	Policy func(ctx context.Context, c *Call, in any) Approval

	// Precheck 在白名单阶段由 dispatch 调用，用来表达"这个入参碰的是哪个白名单条目"。
	// 返回 *DenyError 即拒绝，返回 nil 通过。
	//
	// 之所以要这个钩子：白名单判断依赖入参（哪个字段是路径），而脚本类工具的
	// 目标路径由脚本自身决定、不在入参里，声明式的路径检查覆盖不到。
	Precheck func(ctx context.Context, c *Call, in any) error

	// Sensitive 为 true 时 dispatch 会对整段输出额外打码。
	Sensitive bool

	inputType  reflect.Type
	outputType reflect.Type
	invoke     func(ctx context.Context, c *Call, raw []byte) (any, error)
}

// InputType 供 MCP 挂载层生成 inputSchema。本包不依赖任何 schema 库。
func (t *Tool) InputType() reflect.Type { return t.inputType }

// OutputType 供 MCP 挂载层生成 outputSchema。
func (t *Tool) OutputType() reflect.Type { return t.outputType }

// RequiresApproval 按声明返回这次调用要不要人工批准。
//
// 声明不完整时取最严：Policy 为 nil 返回 ApprovalAlways，而不是放行。
func (t *Tool) RequiresApproval(ctx context.Context, c *Call, in any) Approval {
	switch t.Approval {
	case ApprovalAlways:
		return ApprovalAlways
	case ApprovalPolicy:
		if t.Policy == nil {
			return ApprovalAlways
		}
		return t.Policy(ctx, c, in)
	default:
		return ApprovalNone
	}
}

// Decode 把原始 JSON 解成入参的具体类型，供 Precheck 使用。
//
// dispatch 需要在调用 Handler 之前拿到入参（白名单判断要看路径），但入参的
// 具体类型只有 Tool 自己知道。所以由 Tool 提供解码，而不是让 dispatch 去猜。
func (t *Tool) Decode(raw []byte) (any, error) {
	v := reflect.New(t.inputType)
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, v.Interface()); err != nil {
			return nil, fmt.Errorf("工具 %s 入参解析失败: %w", t.Name, err)
		}
	}
	return v.Elem().Interface(), nil
}

// Invoke 把原始 JSON 反序列化后交给业务函数。只应由 dispatch 调用。
func (t *Tool) Invoke(ctx context.Context, c *Call, raw []byte) (any, error) {
	return t.invoke(ctx, c, raw)
}

// AddTool 是注册工具的唯一入口。
//
// 它从泛型参数记录入参出参类型（供 MCP 层生成 schema），并把反序列化与调用
// 串起来。手写 Module.Tools 会在 Register 时因为没有 handler 被拒。
func AddTool[In, Out any](m *Module, t Tool, h func(ctx context.Context, c *Call, in In) (Out, error)) {
	if m == nil {
		panic("module: AddTool 收到 nil 模块")
	}
	if h == nil {
		panic("module: AddTool " + t.Name + " 收到 nil handler")
	}

	var in In
	var out Out
	t.inputType = reflect.TypeOf(&in).Elem()
	t.outputType = reflect.TypeOf(&out).Elem()

	t.invoke = func(ctx context.Context, c *Call, raw []byte) (any, error) {
		var v In
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &v); err != nil {
				return nil, fmt.Errorf("工具 %s 入参解析失败: %w", t.Name, err)
			}
		}
		res, err := h(ctx, c, v)
		if err != nil {
			return nil, err
		}
		return res, nil
	}

	m.Tools = append(m.Tools, t)
}
