// Package module 定义模块契约：一个模块向控制面注册自己的工具、子权限与迁移。
//
// 契约全文见 CONTRACT.md。本包只做三件事：类型定义、注册、纯函数式的闸门判定。
// 任何 IO（查库、下发节点、写审计）都不在这里，由 core 的 dispatch 负责。
//
// 本包刻意保持零外部依赖，只使用标准库——这样契约的测试可以离线跑。
package module

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Plane 决定一个模块的调用落到哪一侧执行。
type Plane int

const (
	// PlaneAgent 表示工具调用要下发到被纳管主机，由 agent 执行。
	PlaneAgent Plane = iota
	// PlaneLocal 表示工具在 CP 本地执行，不需要 agent。
	PlaneLocal
)

func (p Plane) String() string {
	if p == PlaneLocal {
		return "local"
	}
	return "agent"
}

// Module 是一个可独立增删的功能单元。
type Module struct {
	// Name 与工具名前缀、capability 名一致，例如 "fs"。
	Name  string
	Plane Plane
	// Capability 在 PlaneAgent 时必填且必须等于 Name；PlaneLocal 留空。
	Capability string
	// SubPerms 是子权限清单，签发 token 时按它勾选。
	// 每一项都必须被至少一个工具使用，否则是死权限。
	SubPerms []string
	// Tools 只能通过 AddTool 填充。手写会因为没有 handler 在注册时被拒。
	Tools []Tool
	// Migrations 是本模块的迁移，带 SQL 正文，按声明顺序执行。
	Migrations []Migration
}

var (
	mu       sync.RWMutex
	registry = make(map[string]*Module)
)

// Register 由模块在自己的 init() 里调用。
//
// 声明不合法直接 panic：这些问题都该在启动期暴露，不要拖到运行期才发现某个
// 工具永远调不通。
func Register(m *Module) {
	if err := validate(m); err != nil {
		name := "<nil>"
		if m != nil {
			name = m.Name
		}
		panic("module: 注册 " + name + " 失败: " + err.Error())
	}

	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[m.Name]; dup {
		panic("module: 重复注册 " + m.Name)
	}
	registry[m.Name] = m
}

// All 按模块名排序返回全部已注册模块，顺序稳定，便于生成工具清单。
func All() []*Module {
	mu.RLock()
	defer mu.RUnlock()

	out := make([]*Module, 0, len(registry))
	for _, m := range registry {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Get 按模块名取模块。
func Get(name string) (*Module, bool) {
	mu.RLock()
	defer mu.RUnlock()
	m, ok := registry[name]
	return m, ok
}

// FindByTool 按工具全名反查模块与工具，dispatch 靠它把调用路由到模块。
//
// 只按第一个点号切分：模块名不允许含点号，工具名的后半段可以含点号。
func FindByTool(toolName string) (*Module, *Tool, bool) {
	i := strings.IndexByte(toolName, '.')
	if i <= 0 || i == len(toolName)-1 {
		return nil, nil, false
	}
	m, ok := Get(toolName[:i])
	if !ok {
		return nil, nil, false
	}
	for k := range m.Tools {
		if m.Tools[k].Name == toolName {
			return m, &m.Tools[k], true
		}
	}
	return nil, nil, false
}

// validate 是 Register 的守门人。它把契约里写明的约束全部变成启动期错误，
// 而不是留给调用方在运行期踩。
func validate(m *Module) error {
	if m == nil {
		return fmt.Errorf("模块为 nil")
	}
	if m.Name == "" {
		return fmt.Errorf("Name 不能为空")
	}
	if strings.ContainsAny(m.Name, ". \t\r\n") {
		return fmt.Errorf("Name %q 不能含点号或空白", m.Name)
	}

	switch m.Plane {
	case PlaneAgent:
		if m.Capability != m.Name {
			return fmt.Errorf("PlaneAgent 的 Capability 必须等于 Name(%q)，实际 %q", m.Name, m.Capability)
		}
	case PlaneLocal:
		if m.Capability != "" {
			return fmt.Errorf("PlaneLocal 的 Capability 必须留空，实际 %q", m.Capability)
		}
	default:
		return fmt.Errorf("未知 Plane %d", int(m.Plane))
	}

	if len(m.SubPerms) == 0 {
		return fmt.Errorf("SubPerms 不能为空")
	}
	seenPerm := make(map[string]bool, len(m.SubPerms))
	for _, p := range m.SubPerms {
		if p == "" || strings.ContainsAny(p, ". \t\r\n") {
			return fmt.Errorf("子权限 %q 不合法", p)
		}
		if seenPerm[p] {
			return fmt.Errorf("子权限 %q 重复", p)
		}
		seenPerm[p] = true
	}

	if len(m.Tools) == 0 {
		return fmt.Errorf("Tools 不能为空")
	}
	seenTool := make(map[string]bool, len(m.Tools))
	usedPerm := make(map[string]bool, len(m.SubPerms))
	for i := range m.Tools {
		t := &m.Tools[i]

		if !strings.HasPrefix(t.Name, m.Name+".") {
			return fmt.Errorf("工具名 %q 必须以 %q 开头", t.Name, m.Name+".")
		}
		if seenTool[t.Name] {
			return fmt.Errorf("工具名 %q 重复", t.Name)
		}
		seenTool[t.Name] = true

		if t.SubPerm == "" {
			return fmt.Errorf("工具 %q 没声明 SubPerm", t.Name)
		}
		if !seenPerm[t.SubPerm] {
			return fmt.Errorf("工具 %q 的子权限 %q 不在 SubPerms 里", t.Name, t.SubPerm)
		}
		usedPerm[t.SubPerm] = true

		if t.invoke == nil {
			return fmt.Errorf("工具 %q 没有 handler，请用 AddTool 注册", t.Name)
		}
		if t.Destructive && t.Approval == ApprovalNone {
			return fmt.Errorf("工具 %q 标了 Destructive 却是 ApprovalNone", t.Name)
		}
		if t.Approval == ApprovalPolicy && t.Policy == nil {
			return fmt.Errorf("工具 %q 是 ApprovalPolicy 但没给 Policy", t.Name)
		}
	}

	for _, p := range m.SubPerms {
		if !usedPerm[p] {
			return fmt.Errorf("子权限 %q 没有任何工具使用，是死权限", p)
		}
	}

	for _, f := range m.Migrations {
		if !strings.HasPrefix(f.Name, m.Name+"_") || !strings.HasSuffix(f.Name, ".sql") {
			return fmt.Errorf("迁移文件名 %q 必须形如 %s_NNN_<描述>.sql", f.Name, m.Name)
		}
		if f.SQL == "" {
			return fmt.Errorf("迁移 %q 没有 SQL 正文", f.Name)
		}
	}

	return nil
}
