// Package rbac 是菜单 × 查询/编辑权限目录。
//
// 控制台接口、MCP 工具、角色权限和 token 权限都以这里为唯一来源。
// 任何已注册 MCP 工具没有菜单归属时，启动与测试都会失败。
package rbac

import (
	"sort"
	"strings"

	"paw/internal/module"
)

const (
	ActionQuery = "query"
	ActionEdit  = "edit"
)

// AdminUserID 是内置管理员账号。
const AdminUserID = "admin"

// Menu 是一个菜单权限单元。
type Menu struct {
	Key   string `json:"key"`
	Label string `json:"label"`
}

// Menus 是全部可分配的菜单，顺序固定，供控制台展示。
var Menus = []Menu{
	{Key: "approvals", Label: "审批"},
	{Key: "machines", Label: "机队"},
	{Key: "events", Label: "事件"},
	{Key: "scripts", Label: "脚本"},
	{Key: "processes", Label: "进程管理"},
	{Key: "fe", Label: "前端上线"},
	{Key: "be", Label: "后端上线"},
	{Key: "container", Label: "容器管理"},
	{Key: "db", Label: "数据库管理"},
	{Key: "files", Label: "上传下载"},
	{Key: "tokens", Label: "口令"},
}

// AdminMenus 是仅内置管理员可访问、不进入角色分配的菜单。
var AdminMenus = []Menu{
	{Key: "accounts", Label: "账号管理"},
	{Key: "roles", Label: "角色管理"},
	{Key: "deploy", Label: "客户端部署"},
}

// moduleMenu 把 MCP 模块映射到菜单。工具动作由 Tool.ReadOnly 决定。
var moduleMenu = map[string]string{
	"machine":   "machines",
	"fs":        "machines",
	"metrics":   "machines",
	"exec":      "machines",
	"script":    "scripts",
	"operation": "approvals",
	"file":      "files",
	"fe":        "fe",
	"be":        "be",
	"container": "container",
	"db":        "db",
}

// Perm 拼出菜单权限串，例如 "machines.query"。
func Perm(menu, action string) string { return menu + "." + action }

// ParsePerm 拆菜单权限串。格式不合法返回 false。
func ParsePerm(p string) (menu, action string, ok bool) {
	i := strings.LastIndexByte(p, '.')
	if i <= 0 || i == len(p)-1 {
		return "", "", false
	}
	menu, action = p[:i], p[i+1:]
	if action != ActionQuery && action != ActionEdit {
		return "", "", false
	}
	if !hasMenu(menu) {
		return "", "", false
	}
	return menu, action, true
}

// ValidPerm 判断权限串是否是合法的可分配菜单权限。
func ValidPerm(p string) bool {
	_, _, ok := ParsePerm(p)
	return ok
}

func hasMenu(key string) bool {
	for _, m := range Menus {
		if m.Key == key {
			return true
		}
	}
	return false
}

// MenuLabel 返回菜单中文名。
func MenuLabel(key string) string {
	for _, m := range Menus {
		if m.Key == key {
			return m.Label
		}
	}
	for _, m := range AdminMenus {
		if m.Key == key {
			return m.Label
		}
	}
	return key
}

// AllPerms 返回全部可分配的菜单权限（查询与编辑）。
func AllPerms() []string {
	out := make([]string, 0, len(Menus)*2)
	for _, m := range Menus {
		out = append(out, Perm(m.Key, ActionQuery), Perm(m.Key, ActionEdit))
	}
	sort.Strings(out)
	return out
}

// CleanPerms 去重、校验并排序。遇到非法权限返回 false。
func CleanPerms(perms []string) ([]string, bool) {
	seen := map[string]bool{}
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !ValidPerm(p) {
			return nil, false
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, true
}

// Has 判断权限集合是否包含指定权限。
func Has(perms []string, want string) bool {
	for _, p := range perms {
		if p == want {
			return true
		}
	}
	return false
}

// Intersect 返回两个权限集合的交集。
func Intersect(a, b []string) []string {
	set := map[string]bool{}
	for _, p := range a {
		set[p] = true
	}
	out := make([]string, 0)
	for _, p := range b {
		if set[p] {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// ToolPerm 返回一个 MCP 工具需要的菜单权限。
func ToolPerm(toolName string) (string, bool) {
	m, t, ok := module.FindByTool(toolName)
	if !ok {
		return "", false
	}
	menu, ok := moduleMenu[m.Name]
	if !ok {
		return "", false
	}
	action := ActionEdit
	if t.ReadOnly {
		action = ActionQuery
	}
	return Perm(menu, action), true
}

// ScopesForPerms 把菜单权限展开成 MCP 模块子权限集合。
func ScopesForPerms(perms []string) []string {
	set := map[string]bool{}
	for _, p := range perms {
		set[p] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0)
	for _, m := range module.All() {
		menu, ok := moduleMenu[m.Name]
		if !ok {
			continue
		}
		for _, t := range m.Tools {
			action := ActionEdit
			if t.ReadOnly {
				action = ActionQuery
			}
			if !set[Perm(menu, action)] {
				continue
			}
			sc := module.Scope(m.Name, t.SubPerm)
			if !seen[sc] {
				seen[sc] = true
				out = append(out, sc)
			}
		}
	}
	sort.Strings(out)
	return out
}

// PermsForScopes 把旧模块子权限映射成菜单权限（legacy 用户/旧 token 迁移用）。
func PermsForScopes(scopes []string) []string {
	set := map[string]bool{}
	for _, sc := range scopes {
		set[sc] = true
	}
	seen := map[string]bool{}
	out := make([]string, 0)
	for _, m := range module.All() {
		menu, ok := moduleMenu[m.Name]
		if !ok {
			continue
		}
		for _, t := range m.Tools {
			if !set[module.Scope(m.Name, t.SubPerm)] {
				continue
			}
			action := ActionEdit
			if t.ReadOnly {
				action = ActionQuery
			}
			p := Perm(menu, action)
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ValidateCatalog 检查所有已注册 MCP 工具都有菜单归属。
func ValidateCatalog() error {
	for _, m := range module.All() {
		if _, ok := moduleMenu[m.Name]; !ok {
			return &CatalogError{Module: m.Name}
		}
	}
	return nil
}

// CatalogError 表示有模块没有登记菜单归属。
type CatalogError struct{ Module string }

func (e *CatalogError) Error() string {
	return "rbac: 模块 " + e.Module + " 没有登记菜单归属"
}
