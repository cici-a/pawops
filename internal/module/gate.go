package module

import (
	"path"
	"strings"
)

// Scope 把模块名与子权限拼成签发 token 时用的字符串，例如 "fs.read"。
//
// 审计、白名单判定、界面上的可达矩阵都用这一个格式，不要各处自己拼。
func Scope(moduleName, perm string) string {
	return moduleName + "." + perm
}

// Gate 是判定一次调用所需的事实快照。dispatch 从 store 取好后传进来，
// 本包不做任何 IO——这样闸门逻辑可以离线单测。
type Gate struct {
	// TokenScopes 是 token 勾选的子权限，"module.perm" 形式。
	TokenScopes []string
	// UserCeiling 是 token 所属用户的权限上限，同格式。
	UserCeiling []string
	// Capabilities 是目标机上报的 capability 名。
	Capabilities []string
}

// Check 依次判 scope、用户上限、能力。
//
// 白名单要看入参（哪个字段是路径），所以不在本函数里：dispatch 在 Check
// 通过之后调用 Tool.Precheck。
//
// 顺序是契约的一部分，不要调换：先答"你的 token 有没有这个权限"，
// 再答"你的用户上限让不让你有这个权限"，最后答"那台机器支不支持"。
// 这个顺序决定了拒绝原因是最好回答的那一个。
func (g Gate) Check(m *Module, t *Tool, machineID string) error {
	scope := Scope(m.Name, t.SubPerm)

	if !hasString(g.TokenScopes, scope) {
		return Deny(DenyScope,
			"这个 token 没有勾选 "+scope,
			"token scope 缺 "+scope)
	}
	if !hasString(g.UserCeiling, scope) {
		return Deny(DenyUser,
			"所属用户的权限上限不含 "+scope,
			"user ceiling 缺 "+scope)
	}
	if m.Plane == PlaneAgent && !hasString(g.Capabilities, m.Capability) {
		return Deny(DenyCapability,
			"目标机 "+machineID+" 的 agent 不支持 "+m.Name+"，需要升级",
			"capability "+m.Capability+" 缺失，machine="+machineID)
	}
	return nil
}

// AllowRead 判断一个路径是否落在 paths.read 内。
func (w Whitelist) AllowRead(p string) error { return w.allow(w.Read, "paths.read", p) }

// AllowWrite 判断一个路径是否落在 writeRoots 内。
func (w Whitelist) AllowWrite(p string) error { return w.allow(w.Write, "writeRoots", p) }

// AllowExec 判断一个可执行文件是否落在 execDirs / execFiles 内。
func (w Whitelist) AllowExec(p string) error { return w.allow(w.Exec, "execDirs", p) }

// allow 是三个 Allow* 的共同实现。
//
// denyPaths 先判：被硬拒规则覆盖的路径，无论在哪一档都拒绝。顺序不能反。
func (w Whitelist) allow(roots []string, label, p string) error {
	clean, ok := normalizePath(p)
	if !ok {
		return Deny(DenyWhitelist,
			"路径必须是绝对路径，且不能含 ..",
			"非法路径 "+p)
	}

	for _, d := range w.Deny {
		if MatchesDeny(d, clean) {
			return Deny(DenyWhitelist,
				"这个路径被硬拒规则挡住",
				"denyPaths 命中 "+d+"，path="+clean)
		}
	}

	for _, r := range roots {
		rc, ok := normalizePath(r)
		if !ok {
			continue
		}
		if clean == rc || strings.HasPrefix(clean, rc+"/") {
			return nil
		}
	}

	return Deny(DenyWhitelist,
		"该路径不在 "+label+" 白名单内",
		label+" 未覆盖 "+clean)
}

// normalizePath 把路径规范成绝对形式，并拒绝任何含 .. 的输入。
//
// 这里刻意不做"折叠 .."的处理：/a/../b 直接拒，而不是静默变成 /b。
// 静默折叠会让调用方以为自己碰的是别的路径。
func normalizePath(p string) (string, bool) {
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", false
		}
	}
	return path.Clean(p), true
}

// MatchesDeny 判断路径是否被一条 denyPaths 规则覆盖。
//
// 支持三种写法：
//   - 绝对路径      /etc/shadow      命中自身与其下的所有路径
//   - 通配符        *.pem  id_rsa*   按 basename 匹配，也按全路径匹配
//   - 纯文件名      id_rsa           按 basename 匹配
//
// 导出是为了让 CP 侧的白名单判定和 agent 侧的 guard 用同一套规则。两边各写
// 一份的话，迟早出现"CP 拒了节点放行"或反过来的组合——那种漏洞不会有人发现。
//
// 调用方传进来的 p 必须是斜杠分隔的路径：本函数用 path 包，不是 filepath。
func MatchesDeny(pattern, p string) bool {
	if pattern == "" {
		return false
	}

	if strings.ContainsAny(pattern, "*?[") {
		if ok, _ := path.Match(pattern, path.Base(p)); ok {
			return true
		}
		ok, _ := path.Match(pattern, p)
		return ok
	}

	if strings.HasPrefix(pattern, "/") {
		return p == pattern || strings.HasPrefix(p, pattern+"/")
	}

	return path.Base(p) == pattern
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
