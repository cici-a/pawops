// Package guard 是 agent 侧的路径二次校验，七步。
//
// 它和 CP 侧的 module.Gate 是**两套独立判定**，不是冗余：CP 判的是"这个 token
// 能不能碰这个白名单条目"，agent 判的是"这个真实路径到底落在哪"。CP 看不到
// 符号链接，看不到硬链接，看到的是调用方声称的路径字符串。只拒一边等于没拒。
//
// 七步顺序不可调换，理由见每一步的注释。
package guard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"paw/internal/core/safepath"
	"paw/internal/module"
)

// Mode 决定用白名单的哪一档。
type Mode int

const (
	// Read 用 paths.read。
	Read Mode = iota
	// Write 用 writeRoots。
	Write
	// Exec 用 execDirs / execFiles。
	Exec
)

func (m Mode) String() string {
	switch m {
	case Write:
		return "write"
	case Exec:
		return "exec"
	default:
		return "read"
	}
}

// Denied 表示路径被某一步拒绝。Step 直接写进错误信息，便于排查。
type Denied struct {
	Step   string
	Path   string
	Reason string
}

func (d *Denied) Error() string {
	return fmt.Sprintf("路径被拒（%s）: %s — %s", d.Step, d.Path, d.Reason)
}

func deny(step, p, reason string) error {
	return &Denied{Step: step, Path: p, Reason: reason}
}

// Guard 持有一份白名单，根已预先规范化。
type Guard struct {
	read, write, exec []string
	denyPatterns      []string
}

// New 从白名单构造 Guard。根不合格的会被跳过，不会让整份白名单失效。
func New(w module.Whitelist) *Guard {
	return &Guard{
		read:         normalizeRoots(w.Read),
		write:        normalizeRoots(w.Write),
		exec:         normalizeRoots(w.Exec),
		denyPatterns: w.Deny,
	}
}

// Resolve 走完七步，返回真实路径（已解析符号链接）。
//
// 返回真实路径而不是原始路径：后续的 os.Open 必须打开解析后的那个文件，
// 否则在校验和打开之间换掉符号链接就能读到白名单外的内容（TOCTOU）。
func (g *Guard) Resolve(p string, mode Mode) (string, error) {
	// 第 1 步：必须是绝对路径。
	// 相对路径的基准目录取决于进程 cwd，而 cwd 会变——按它判定等于没判定。
	if p == "" || !filepath.IsAbs(p) {
		return "", deny("第 1 步 绝对路径", p, "必须以根开始")
	}

	// 第 2 步：拒绝任何 ".." 段，且**不做折叠**。
	// 折叠成 /etc/passwd 之后就看不出调用方想干什么了，日志里也留不下证据。
	if hasDotDot(p) {
		return "", deny("第 2 步 上跳", p, `含 ".." 段，不做折叠`)
	}

	// 第 3 步：白名单根按同样规则规范化——已在 New 里做完。
	clean := filepath.Clean(p)

	// 第 4 步：解析符号链接。
	// 白名单写了 /var/log/app，而 /var/log/app 是指向 /etc 的符号链接时，
	// 不解析就等于把 /etc 放开了。
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", deny("第 4 步 解析符号链接", p, err.Error())
	}

	// 第 5 步：目录边界。
	if !g.within(real, mode) {
		return "", deny("第 5 步 白名单", p,
			"真实路径 "+real+" 不在 "+mode.String()+" 白名单的任何一个根之下")
	}

	// 第 6 步：denyPaths，原始路径与真实路径各匹配一次。
	// 只匹配真实路径的话，规则里写的 /etc/shadow 拦得住，但规则里写的是符号
	// 链接名就拦不住；只匹配原始路径则相反。两次都要。
	slashClean, slashReal := filepath.ToSlash(clean), filepath.ToSlash(real)
	for _, d := range g.denyPatterns {
		if module.MatchesDeny(d, slashClean) || module.MatchesDeny(d, slashReal) {
			return "", deny("第 6 步 denyPaths", p, "命中硬拒规则 "+d)
		}
	}

	// 第 7 步：硬链接逃逸。
	// 白名单内的文件如果是白名单外某个文件的硬链接，读它就等于读了外面那个。
	// 运维读的日志与配置 nlink 通常是 1，P1 取保守做法直接拒。
	info, err := os.Stat(real)
	if err != nil {
		return "", deny("第 7 步 硬链接", p, err.Error())
	}
	if info.Mode().IsRegular() {
		if n := nlink(info); n > 1 {
			return "", deny("第 7 步 硬链接", p,
				fmt.Sprintf("文件有 %d 个硬链接，可能指向白名单之外", n))
		}
	}

	return real, nil
}

// ResolveForCreate 校验一个"即将被创建"的写入路径。
//
// 与 Resolve 的区别：目标文件还不存在，EvalSymlinks 在它上面必然失败。
// 所以解析父目录，再拼上文件名——父目录必须在 writeRoots 内，文件名不能
// 带分隔符，也不能是一个指向别处的符号链接。
func (g *Guard) ResolveForCreate(p string) (string, error) {
	if p == "" || !filepath.IsAbs(p) {
		return "", deny("第 1 步 绝对路径", p, "必须以根开始")
	}
	if hasDotDot(p) {
		return "", deny("第 2 步 上跳", p, `含 ".." 段，不做折叠`)
	}

	clean := filepath.Clean(p)
	dir, base := filepath.Dir(clean), filepath.Base(clean)
	if base == "." || base == string(filepath.Separator) || base == "" {
		return "", deny("第 3 步 目标名", p, "不是一个文件路径")
	}

	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", deny("第 4 步 解析符号链接", p, err.Error())
	}
	if !g.within(realDir, Write) {
		return "", deny("第 5 步 白名单", p,
			"真实目录 "+realDir+" 不在 "+Write.String()+" 白名单的任何一个根之下")
	}

	real := filepath.Join(realDir, base)
	for _, d := range g.denyPatterns {
		if module.MatchesDeny(d, filepath.ToSlash(clean)) ||
			module.MatchesDeny(d, filepath.ToSlash(real)) {
			return "", deny("第 6 步 denyPaths", p, "命中硬拒规则 "+d)
		}
	}

	// 目标已经存在时不能是符号链接：往符号链接里 rename 会落到它指向的
	// 地方，而那可能是白名单外。
	if info, err := os.Lstat(real); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", deny("第 7 步 符号链接", p, "目标是符号链接，拒绝覆盖")
		}
		if info.Mode().IsRegular() {
			if n := nlink(info); n > 1 {
				return "", deny("第 7 步 硬链接", p,
					fmt.Sprintf("文件有 %d 个硬链接，可能指向白名单之外", n))
			}
		}
	}

	return real, nil
}

// within 判断 p 是否落在某个根之下。
//
// 必须按目录边界比较：裸 strings.HasPrefix(real, root) 会让根 /var/log 匹配到
// /var/logs/secret——多一个字符就是一个白名单外的目录。
func (g *Guard) within(real string, mode Mode) bool {
	for _, root := range g.roots(mode) {
		if real == root || strings.HasPrefix(real, root+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (g *Guard) roots(mode Mode) []string {
	switch mode {
	case Write:
		return g.write
	case Exec:
		return g.exec
	default:
		return g.read
	}
}

// Roots 返回某档已规范化的根，供错误信息与自检使用。
func (g *Guard) Roots(mode Mode) []string { return g.roots(mode) }

// normalizeRoots 规范化白名单根：绝对、无 ".."、解析符号链接。
//
// 不合格的根直接跳过。跳过是安全的（少一个根 = 少放行），而报错会让一个
// 写错的根拖垮整台机器的白名单——那台机就彻底不可用了。
//
// 解析后的真实根必须再过一次 safepath 判定：白名单写 /opt/app，而 /opt/app
// 是指向 /etc 的符号链接时，不能把 /etc 变成允许根。
func normalizeRoots(in []string) []string {
	out := make([]string, 0, len(in))
	for _, r := range in {
		if r == "" || !filepath.IsAbs(r) || hasDotDot(r) {
			continue
		}
		clean := filepath.Clean(r)
		if safepath.IsProtectedRoot(filepath.ToSlash(clean)) {
			continue
		}
		real, err := filepath.EvalSymlinks(clean)
		if err != nil {
			continue
		}
		if safepath.IsProtectedRoot(filepath.ToSlash(real)) {
			continue
		}
		out = append(out, real)
	}
	return out
}

func hasDotDot(p string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
