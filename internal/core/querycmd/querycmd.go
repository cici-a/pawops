// Package querycmd 是"查询命令权限"的目录。
//
// 清单内置在下方 Catalog 中：系统信息、文件目录查询、帮助/手册查询三类只读查询命令。
// 每台机器在控制台主机详情里勾选允许 MCP 执行哪些，默认全勾。exec.run 的
// 预检拿这份目录判断某个命令是不是"查询命令"——是的话，权限只来自机器的
// 勾选结果，不再看 execDirs 白名单。
package querycmd

import (
	"fmt"
	"sort"
)

// Entry 是一条可勾选的查询命令。
type Entry struct {
	// Cmd 是可执行文件名，与 execEntry 的 basename 比对。
	Cmd string `json:"cmd"`
	// Label 是中文说明，只给人看。
	Label string `json:"label"`
}

// Group 是一类查询命令。
type Group struct {
	Name    string  `json:"name"`
	Entries []Entry `json:"entries"`
}

// Catalog 是全部可勾选的查询命令。顺序即控制台上的展示顺序。
var Catalog = []Group{
	{Name: "系统信息", Entries: []Entry{
		{"uname", "系统内核信息"},
		{"hostname", "主机名"},
		{"uptime", "开机时长、负载"},
		{"who", "登录用户"},
		{"w", "登录用户与活动"},
		{"last", "登录历史"},
		{"df", "磁盘分区使用率"},
		{"du", "目录文件大小"},
		{"free", "内存、swap 使用"},
		{"top", "进程实时状态"},
		{"htop", "进程实时状态（交互式）"},
		{"ps", "进程快照"},
		{"pidof", "查进程 PID"},
		{"lsof", "文件占用、端口占用"},
		{"netstat", "网络连接、端口"},
		{"ss", "网络连接、端口"},
		{"ip", "网卡 IP 信息（ip addr）"},
		{"ifconfig", "网卡 IP 信息"},
		{"route", "路由表"},
		{"dmesg", "内核日志"},
		{"lsblk", "块设备、磁盘"},
		{"blkid", "块设备 UUID"},
		{"env", "环境变量"},
		{"printenv", "环境变量"},
	}},
	{Name: "文件目录查询", Entries: []Entry{
		{"ls", "列出目录内容"},
		{"pwd", "当前路径"},
		{"stat", "文件详细属性"},
		{"file", "判断文件类型"},
		{"which", "命令所在路径"},
		{"whereis", "命令、源码、手册位置"},
		{"type", "区分内置 / 外部命令"},
		{"find", "搜索文件"},
		{"grep", "文本过滤匹配"},
		{"cat", "读取文件全部内容"},
		{"more", "分页查看文件"},
		{"less", "分页查看文件"},
		{"head", "查看文件开头"},
		{"tail", "查看文件末尾"},
		{"wc", "统计行数、单词、字节"},
		{"od", "二进制查看文件"},
	}},
	{Name: "帮助 / 手册查询", Entries: []Entry{
		{"man", "命令手册"},
		{"help", "shell 内置命令帮助"},
		{"info", "info 文档"},
	}},
}

var index = func() map[string]int {
	m := map[string]int{}
	i := 0
	for _, g := range Catalog {
		for _, e := range g.Entries {
			m[e.Cmd] = i
			i++
		}
	}
	return m
}()

// Defaults 返回默认勾选的全部命令（按目录顺序）。
func Defaults() []string {
	out := make([]string, 0, len(index))
	for _, g := range Catalog {
		for _, e := range g.Entries {
			out = append(out, e.Cmd)
		}
	}
	return out
}

// Total 是目录里的命令总数。
func Total() int { return len(index) }

// IsQuery 判断命令名是否在目录里。
func IsQuery(cmd string) bool {
	_, ok := index[cmd]
	return ok
}

// unsafe 是虽然名字在目录里、但可以执行任意命令或逃逸出只读查询边界的命令：
// env 能执行程序，find 能 -exec，less/more/man/info/help/top/htop 能进入交互
// 或启动 pager/shell。它们不能走“查询命令”免 execDirs 的路径。
var unsafe = map[string]bool{
	"env": true, "find": true, "less": true, "more": true,
	"man": true, "info": true, "help": true, "top": true, "htop": true,
}

// SafeToRun 判断该查询命令是否允许走查询权限通道。
func SafeToRun(cmd string) bool {
	return IsQuery(cmd) && !unsafe[cmd]
}

// Effective 把存储值解析成生效的勾选集合。
//
// nil 表示这台机器从没配置过（列是空串），按默认全勾处理；非 nil 的切片
// （包括空切片）就是用户显式勾选的结果，空切片表示一个都不允许。
func Effective(stored []string) []string {
	if stored == nil {
		return Defaults()
	}
	return stored
}

// Normalize 校验并规范化一组勾选结果：每条都必须在目录里，去重，按目录顺序。
func Normalize(cmds []string) ([]string, error) {
	seen := make(map[string]bool, len(cmds))
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		if !IsQuery(c) {
			return nil, fmt.Errorf("未知的查询命令: %q", c)
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return index[out[i]] < index[out[j]] })
	return out, nil
}
