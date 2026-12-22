// Package exec 是受控执行模块的 CP 侧声明。
//
// 真正执行在节点上（agent/execop），dispatch 把调用下发过去。本包只声明
// "有哪些工具、要什么子权限、哪个字段是可执行文件、要不要审批"。
//
// 入参里**没有命令字符串**：execEntry 是白名单里的绝对路径，argv 是参数
// 数组。shell 永远不参与——这从类型上就堵死了 "; rm -rf /" 被解释的可能。
package exec

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"paw/internal/core/querycmd"
	"paw/internal/module"
	"paw/internal/proto"
)

// Name 同时是工具名前缀与 capability 名。
const Name = "exec"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"run"}

var errNodeOnly = errors.New("exec: 这是节点侧工具，CP 不该本地执行它")

func init() {
	m := &module.Module{
		Name:       Name,
		Plane:      module.PlaneAgent,
		Capability: Name,
		SubPerms:   SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "exec.run",
		SubPerm:     "run",
		Description: "在白名单内的可执行文件上运行一条命令。只收可执行路径与参数数组，不收命令字符串。**需要人工批准**。",
		ReadOnly:    false,
		Destructive: true,
		// Destructive 且 ApprovalNone 会在注册期 panic：执行外部程序永远可能
		// 改坏东西，不能有"不用批"的版本。用 Policy 是为了将来能按机器/参数
		// 细分，现在一律要批。
		Approval: module.ApprovalPolicy,
		Policy: func(ctx context.Context, c *module.Call, in any) module.Approval {
			return module.ApprovalAlways
		},
		Precheck: precheck,
	}, func(ctx context.Context, c *module.Call, in proto.ExecIn) (proto.ExecOut, error) {
		return proto.ExecOut{}, errNodeOnly
	})

	module.Register(m)
}

// precheck 决定这次执行允不允许。
//
// 两类命令走两条路：
//   - 查询命令（df / ps / cat ...，清单见 querycmd）：权限只来自控制台主机
//     详情里勾选的"默认权限"，与 execDirs 白名单无关；没勾就拒。
//   - 其它可执行文件：照旧看 execDirs / execFiles 白名单。
//
// 查询命令还要求路径在系统 bin 目录下，防止有人拿 /tmp/df 冒充 df 绕过。
func precheck(ctx context.Context, c *module.Call, in any) error {
	v, ok := in.(proto.ExecIn)
	if !ok {
		return nil
	}
	if v.ExecEntry == "" {
		return module.Deny(module.DenyWhitelist,
			"execEntry 不能为空：必须给白名单里的可执行文件绝对路径",
			"入参缺 execEntry")
	}
	if base := path.Base(v.ExecEntry); isSystemBin(v.ExecEntry) && querycmd.IsQuery(base) {
		if !querycmd.SafeToRun(base) {
			return module.Deny(module.DenyWhitelist,
				fmt.Sprintf("查询命令 %s 不支持走查询权限通道（可执行任意程序或交互逃逸），请改用 execDirs 白名单", base),
				"execEntry "+v.ExecEntry+" 是危险查询命令")
		}
		if !slices.Contains(c.QueryPerms, base) {
			return module.Deny(module.DenyWhitelist,
				fmt.Sprintf("查询命令 %s 没有在主机默认权限里勾选，请到控制台主机详情开启", base),
				"execEntry "+v.ExecEntry+" 的查询命令未在该机器启用")
		}
		if err := checkQueryArgs(c, base, v.Argv); err != nil {
			return err
		}
		return nil
	}
	return c.Whitelist.AllowExec(v.ExecEntry)
}

// fileQueryCmds 是会把参数当文件/目录读取的查询命令；这些参数必须落在
// paths.read 白名单内，否则 cat /etc/shadow 之类的调用会绕过读白名单。
var fileQueryCmds = map[string]bool{
	"cat": true, "head": true, "tail": true, "grep": true, "od": true,
	"stat": true, "file": true, "ls": true, "du": true, "wc": true,
	"lsof": true,
}

// optionTakesValue 判断某个选项是否要消费下一个参数；不同命令的同名选项
// 语义不同（cat -n 是开关，head -n 5 的 -n 要消费数字），不能一刀切。
func optionTakesValue(cmd, opt string) bool {
	switch cmd {
	case "head", "tail":
		return opt == "-n" || opt == "-c"
	case "grep":
		return opt == "-e" || opt == "-A" || opt == "-B" || opt == "-C" || opt == "-m"
	case "od":
		return opt == "-N" || opt == "-j" || opt == "-w" || opt == "-t"
	case "du":
		return opt == "-d" || opt == "-B"
	case "stat":
		return opt == "-c"
	}
	return false
}

func checkQueryArgs(c *module.Call, cmd string, argv []string) error {
	if !fileQueryCmds[cmd] {
		return nil
	}
	skipNext := false
	nextIsPath := false
	patternSeen := false
	checkPath := func(a string) error {
		if err := c.Whitelist.AllowRead(a); err != nil {
			return module.Deny(module.DenyWhitelist,
				fmt.Sprintf("查询命令 %s 的参数 %q 不在 paths.read 白名单内", cmd, a),
				"查询命令参数越界: "+a)
		}
		return nil
	}
	for _, a := range argv {
		if nextIsPath {
			nextIsPath = false
			if err := checkPath(a); err != nil {
				return err
			}
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			switch {
			case a == "-e" || a == "--regexp":
				if cmd == "grep" {
					patternSeen = true
				}
				skipNext = true
			case strings.HasPrefix(a, "--regexp="):
				if cmd == "grep" {
					patternSeen = true
				}
			case a == "-f" || a == "--file":
				nextIsPath = true
			case strings.HasPrefix(a, "--file="):
				if err := checkPath(strings.TrimPrefix(a, "--file=")); err != nil {
					return err
				}
			case cmd == "file" && (a == "-f" || a == "-m"):
				nextIsPath = true
			case optionTakesValue(cmd, a):
				skipNext = true
			}
			continue
		}
		if cmd == "grep" && !patternSeen {
			patternSeen = true
			continue
		}
		if err := checkPath(a); err != nil {
			return err
		}
	}
	return nil
}

// systemBinDirs 是查询命令允许出现的系统目录。
var systemBinDirs = map[string]bool{
	"/bin": true, "/usr/bin": true, "/sbin": true, "/usr/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

func isSystemBin(p string) bool {
	return path.IsAbs(p) && systemBinDirs[path.Dir(path.Clean(p))]
}
