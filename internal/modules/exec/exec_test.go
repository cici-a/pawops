package exec

import (
	"context"
	"testing"

	"paw/internal/module"
	"paw/internal/module/modtest"
	"paw/internal/proto"
)

func TestContract(t *testing.T) { modtest.RunContract(t, "exec") }

func TestModuleShape(t *testing.T) {
	m, ok := module.Get("exec")
	if !ok {
		t.Fatal("exec 模块没注册")
	}
	if m.Plane != module.PlaneAgent {
		t.Errorf("exec 必须是 PlaneAgent")
	}
	if m.Capability != "exec" {
		t.Errorf("Capability 必须是 exec，实际 %q", m.Capability)
	}
	if len(m.Tools) != 1 || m.Tools[0].Name != "exec.run" {
		t.Fatalf("只应当有 exec.run，实际 %d 个工具", len(m.Tools))
	}

	tool := m.Tools[0]
	if !tool.Destructive {
		t.Error("exec.run 必须标 Destructive")
	}
	if tool.Approval != module.ApprovalPolicy {
		t.Errorf("exec.run 必须是 ApprovalPolicy（Destructive 配 ApprovalNone 会注册期 panic）")
	}
	if tool.Policy == nil {
		t.Fatal("ApprovalPolicy 必须有 Policy")
	}

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	if got := tool.RequiresApproval(context.Background(), call, proto.ExecIn{}); got != module.ApprovalAlways {
		t.Errorf("exec.run 应当恒需审批，实际 %s", got)
	}
}

func TestPrecheckRejectsOutsideExecRoots(t *testing.T) {
	m, _ := module.Get("exec")
	tool := m.Tools[0]

	call := module.NewCall("u", "t", "", module.Whitelist{Exec: []string{"/usr/local/bin"}}, nil)

	if err := tool.Precheck(context.Background(), call, proto.ExecIn{
		MachineID: "h", ExecEntry: "/bin/sh",
	}); err == nil {
		t.Fatal("execDirs 外的路径必须被拒")
	}

	if err := tool.Precheck(context.Background(), call, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/local/bin/deploy.sh",
	}); err != nil {
		t.Errorf("execDirs 内应当放行: %v", err)
	}
}

func TestPrecheckRejectsEmptyExecEntry(t *testing.T) {
	m, _ := module.Get("exec")
	call := module.NewCall("u", "t", "", module.Whitelist{Exec: []string{"/bin"}}, nil)

	if err := m.Tools[0].Precheck(context.Background(), call, proto.ExecIn{MachineID: "h"}); err == nil {
		t.Fatal("空 execEntry 必须被拒")
	}
}

// 查询命令的权限只来自主机勾选的默认权限：勾了就放行（即使不在 execDirs），
// 没勾就拒（即使在 execDirs）。
func TestPrecheckQueryCommandUsesQueryPerms(t *testing.T) {
	m, _ := module.Get("exec")
	tool := m.Tools[0]

	allowed := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	allowed.QueryPerms = []string{"df", "ps"}
	if err := tool.Precheck(context.Background(), allowed, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/df", Argv: []string{"-h"},
	}); err != nil {
		t.Errorf("df 已勾选应当放行: %v", err)
	}

	denied := module.NewCall("u", "t", "", module.Whitelist{Exec: []string{"/usr/bin"}}, nil)
	denied.QueryPerms = []string{"df"}
	if err := tool.Precheck(context.Background(), denied, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/ps",
	}); err == nil {
		t.Fatal("ps 没勾选必须被拒，哪怕它在 execDirs 里")
	}

	// 一个都没勾（空切片，不是 nil）也拒。
	none := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	none.QueryPerms = []string{}
	if err := tool.Precheck(context.Background(), none, proto.ExecIn{
		MachineID: "h", ExecEntry: "/bin/ls",
	}); err == nil {
		t.Fatal("空勾选集合必须全拒")
	}
}

// 非系统目录下的同名文件不算查询命令，照旧看 execDirs 白名单。
func TestPrecheckQueryCommandRequiresSystemBin(t *testing.T) {
	m, _ := module.Get("exec")
	tool := m.Tools[0]

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	call.QueryPerms = []string{"df"}
	if err := tool.Precheck(context.Background(), call, proto.ExecIn{
		MachineID: "h", ExecEntry: "/tmp/df",
	}); err == nil {
		t.Fatal("/tmp/df 不能靠查询命令权限放行")
	}

	// 非查询命令不受勾选影响，还是走白名单。
	other := module.NewCall("u", "t", "", module.Whitelist{Exec: []string{"/usr/local/bin"}}, nil)
	other.QueryPerms = []string{}
	if err := tool.Precheck(context.Background(), other, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/local/bin/app",
	}); err != nil {
		t.Errorf("非查询命令应当照旧看 execDirs: %v", err)
	}
}

func TestPrecheckRejectsDangerousQueryCommands(t *testing.T) {
	m, _ := module.Get("exec")
	tool := m.Tools[0]
	c := module.NewCall("u", "t", "", module.Whitelist{Read: []string{"/var/log"}}, nil)
	c.QueryPerms = []string{"env", "find", "less", "man"}
	for _, entry := range []string{"/usr/bin/env", "/usr/bin/find", "/usr/bin/less", "/usr/bin/man"} {
		if err := tool.Precheck(context.Background(), c, proto.ExecIn{
			MachineID: "h", ExecEntry: entry,
		}); err == nil {
			t.Errorf("%s 不应通过查询命令预检", entry)
		}
	}
}

func TestPrecheckQueryFileArgsMustBeInReadWhitelist(t *testing.T) {
	m, _ := module.Get("exec")
	tool := m.Tools[0]
	c := module.NewCall("u", "t", "", module.Whitelist{Read: []string{"/var/log"}}, nil)
	c.QueryPerms = []string{"cat", "grep", "head"}

	if err := tool.Precheck(context.Background(), c, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/cat", Argv: []string{"/etc/shadow"},
	}); err == nil {
		t.Fatal("cat 读白名单外文件必须被拒")
	}
	if err := tool.Precheck(context.Background(), c, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/cat", Argv: []string{"/var/log/app.log"},
	}); err != nil {
		t.Errorf("cat 读白名单内文件应放行: %v", err)
	}
	if err := tool.Precheck(context.Background(), c, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/grep", Argv: []string{"pattern", "/etc/shadow"},
	}); err == nil {
		t.Fatal("grep 读白名单外文件必须被拒")
	}
	if err := tool.Precheck(context.Background(), c, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/head", Argv: []string{"-n", "5", "/etc/shadow"},
	}); err == nil {
		t.Fatal("head 读白名单外文件必须被拒")
	}
	if err := tool.Precheck(context.Background(), c, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/cat", Argv: []string{"-n", "/etc/shadow"},
	}); err == nil {
		t.Fatal("cat -n 读白名单外文件必须被拒")
	}
	if err := tool.Precheck(context.Background(), c, proto.ExecIn{
		MachineID: "h", ExecEntry: "/usr/bin/grep", Argv: []string{"-e", "root", "/etc/shadow"},
	}); err == nil {
		t.Fatal("grep -e 读白名单外文件必须被拒")
	}
}
