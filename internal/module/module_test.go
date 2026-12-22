package module

import (
	"context"
	"reflect"
	"testing"
)

type demoIn struct {
	Path string `json:"path"`
	N    int    `json:"n"`
}

type demoOut struct {
	OK bool `json:"ok"`
}

func demoModule() *Module {
	m := &Module{
		Name:       "demo",
		Plane:      PlaneAgent,
		Capability: "demo",
		SubPerms:   []string{"read", "write"},
		Migrations: []Migration{{Name: "demo_001_init.sql", SQL: "SELECT 1;"}},
	}
	AddTool(m, Tool{
		Name: "demo.get", SubPerm: "read", ReadOnly: true, Approval: ApprovalNone,
	}, func(ctx context.Context, c *Call, in demoIn) (demoOut, error) {
		return demoOut{OK: in.Path != ""}, nil
	})
	AddTool(m, Tool{
		Name: "demo.put", SubPerm: "write", Destructive: true, Approval: ApprovalAlways,
	}, func(ctx context.Context, c *Call, in demoIn) (demoOut, error) {
		return demoOut{OK: true}, nil
	})
	return m
}

func localModule() *Module {
	m := &Module{
		Name:     "demolocal",
		Plane:    PlaneLocal,
		SubPerms: []string{"query"},
	}
	AddTool(m, Tool{
		Name: "demolocal.query", SubPerm: "query", ReadOnly: true, Approval: ApprovalNone,
	}, func(ctx context.Context, c *Call, in demoIn) (demoOut, error) {
		return demoOut{OK: true}, nil
	})
	return m
}

// ── 注册期校验 ────────────────────────────

func TestValidateAcceptsGoodModule(t *testing.T) {
	if err := validate(demoModule()); err != nil {
		t.Fatalf("合法模块被拒: %v", err)
	}
	if err := validate(localModule()); err != nil {
		t.Fatalf("合法本地模块被拒: %v", err)
	}
}

func TestValidateRejectsNil(t *testing.T) {
	if err := validate(nil); err == nil {
		t.Fatal("nil 模块应当被拒")
	}
}

func TestValidateRejectsBadToolPrefix(t *testing.T) {
	m := demoModule()
	m.Tools[0].Name = "other.get"
	if err := validate(m); err == nil {
		t.Fatal("工具名前缀不符应当被拒")
	}
}

func TestValidateRejectsUndeclaredSubPerm(t *testing.T) {
	m := demoModule()
	m.Tools[0].SubPerm = "admin"
	if err := validate(m); err == nil {
		t.Fatal("未声明的子权限应当被拒")
	}
}

func TestValidateRejectsDeadSubPerm(t *testing.T) {
	m := demoModule()
	m.Tools = m.Tools[:1] // 去掉 write 那个工具，留下死权限
	if err := validate(m); err == nil {
		t.Fatal("死权限应当被拒")
	}
}

func TestValidateRejectsDestructiveWithoutApproval(t *testing.T) {
	m := demoModule()
	m.Tools[1].Approval = ApprovalNone
	if err := validate(m); err == nil {
		t.Fatal("Destructive + ApprovalNone 应当被拒")
	}
}

func TestValidateRejectsPolicyWithoutFunc(t *testing.T) {
	m := demoModule()
	m.Tools[0].Approval = ApprovalPolicy
	if err := validate(m); err == nil {
		t.Fatal("ApprovalPolicy 缺 Policy 应当被拒")
	}
}

func TestValidateRejectsAgentWithoutCapability(t *testing.T) {
	m := demoModule()
	m.Capability = ""
	if err := validate(m); err == nil {
		t.Fatal("PlaneAgent 缺 Capability 应当被拒")
	}
}

func TestValidateRejectsLocalWithCapability(t *testing.T) {
	m := demoModule()
	m.Plane = PlaneLocal
	if err := validate(m); err == nil {
		t.Fatal("PlaneLocal 带 Capability 应当被拒")
	}
}

func TestValidateRejectsBadMigrationName(t *testing.T) {
	m := demoModule()
	m.Migrations = []Migration{{Name: "init.sql", SQL: "SELECT 1;"}}
	if err := validate(m); err == nil {
		t.Fatal("迁移文件名不合规应当被拒")
	}
}

func TestValidateRejectsHandWrittenTool(t *testing.T) {
	m := demoModule()
	m.Tools = append(m.Tools, Tool{Name: "demo.raw", SubPerm: "read"})
	if err := validate(m); err == nil {
		t.Fatal("绕过 AddTool 的工具应当被拒")
	}
}

// ── 注册表 ────────────────────────────────

func TestRegisterAndLookup(t *testing.T) {
	Register(demoModule())

	if _, ok := Get("demo"); !ok {
		t.Fatal("注册后应当能取到 demo")
	}

	m, tool, ok := FindByTool("demo.get")
	if !ok || m.Name != "demo" || tool.SubPerm != "read" {
		t.Fatalf("FindByTool 结果不对: ok=%v tool=%v", ok, tool)
	}

	if _, _, ok := FindByTool("demo.nope"); ok {
		t.Fatal("不存在的工具应当查不到")
	}
	if _, _, ok := FindByTool("nodot"); ok {
		t.Fatal("没有点号的工具名应当查不到")
	}
	if _, _, ok := FindByTool(".x"); ok {
		t.Fatal("点号开头的工具名应当查不到")
	}
}

func TestAllIsSorted(t *testing.T) {
	all := All()
	for i := 1; i < len(all); i++ {
		if all[i-1].Name >= all[i].Name {
			t.Fatalf("All() 未按模块名排序: %q >= %q", all[i-1].Name, all[i].Name)
		}
	}
}

// ── AddTool 与调用 ─────────────────────────

func TestAddToolRecordsTypes(t *testing.T) {
	m := demoModule()
	if got, want := m.Tools[0].InputType(), reflect.TypeOf(demoIn{}); got != want {
		t.Fatalf("InputType = %v, 期望 %v", got, want)
	}
	if got, want := m.Tools[0].OutputType(), reflect.TypeOf(demoOut{}); got != want {
		t.Fatalf("OutputType = %v, 期望 %v", got, want)
	}
}

func TestInvokeDecodesJSON(t *testing.T) {
	m := demoModule()
	res, err := m.Tools[0].Invoke(context.Background(), nil, []byte(`{"path":"/var/log","n":3}`))
	if err != nil {
		t.Fatalf("调用失败: %v", err)
	}
	out, ok := res.(demoOut)
	if !ok {
		t.Fatalf("返回值类型不对: %T", res)
	}
	if !out.OK {
		t.Fatal("handler 收到的入参不对，Path 为空")
	}
}

func TestInvokeRejectsBadJSON(t *testing.T) {
	m := demoModule()
	if _, err := m.Tools[0].Invoke(context.Background(), nil, []byte(`{`)); err == nil {
		t.Fatal("坏 JSON 应当报错")
	}
}

func TestInvokeAcceptsEmptyBody(t *testing.T) {
	m := demoModule()
	if _, err := m.Tools[0].Invoke(context.Background(), nil, nil); err != nil {
		t.Fatalf("空 body 应当按零值处理，实际: %v", err)
	}
}

func TestRequiresApprovalFailsClosed(t *testing.T) {
	tl := Tool{Approval: ApprovalPolicy} // Policy 为 nil
	if got := tl.RequiresApproval(context.Background(), nil, nil); got != ApprovalAlways {
		t.Fatalf("声明不完整时应当取最严，实际 %s", got)
	}

	tl = Tool{Approval: ApprovalPolicy, Policy: func(context.Context, *Call, any) Approval {
		return ApprovalNone
	}}
	if got := tl.RequiresApproval(context.Background(), nil, nil); got != ApprovalNone {
		t.Fatalf("Policy 返回 None 时应当是 None，实际 %s", got)
	}
}

// ── 闸门 ──────────────────────────────────

func TestScopeString(t *testing.T) {
	if got := Scope("fs", "read"); got != "fs.read" {
		t.Fatalf("Scope = %q, 期望 fs.read", got)
	}
}

func TestGateRejectsScopeFirst(t *testing.T) {
	m := demoModule()
	g := Gate{TokenScopes: nil, UserCeiling: nil, Capabilities: nil}
	assertLayer(t, g.Check(m, &m.Tools[0], "10.0.0.1"), DenyScope)
}

func TestGateRejectsUserCeiling(t *testing.T) {
	m := demoModule()
	g := Gate{
		TokenScopes:  []string{"demo.read"},
		UserCeiling:  nil,
		Capabilities: []string{"demo"},
	}
	assertLayer(t, g.Check(m, &m.Tools[0], "10.0.0.1"), DenyUser)
}

func TestGateRejectsMissingCapability(t *testing.T) {
	m := demoModule()
	g := Gate{
		TokenScopes:  []string{"demo.read"},
		UserCeiling:  []string{"demo.read"},
		Capabilities: nil,
	}
	assertLayer(t, g.Check(m, &m.Tools[0], "10.0.0.1"), DenyCapability)
}

func TestGatePassesWhenAllPresent(t *testing.T) {
	m := demoModule()
	g := Gate{
		TokenScopes:  []string{"demo.read"},
		UserCeiling:  []string{"demo.read"},
		Capabilities: []string{"demo"},
	}
	if err := g.Check(m, &m.Tools[0], "10.0.0.1"); err != nil {
		t.Fatalf("全部齐备应当放行，实际: %v", err)
	}
}

func TestGateIgnoresCapabilityForLocalPlane(t *testing.T) {
	m := localModule()
	g := Gate{
		TokenScopes:  []string{"demolocal.query"},
		UserCeiling:  []string{"demolocal.query"},
		Capabilities: nil,
	}
	if err := g.Check(m, &m.Tools[0], ""); err != nil {
		t.Fatalf("PlaneLocal 不该查能力，实际: %v", err)
	}
}

func assertLayer(t *testing.T, err error, want DenyLayer) {
	t.Helper()
	if err == nil {
		t.Fatalf("应当被拒（%s），实际放行", want)
	}
	d, ok := As(err)
	if !ok {
		t.Fatalf("应当返回 *DenyError，实际 %T: %v", err, err)
	}
	if d.Layer != want {
		t.Fatalf("拒绝层应当是 %s，实际 %s: %v", want, d.Layer, err)
	}
}

// ── 白名单 ────────────────────────────────

func TestAllowReadContainment(t *testing.T) {
	w := Whitelist{Read: []string{"/var/log"}}

	if err := w.AllowRead("/var/log"); err != nil {
		t.Fatalf("根路径自身应当放行: %v", err)
	}
	if err := w.AllowRead("/var/log/app/app.log"); err != nil {
		t.Fatalf("子路径应当放行: %v", err)
	}
	// 前缀相同但不是子目录，必须拒。用 HasPrefix 而不加分隔符就会在这里出错。
	if err := w.AllowRead("/var/logx/app.log"); err == nil {
		t.Fatal("/var/logx 不是 /var/log 的子目录，应当被拒")
	}
	if err := w.AllowRead("/etc/passwd"); err == nil {
		t.Fatal("白名单外应当被拒")
	}
}

func TestAllowRejectsDotDot(t *testing.T) {
	w := Whitelist{Read: []string{"/var/log"}}
	if err := w.AllowRead("/var/log/../etc/shadow"); err == nil {
		t.Fatal("含 .. 的路径应当被拒，而不是静默折叠")
	}
}

func TestAllowRejectsRelative(t *testing.T) {
	w := Whitelist{Read: []string{"/var/log"}}
	if err := w.AllowRead("var/log/app.log"); err == nil {
		t.Fatal("相对路径应当被拒")
	}
}

func TestDenyWinsOverAllow(t *testing.T) {
	w := Whitelist{
		Read: []string{"/etc"},
		Deny: []string{"*.pem", "/etc/shadow"},
	}

	if err := w.AllowRead("/etc/app.conf"); err != nil {
		t.Fatalf("/etc/app.conf 应当放行: %v", err)
	}
	assertLayer(t, w.AllowRead("/etc/server.pem"), DenyWhitelist)
	assertLayer(t, w.AllowRead("/etc/shadow"), DenyWhitelist)
	// 名字相近但不是 deny 项，应当放行
	if err := w.AllowRead("/etc/shadow.conf"); err != nil {
		t.Fatalf("/etc/shadow.conf 不该被 /etc/shadow 规则命中: %v", err)
	}
}

func TestDenyMatchesBasename(t *testing.T) {
	w := Whitelist{
		Read: []string{"/home"},
		Deny: []string{"id_rsa"},
	}
	assertLayer(t, w.AllowRead("/home/deploy/id_rsa"), DenyWhitelist)
	if err := w.AllowRead("/home/deploy/id_rsa.pub"); err != nil {
		t.Fatalf("id_rsa.pub 不该被 id_rsa 规则命中: %v", err)
	}
}

func TestAllowExecUsesSameRules(t *testing.T) {
	w := Whitelist{
		Exec: []string{"/usr/bin/journalctl", "/opt/paw"},
		Deny: []string{"/opt/paw/secret"},
	}
	if err := w.AllowExec("/usr/bin/journalctl"); err != nil {
		t.Fatalf("白名单内应当放行: %v", err)
	}
	if err := w.AllowExec("/opt/paw/restart.sh"); err != nil {
		t.Fatalf("目录内应当放行: %v", err)
	}
	assertLayer(t, w.AllowExec("/bin/sh"), DenyWhitelist)
	assertLayer(t, w.AllowExec("/opt/paw/secret/x"), DenyWhitelist)
}

func TestAllowWrite(t *testing.T) {
	w := Whitelist{Write: []string{"/opt/app/conf"}}
	if err := w.AllowWrite("/opt/app/conf/app.yml"); err != nil {
		t.Fatalf("写根内应当放行: %v", err)
	}
	assertLayer(t, w.AllowWrite("/opt/app/bin/app"), DenyWhitelist)
}
