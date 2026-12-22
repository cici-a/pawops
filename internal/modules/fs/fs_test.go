package fs

import (
	"context"
	"strings"
	"testing"

	"paw/internal/module"
	"paw/internal/module/modtest"
	"paw/internal/proto"
)

// TestContract 跑每个模块都必须跑的四条闸门用例。
func TestContract(t *testing.T) { modtest.RunContract(t, "fs") }

func TestModuleShape(t *testing.T) {
	m, ok := module.Get("fs")
	if !ok {
		t.Fatal("fs 模块没注册")
	}

	if m.Plane != module.PlaneAgent {
		t.Errorf("fs 必须是 PlaneAgent：读文件发生在目标机上，不是在 CP 上")
	}
	if m.Capability != "fs" {
		t.Errorf("Capability = %q, 期望 fs", m.Capability)
	}
	if len(m.SubPerms) != 6 {
		t.Errorf("子权限应当有 6 个，实际 %v", m.SubPerms)
	}

	want := []string{"fs.stat", "fs.list", "fs.read", "fs.tail", "fs.grep", "fs.range"}
	got := map[string]bool{}
	for _, tool := range m.Tools {
		got[tool.Name] = true

		if !tool.ReadOnly {
			t.Errorf("%s 应当标 ReadOnly", tool.Name)
		}
		if tool.Approval != module.ApprovalNone {
			t.Errorf("%s 是只读工具，审批应当是 none，实际 %s", tool.Name, tool.Approval)
		}
		if tool.Precheck == nil {
			t.Errorf("%s 没有 Precheck：白名单就没人判了", tool.Name)
		}
		if tool.Destructive {
			t.Errorf("%s 是只读工具，不该标 Destructive", tool.Name)
		}

		// 子权限名是工具名的后半段，不是全名。按工具全名造 scope 会得到
		// "看起来有权限却始终被拒"的假象。
		wantPerm := strings.TrimPrefix(tool.Name, "fs.")
		if tool.SubPerm != wantPerm {
			t.Errorf("%s 的子权限应当是 %q，实际 %q", tool.Name, wantPerm, tool.SubPerm)
		}
	}

	for _, name := range want {
		if !got[name] {
			t.Errorf("缺少工具 %s", name)
		}
	}
}

func TestPrecheckUsesWhitelist(t *testing.T) {
	m, _ := module.Get("fs")

	var tool *module.Tool
	for i := range m.Tools {
		if m.Tools[i].Name == "fs.read" {
			tool = &m.Tools[i]
		}
	}
	if tool == nil {
		t.Fatal("找不到 fs.read")
	}

	call := module.NewCall("u1", "t1", "host-a",
		module.Whitelist{Read: []string{"/var/log"}}, nil)
	ctx := context.Background()

	if err := tool.Precheck(ctx, call, proto.ReadIn{Path: "/var/log/app.log"}); err != nil {
		t.Errorf("白名单内应当放行: %v", err)
	}

	err := tool.Precheck(ctx, call, proto.ReadIn{Path: "/etc/passwd"})
	if err == nil {
		t.Fatal("白名单外必须拒")
	}
	if d, ok := module.As(err); !ok || d.Layer != module.DenyWhitelist {
		t.Errorf("应当返回 whitelist 层的 DenyError，实际 %T: %v", err, err)
	}
}

// 认不出的入参类型必须拒，不能放行——放行一个未知类型等于给白名单开后门。
func TestPrecheckFailsClosedOnUnknownInput(t *testing.T) {
	m, _ := module.Get("fs")
	tool := &m.Tools[0]

	call := module.NewCall("u1", "t1", "host-a",
		module.Whitelist{Read: []string{"/var/log"}}, nil)

	if err := tool.Precheck(context.Background(), call, struct{ X string }{}); err == nil {
		t.Fatal("未知入参类型必须拒")
	}
}

// 每个工具的 Handler 都必须是护栏：被本地调用就报错，不能真的去读 CP 的文件系统。
func TestHandlersRefuseLocalExecution(t *testing.T) {
	m, _ := module.Get("fs")
	call := module.NewCall("u1", "t1", "host-a", module.Whitelist{}, nil)

	for _, tool := range m.Tools {
		t.Run(tool.Name, func(t *testing.T) {
			_, err := tool.Invoke(context.Background(), call, []byte(`{}`))
			if err == nil {
				t.Fatal("PlaneAgent 工具被本地调用时必须报错")
			}
			if !strings.Contains(err.Error(), "节点侧") {
				t.Errorf("错误信息应当说明这是节点侧工具，实际: %v", err)
			}
		})
	}
}
