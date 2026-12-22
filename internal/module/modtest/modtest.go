// Package modtest 提供每个模块都必须跑的一致性用例。
//
// 权限相关的东西不靠人工想。RunContract 会对模块的每个工具依次跑四条闸门
// 判定：scope 不足、用户上限不含、能力缺失、全部齐备。模块自己的单测只要调
// 一行，就覆盖了这三条拒绝路径。
package modtest

import (
	"testing"

	"paw/internal/module"
)

// Tools 取一个已注册模块的工具清单，供模块自己的声明检查使用。
func Tools(t *testing.T, moduleName string) []module.Tool {
	t.Helper()
	m, ok := module.Get(moduleName)
	if !ok {
		t.Fatalf("模块 %q 没有注册", moduleName)
	}
	return m.Tools
}

// RunContract 跑四条闸门一致性用例。每个模块的单测都必须调它。
func RunContract(t *testing.T, moduleName string) {
	t.Helper()

	m, ok := module.Get(moduleName)
	if !ok {
		t.Fatalf("模块 %q 没有注册", moduleName)
	}
	if len(m.Tools) == 0 {
		t.Fatalf("模块 %q 没有工具", moduleName)
	}

	for i := range m.Tools {
		tool := &m.Tools[i]

		scope := module.Scope(m.Name, tool.SubPerm)
		all := []string{scope}
		caps := []string{m.Capability}

		t.Run(tool.Name+"/scope 不足被拒", func(t *testing.T) {
			g := module.Gate{TokenScopes: nil, UserCeiling: all, Capabilities: caps}
			assertDeny(t, g.Check(m, tool, "10.0.0.1"), module.DenyScope)
		})

		t.Run(tool.Name+"/用户上限不含被拒", func(t *testing.T) {
			g := module.Gate{TokenScopes: all, UserCeiling: nil, Capabilities: caps}
			assertDeny(t, g.Check(m, tool, "10.0.0.1"), module.DenyUser)
		})

		if m.Plane == module.PlaneAgent {
			t.Run(tool.Name+"/能力缺失被拒", func(t *testing.T) {
				g := module.Gate{TokenScopes: all, UserCeiling: all, Capabilities: nil}
				assertDeny(t, g.Check(m, tool, "10.0.0.1"), module.DenyCapability)
			})
		}

		t.Run(tool.Name+"/全部齐备放行", func(t *testing.T) {
			g := module.Gate{TokenScopes: all, UserCeiling: all, Capabilities: caps}
			if err := g.Check(m, tool, "10.0.0.1"); err != nil {
				t.Fatalf("应当放行，实际被拒: %v", err)
			}
		})
	}
}

func assertDeny(t *testing.T, err error, want module.DenyLayer) {
	t.Helper()
	if err == nil {
		t.Fatalf("应当被拒（%s），实际放行", want)
	}
	d, ok := module.As(err)
	if !ok {
		t.Fatalf("应当返回 *DenyError，实际 %T: %v", err, err)
	}
	if d.Layer != want {
		t.Fatalf("拒绝层应当是 %s，实际 %s: %v", want, d.Layer, err)
	}
}
