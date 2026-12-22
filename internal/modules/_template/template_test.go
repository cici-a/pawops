package template

import (
	"strings"
	"testing"

	"paw/internal/module"
	"paw/internal/module/modtest"
)

// RunContract 跑 dispatch 侧的一致性用例：正常路径、白名单外被拒、scope 不足被拒。
// 每个模块都必须调用它，否则等于没测权限。
func TestContract(t *testing.T) {
	modtest.RunContract(t, Name)
}

// 下面几条是模块自己的声明检查，写错就会在启动期或签发 token 时出问题。

func TestToolNamesCarryModulePrefix(t *testing.T) {
	for _, tl := range modtest.Tools(t, Name) {
		if !strings.HasPrefix(tl.Name, Name+".") {
			t.Errorf("工具名 %q 必须以 %q 开头，dispatch 靠前缀反查模块", tl.Name, Name+".")
		}
	}
}

func TestEveryToolSubPermIsDeclared(t *testing.T) {
	declared := map[string]bool{}
	for _, p := range SubPerms {
		declared[p] = true
	}
	for _, tl := range modtest.Tools(t, Name) {
		if tl.SubPerm == "" {
			t.Errorf("工具 %q 没声明 SubPerm，签发 token 时勾不到它", tl.Name)
			continue
		}
		if !declared[tl.SubPerm] {
			t.Errorf("工具 %q 的子权限 %q 不在 SubPerms 里", tl.Name, tl.SubPerm)
		}
	}
}

func TestEverySubPermIsUsed(t *testing.T) {
	used := map[string]bool{}
	for _, tl := range modtest.Tools(t, Name) {
		used[tl.SubPerm] = true
	}
	for _, p := range SubPerms {
		if !used[p] {
			t.Errorf("子权限 %q 没有任何工具使用，是死权限", p)
		}
	}
}

func TestApprovalIsDeclaredExplicitly(t *testing.T) {
	for _, tl := range modtest.Tools(t, Name) {
		if tl.Destructive && tl.Approval == module.ApprovalNone {
			t.Errorf("工具 %q 标了 Destructive 却是 ApprovalNone", tl.Name)
		}
	}
}
