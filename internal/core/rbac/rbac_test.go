package rbac_test

import (
	"testing"

	"paw/internal/core/rbac"
	"paw/internal/module"
	_ "paw/internal/modules/all"
)

func TestCatalogCoversAllTools(t *testing.T) {
	if err := rbac.ValidateCatalog(); err != nil {
		t.Fatalf("工具目录存在未映射模块: %v", err)
	}
	for _, m := range module.All() {
		for _, tool := range m.Tools {
			perm, ok := rbac.ToolPerm(tool.Name)
			if !ok || !rbac.ValidPerm(perm) {
				t.Errorf("工具 %s 没有合法菜单权限: %q ok=%v", tool.Name, perm, ok)
			}
		}
	}
}

func TestToolPermsAndExpansion(t *testing.T) {
	cases := map[string]string{
		"machine.list":            "machines.query",
		"machine.query_perms.set": "machines.edit",
		"exec.run":                "machines.edit",
		"script.cron.run":         "scripts.edit",
		"db.query":                "db.query",
		"fe.upload":               "fe.edit",
		"be.file.rollback":        "be.edit",
		"container.docker.query":  "container.query",
		"operation.execute":       "approvals.edit",
		"file.upload":             "files.edit",
	}
	for tool, want := range cases {
		got, ok := rbac.ToolPerm(tool)
		if !ok || got != want {
			t.Errorf("%s: got %q want %q ok=%v", tool, got, want, ok)
		}
	}
	scopes := rbac.ScopesForPerms([]string{"machines.query", "db.query"})
	has := map[string]bool{}
	for _, s := range scopes {
		has[s] = true
	}
	if !has["machine.list"] || !has["db.query"] || has["exec.run"] {
		t.Errorf("展开结果不对: %v", scopes)
	}
	if got := rbac.PermsForScopes([]string{"machine.list", "db.query"}); len(got) != 2 || got[0] != "db.query" || got[1] != "machines.query" {
		t.Errorf("旧 scope 映射不对: %v", got)
	}
}

func TestIntersect(t *testing.T) {
	base := []string{"machines.query", "machines.edit", "db.query"}
	inter := rbac.Intersect(base, []string{"machines.query", "db.edit"})
	if len(inter) != 1 || inter[0] != "machines.query" {
		t.Errorf("Intersect 结果不对: %v", inter)
	}
}
