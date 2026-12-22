package store

import (
	"context"
	"testing"

	"paw/internal/module"
	_ "paw/internal/modules/script"
)

// migratedScripts 建库并跑完 script 模块的迁移。
func migratedScripts(t *testing.T) *Store {
	t.Helper()

	s := openTemp(t)
	m, ok := module.Get("script")
	if !ok {
		t.Fatal("script 模块没注册")
	}
	if err := s.Migrate([]*module.Module{m}); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	return s
}

func TestUpsertScriptReplacesByName(t *testing.T) {
	s := migratedScripts(t)
	ctx := context.Background()

	first, err := s.UpsertScript(ctx, ScriptRow{
		MachineID: "host-a", Name: "restart.sh", Content: "echo 1",
		SHA256: "h1", Classification: "mutating", Origin: "manual",
	})
	if err != nil {
		t.Fatalf("第一次写失败: %v", err)
	}

	second, err := s.UpsertScript(ctx, ScriptRow{
		MachineID: "host-a", Name: "restart.sh", Content: "echo 2",
		SHA256: "h2", Classification: "mutating", Origin: "manual",
	})
	if err != nil {
		t.Fatalf("第二次写失败: %v", err)
	}

	if first.ID != second.ID {
		t.Errorf("覆盖时应当保留同一个 id：%s → %s", first.ID, second.ID)
	}
	if second.Content != "echo 2" || second.SHA256 != "h2" {
		t.Errorf("覆盖后内容不对: %+v", second)
	}

	list, _ := s.ListScripts(ctx, "host-a")
	if len(list) != 1 {
		t.Errorf("同一台机同名脚本应当只有一条，实际 %d", len(list))
	}
}

// 两台机可以同名：UNIQUE(machine_id, name) 而不是 UNIQUE(name)。
func TestSameNameOnTwoMachinesAllowed(t *testing.T) {
	s := migratedScripts(t)
	ctx := context.Background()

	a, err := s.UpsertScript(ctx, ScriptRow{
		MachineID: "host-a", Name: "restart.sh", Content: "echo a", SHA256: "h1",
		Classification: "mutating", Origin: "manual",
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.UpsertScript(ctx, ScriptRow{
		MachineID: "host-b", Name: "restart.sh", Content: "echo b", SHA256: "h2",
		Classification: "mutating", Origin: "manual",
	})
	if err != nil {
		t.Fatalf("两台机同名应当允许: %v", err)
	}

	if a.ID == b.ID {
		t.Error("两台机上的同名脚本必须是两条独立记录")
	}

	all, _ := s.ListScripts(ctx, "")
	if len(all) != 2 {
		t.Errorf("应当有 2 条，实际 %d", len(all))
	}

	onlyA, _ := s.ListScripts(ctx, "host-a")
	if len(onlyA) != 1 || onlyA[0].Content != "echo a" {
		t.Errorf("按机器过滤没生效: %+v", onlyA)
	}
}

func TestDeleteScript(t *testing.T) {
	s := migratedScripts(t)
	ctx := context.Background()

	rec, _ := s.UpsertScript(ctx, ScriptRow{
		MachineID: "host-a", Name: "a.sh", Content: "echo a", SHA256: "h1",
		Classification: "mutating", Origin: "manual",
	})
	if err := s.DeleteScript(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}

	_, ok, err := s.ScriptByID(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Error("删掉的脚本不该还能查到")
	}
}

func TestUpsertScriptRejectsMissingFields(t *testing.T) {
	s := migratedScripts(t)

	if _, err := s.UpsertScript(context.Background(), ScriptRow{Name: "a.sh"}); err == nil {
		t.Fatal("缺 machineId 应当报错")
	}
	if _, err := s.UpsertScript(context.Background(), ScriptRow{MachineID: "h"}); err == nil {
		t.Fatal("缺 name 应当报错")
	}
}
