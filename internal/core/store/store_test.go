package store

import (
	"path/filepath"
	"testing"

	"paw/internal/module"
)

func demoModules() []*module.Module {
	return []*module.Module{{
		Name: "demo",
		Migrations: []module.Migration{
			{Name: "demo_001_init.sql", SQL: `CREATE TABLE demo_items (id TEXT PRIMARY KEY);`},
			// 002 依赖 001 建的表。如果排序错了，这里会直接报 no such table。
			{Name: "demo_002_index.sql", SQL: `CREATE INDEX idx_demo_items ON demo_items (id);`},
		},
	}}
}

func openTemp(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func tableExists(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int
	err := s.DB().QueryRow(
		`SELECT count(*) FROM sqlite_master WHERE type IN ('table','index') AND name = ?`, name,
	).Scan(&n)
	if err != nil {
		t.Fatalf("查 sqlite_master 失败: %v", err)
	}
	return n > 0
}

// countAppliedFor 只数某个模块的迁移记录。控制面自己也会写记录，不能混着数。
func countAppliedFor(t *testing.T, s *Store, moduleName string) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(
		`SELECT count(*) FROM schema_migrations WHERE module = ?`, moduleName,
	).Scan(&n); err != nil {
		t.Fatalf("查 schema_migrations 失败: %v", err)
	}
	return n
}

func TestMigrateCreatesCoreTables(t *testing.T) {
	s := openTemp(t)

	if err := s.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}

	for _, name := range []string{"machines", "enroll_tokens", "tokens", "tasks", "audit", "schema_migrations"} {
		if !tableExists(t, s, name) {
			t.Errorf("控制面表 %s 没建出来", name)
		}
	}
	if got := countAppliedFor(t, s, CoreModuleName); got == 0 {
		t.Error("控制面迁移应当记在 schema_migrations 里")
	}
}

func TestMigrateCreatesTablesInOrder(t *testing.T) {
	s := openTemp(t)

	if err := s.Migrate(demoModules()); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}

	if !tableExists(t, s, "demo_items") {
		t.Error("demo_items 表没建出来")
	}
	if !tableExists(t, s, "idx_demo_items") {
		t.Error("demo_002 的索引没建出来——迁移顺序可能错了")
	}
	if got := countAppliedFor(t, s, "demo"); got != 2 {
		t.Errorf("demo 应有 2 条记录，实际 %d", got)
	}
}

func TestMigrateIsIdempotent(t *testing.T) {
	s := openTemp(t)

	if err := s.Migrate(demoModules()); err != nil {
		t.Fatalf("第一次 Migrate 失败: %v", err)
	}
	if err := s.Migrate(demoModules()); err != nil {
		t.Fatalf("第二次 Migrate 应当跳过已应用的，实际报错: %v", err)
	}

	if got := countAppliedFor(t, s, "demo"); got != 2 {
		t.Errorf("重复执行不该新增记录，实际 %d 条", got)
	}
}

func TestMigrateRollsBackOnFailure(t *testing.T) {
	s := openTemp(t)

	bad := []*module.Module{{
		Name: "broken",
		Migrations: []module.Migration{
			{Name: "broken_001_ok.sql", SQL: `CREATE TABLE broken_ok (id TEXT);`},
			{Name: "broken_002_bad.sql", SQL: `CREATE TABLE ( 这不是 SQL`},
		},
	}}

	if err := s.Migrate(bad); err == nil {
		t.Fatal("坏 SQL 应当报错")
	}

	if !tableExists(t, s, "broken_ok") {
		t.Error("前一条成功的迁移应当已提交")
	}
	if got := countAppliedFor(t, s, "broken"); got != 1 {
		t.Errorf("只应有 1 条成功记录，实际 %d", got)
	}

	// 修好之后重跑，应当只补第二条。
	fixed := []*module.Module{{
		Name: "broken",
		Migrations: []module.Migration{
			{Name: "broken_001_ok.sql", SQL: `CREATE TABLE broken_ok (id TEXT);`},
			{Name: "broken_002_bad.sql", SQL: `CREATE TABLE broken_fixed (id TEXT);`},
		},
	}}
	if err := s.Migrate(fixed); err != nil {
		t.Fatalf("修好后重跑失败: %v", err)
	}
	if !tableExists(t, s, "broken_fixed") {
		t.Error("补跑的第二条迁移没生效")
	}
}

func TestMigrateRejectsReservedModuleName(t *testing.T) {
	s := openTemp(t)

	bad := []*module.Module{{
		Name:       CoreModuleName,
		Migrations: []module.Migration{{Name: "core_001_x.sql", SQL: `SELECT 1;`}},
	}}
	if err := s.Migrate(bad); err == nil {
		t.Fatal("模块不能占用控制面的保留名")
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open("  "); err == nil {
		t.Fatal("空路径应当报错")
	}
}

func TestOpenMemory(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("内存库打不开: %v", err)
	}
	defer s.Close()

	if err := s.Migrate(demoModules()); err != nil {
		t.Fatalf("内存库上 Migrate 失败: %v", err)
	}
	if !tableExists(t, s, "demo_items") {
		t.Error("内存库里没建出表")
	}
}
