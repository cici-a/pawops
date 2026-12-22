package store

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"paw/internal/module"
)

//go:embed migrations/*.sql
var coreMigrationFS embed.FS

// CoreModuleName 是控制面自身迁移在 schema_migrations 里的模块名。
//
// 控制面的表（machines / tokens / tasks / audit）不属于任何模块，但迁移执行器
// 只认模块。用一个保留名把它们纳入同一套账本，顺序上永远排在最前。
const CoreModuleName = "core"

// schemaMigrationsDDL 是迁移账本本身，必须在跑任何迁移之前存在。
const schemaMigrationsDDL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  module     TEXT NOT NULL,
  filename   TEXT NOT NULL,
  applied_at TEXT NOT NULL,
  PRIMARY KEY (module, filename)
);`

// Migrate 执行尚未应用的迁移：先控制面自己的，再各模块的。
//
// 模块之间按模块名字典序，模块内按迁移文件名。顺序与模块注册顺序无关——注册
// 顺序由 import 决定，改一行 import 就会变，不能拿它当迁移顺序。
//
// 每条迁移在自己的事务里执行：失败就整体回滚，不会留下半张表再让下次启动
// 撞上"表已存在"。
func (s *Store) Migrate(mods []*module.Module) error {
	if _, err := s.db.Exec(schemaMigrationsDDL); err != nil {
		return fmt.Errorf("store: 建 schema_migrations 失败: %w", err)
	}

	applied, err := s.applied()
	if err != nil {
		return err
	}

	core := &module.Module{
		Name:       CoreModuleName,
		Migrations: module.LoadMigrations(coreMigrationFS, "migrations", CoreModuleName),
	}

	// 控制面表必须先建：模块表可能外键引用 machines。
	if err := s.runOne(core, applied); err != nil {
		return err
	}

	ordered := make([]*module.Module, len(mods))
	copy(ordered, mods)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })

	for _, m := range ordered {
		if m.Name == CoreModuleName {
			return fmt.Errorf("store: 模块名 %q 是保留名，控制面迁移在用", CoreModuleName)
		}
		if err := s.runOne(m, applied); err != nil {
			return err
		}
	}

	return s.seedUsers(mods)
}

// seedUsers 在迁移之后补数据，幂等：
//
//  1. 建 admin 用户并给它当前所有模块的全部子权限
//  2. 把 tokens.scopes 的 JSON 拆进 token_scopes（P1 库升级路径）
//
// 为什么放在 Go 里而不是写进 SQL：全权限集合来自当前注册的模块，SQL 里算不
// 出来。为什么不建 admin 会出事：P4 之后 Ceiling 只从 user_scopes 读，admin
// 没有记录就是空上限——P1 的 bootstrap token 升级后瞬间全挂。
func (s *Store) seedUsers(mods []*module.Module) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: 迁移用户数据开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.Exec(
		`INSERT OR IGNORE INTO users (user_id, name, created_at) VALUES (?, ?, ?)`,
		"admin", "admin", now); err != nil {
		return fmt.Errorf("store: 建 admin 用户失败: %w", err)
	}

	for _, sc := range allScopesOf(mods) {
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO user_scopes (user_id, scope) VALUES (?, ?)`,
			"admin", sc); err != nil {
			return fmt.Errorf("store: 给 admin 写权限 %q 失败: %w", sc, err)
		}
	}

	// 先把旧 token 的 scopes 读进内存再关掉游标：单连接上不能一边开着
	// rows 一边发 INSERT，会自己把自己锁住。
	type legacy struct {
		id     string
		scopes string
	}
	var olds []legacy
	rows, err := tx.Query(`SELECT id, scopes FROM tokens`)
	if err != nil {
		return fmt.Errorf("store: 读旧 token 失败: %w", err)
	}
	for rows.Next() {
		var l legacy
		if err := rows.Scan(&l.id, &l.scopes); err != nil {
			rows.Close()
			return fmt.Errorf("store: 读旧 token 失败: %w", err)
		}
		olds = append(olds, l)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("store: 读旧 token 失败: %w", err)
	}
	rows.Close()

	for _, l := range olds {
		var scopes []string
		if err := json.Unmarshal([]byte(l.scopes), &scopes); err != nil {
			// 坏 JSON 不能静默跳过：那会让一个 token 悄悄失去全部权限，
			// 而现象是"这个 token 什么都调不了"，很难查到迁移这一步。
			return fmt.Errorf("store: token %s 的 scopes 不是合法 JSON 数组: %w", l.id, err)
		}
		for _, sc := range dedupeSorted(scopes) {
			if _, err := tx.Exec(
				`INSERT OR IGNORE INTO token_scopes (token_id, scope) VALUES (?, ?)`,
				l.id, sc); err != nil {
				return fmt.Errorf("store: 迁 token %s 的权限 %q 失败: %w", l.id, sc, err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 迁移用户数据提交失败: %w", err)
	}
	return nil
}

// allScopesOf 收集所有模块的全部子权限。
func allScopesOf(mods []*module.Module) []string {
	var out []string
	for _, m := range mods {
		for _, p := range m.SubPerms {
			out = append(out, module.Scope(m.Name, p))
		}
	}
	sort.Strings(out)
	return out
}

func (s *Store) runOne(m *module.Module, applied map[string]bool) error {
	items := make([]module.Migration, len(m.Migrations))
	copy(items, m.Migrations)
	sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })

	for _, mg := range items {
		if applied[m.Name+"/"+mg.Name] {
			continue
		}
		if err := s.applyOne(m.Name, mg.Name, mg.SQL); err != nil {
			return err
		}
		applied[m.Name+"/"+mg.Name] = true
	}
	return nil
}

func (s *Store) applied() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT module, filename FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("store: 读 schema_migrations 失败: %w", err)
	}
	defer rows.Close()

	out := make(map[string]bool)
	for rows.Next() {
		var m, f string
		if err := rows.Scan(&m, &f); err != nil {
			return nil, fmt.Errorf("store: 读 schema_migrations 失败: %w", err)
		}
		out[m+"/"+f] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读 schema_migrations 失败: %w", err)
	}
	return out, nil
}

func (s *Store) applyOne(moduleName, filename, sqlText string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: 迁移 %s/%s 开启事务失败: %w", moduleName, filename, err)
	}
	defer func() {
		// Commit 成功后 Rollback 返回 ErrTxDone，忽略即可。
		_ = tx.Rollback()
	}()

	if _, err := tx.Exec(sqlText); err != nil {
		return fmt.Errorf("store: 迁移 %s/%s 执行失败: %w", moduleName, filename, err)
	}
	if _, err := tx.Exec(
		`INSERT INTO schema_migrations (module, filename, applied_at) VALUES (?, ?, ?)`,
		moduleName, filename, time.Now().UTC().Format(time.RFC3339),
	); err != nil {
		return fmt.Errorf("store: 迁移 %s/%s 记账失败: %w", moduleName, filename, err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 迁移 %s/%s 提交失败: %w", moduleName, filename, err)
	}
	return nil
}
