package module

import (
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
)

// Migration 是一条迁移，带 SQL 正文。
//
// 为什么不只存文件名：Go 运行时的工作目录里没有模块目录下的 .sql 文件，必须由
// 模块自己用 //go:embed 读进来。只存文件名的迁移在执行时找不到正文。
type Migration struct {
	// Name 必须形如 <module>_NNN_<desc>.sql。
	Name string
	// SQL 是迁移正文。
	SQL string
}

var migrationNameRE = regexp.MustCompile(`^([a-z0-9]+)_([0-9]{3})_([a-z0-9_]+)\.sql$`)

// LoadMigrations 从模块自带的 embed.FS 里读出 dir 下全部 .sql，校验命名与序号，
// 按文件名排序返回。
//
// 校验规则（不满足直接 panic，都是启动期就该暴露的错误）：
//   - 文件名必须是 <moduleName>_NNN_<desc>.sql
//   - 序号从 001 开始连续，不跳号、不重复
//   - 目录里至少有一条
func LoadMigrations(fsys fs.FS, dir, moduleName string) []Migration {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		panic(fmt.Sprintf("module: %s 读取迁移目录 %q 失败: %v", moduleName, dir, err))
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".sql" {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	if len(names) == 0 {
		panic(fmt.Sprintf("module: %s 在 %q 下没有 .sql", moduleName, dir))
	}

	out := make([]Migration, 0, len(names))
	seen := make(map[int]bool, len(names))
	lastSeq := 0

	for _, name := range names {
		m := migrationNameRE.FindStringSubmatch(name)
		if m == nil {
			panic(fmt.Sprintf("module: %s 的迁移文件名 %q 必须形如 %s_NNN_<描述>.sql", moduleName, name, moduleName))
		}
		if m[1] != moduleName {
			panic(fmt.Sprintf("module: %s 的迁移 %q 前缀不是 %s", moduleName, name, moduleName))
		}

		seq, err := strconv.Atoi(m[2])
		if err != nil || seq == 0 {
			panic(fmt.Sprintf("module: %s 的迁移 %q 序号不合法", moduleName, name))
		}
		if seen[seq] {
			panic(fmt.Sprintf("module: %s 的迁移序号 %03d 重复", moduleName, seq))
		}
		seen[seq] = true
		if seq != lastSeq+1 {
			panic(fmt.Sprintf("module: %s 的迁移序号必须从 001 连续，%q 处断了", moduleName, name))
		}
		lastSeq = seq

		body, err := fs.ReadFile(fsys, path.Join(dir, name))
		if err != nil {
			panic(fmt.Sprintf("module: %s 读迁移 %q 失败: %v", moduleName, name, err))
		}
		out = append(out, Migration{Name: name, SQL: string(body)})
	}

	return out
}
