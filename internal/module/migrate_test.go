package module

import (
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
)

func TestLoadMigrationsSortsAndReadsBody(t *testing.T) {
	fsys := fstest.MapFS{
		"m/foo_002_second.sql": &fstest.MapFile{Data: []byte("SELECT 2;")},
		"m/foo_001_init.sql":   &fstest.MapFile{Data: []byte("SELECT 1;")},
		"m/notes.txt":          &fstest.MapFile{Data: []byte("忽略我")},
	}

	got := LoadMigrations(fsys, "m", "foo")

	if len(got) != 2 {
		t.Fatalf("应当只加载 2 条 .sql，实际 %d 条", len(got))
	}
	if got[0].Name != "foo_001_init.sql" || got[0].SQL != "SELECT 1;" {
		t.Fatalf("第一条不对: %+v", got[0])
	}
	if got[1].Name != "foo_002_second.sql" || got[1].SQL != "SELECT 2;" {
		t.Fatalf("第二条不对: %+v", got[1])
	}
}

func TestLoadMigrationsPanicsOnGap(t *testing.T) {
	fsys := fstest.MapFS{
		"m/foo_001_a.sql": &fstest.MapFile{Data: []byte("x")},
		"m/foo_003_c.sql": &fstest.MapFile{Data: []byte("x")},
	}
	mustPanic(t, "断了", func() { LoadMigrations(fsys, "m", "foo") })
}

func TestLoadMigrationsPanicsOnWrongPrefix(t *testing.T) {
	fsys := fstest.MapFS{
		"m/bar_001_a.sql": &fstest.MapFile{Data: []byte("x")},
	}
	mustPanic(t, "前缀", func() { LoadMigrations(fsys, "m", "foo") })
}

func TestLoadMigrationsPanicsOnBadName(t *testing.T) {
	fsys := fstest.MapFS{
		"m/init.sql": &fstest.MapFile{Data: []byte("x")},
	}
	mustPanic(t, "必须形如", func() { LoadMigrations(fsys, "m", "foo") })
}

func TestLoadMigrationsPanicsOnEmpty(t *testing.T) {
	fsys := fstest.MapFS{
		"m/notes.txt": &fstest.MapFile{Data: []byte("x")},
	}
	mustPanic(t, "没有 .sql", func() { LoadMigrations(fsys, "m", "foo") })
}

func mustPanic(t *testing.T, want string, fn func()) {
	t.Helper()
	defer func() {
		r := recover()
		if r == nil {
			t.Fatalf("应当 panic（期望含 %q），实际没有", want)
			return
		}
		if !strings.Contains(fmt.Sprint(r), want) {
			t.Fatalf("panic 内容 %q 不含 %q", fmt.Sprint(r), want)
		}
	}()
	fn()
}
