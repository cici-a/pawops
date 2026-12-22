package store

import (
	"context"
	"testing"
	"time"
)

func sampleCron() []CronEntry {
	return []CronEntry{
		{
			Source: "user_crontab", Schedule: "0 1 * * *",
			Command: "bash /a.sh", ScriptPath: "/a.sh", LogPath: "/a.log",
			Description: "每日任务", Enabled: true, Raw: "0 1 * * * bash /a.sh",
			RawHash: "h1", LineNo: 2,
		},
		{
			Source: "user_crontab", Schedule: "0 2 * * *",
			Command: "bash /b.sh", ScriptPath: "/b.sh", Enabled: false,
			Raw: "#0 2 * * * bash /b.sh", RawHash: "h2", LineNo: 3,
		},
	}
}

func TestCronTableCreatedByCoreMigration(t *testing.T) {
	s := migrated(t)

	if !tableExists(t, s, "cron_entries") {
		t.Fatal("core_002 迁移没建出 cron_entries 表")
	}
}

func TestReplaceAndListCronEntries(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	n, err := s.ReplaceCronEntries(ctx, "host-a", sampleCron(), time.Now())
	if err != nil {
		t.Fatalf("ReplaceCronEntries 失败: %v", err)
	}
	if n != 2 {
		t.Errorf("应当写入 2 条，实际 %d", n)
	}

	got, err := s.ListCronEntries(ctx, "host-a")
	if err != nil {
		t.Fatalf("ListCronEntries 失败: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("应当读回 2 条，实际 %d", len(got))
	}

	if got[0].Description != "每日任务" {
		t.Errorf("描述没存住: %+v", got[0])
	}
	if got[0].ScriptPath != "/a.sh" || got[0].LogPath != "/a.log" {
		t.Errorf("路径字段不对: %+v", got[0])
	}
}

// 全量替换：第二次只报一条，旧的必须消失。增量合并的话，被删掉的任务会
// 永远留在库里，看起来像还在跑。
func TestReplaceCronEntriesRemovesOld(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	if _, err := s.ReplaceCronEntries(ctx, "host-a", sampleCron(), time.Now()); err != nil {
		t.Fatal(err)
	}

	one := sampleCron()[:1]
	if _, err := s.ReplaceCronEntries(ctx, "host-a", one, time.Now()); err != nil {
		t.Fatal(err)
	}

	got, _ := s.ListCronEntries(ctx, "host-a")
	if len(got) != 1 {
		t.Fatalf("第二次只报一条，应当只剩 1 条，实际 %d", len(got))
	}
}

func TestCronEntriesArePerMachine(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	if _, err := s.ReplaceCronEntries(ctx, "host-a", sampleCron(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceCronEntries(ctx, "host-b", sampleCron()[:1], time.Now()); err != nil {
		t.Fatal(err)
	}

	a, _ := s.ListCronEntries(ctx, "host-a")
	b, _ := s.ListCronEntries(ctx, "host-b")
	if len(a) != 2 || len(b) != 1 {
		t.Errorf("两台机应当各自独立: a=%d b=%d", len(a), len(b))
	}

	all, _ := s.ListCronEntries(ctx, "")
	if len(all) != 3 {
		t.Errorf("machineID 为空应当返回全部，实际 %d", len(all))
	}
}

// 同一份文件里完全相同的两行只留一条，不中断整批写入。
func TestReplaceCronEntriesDedupes(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	dup := sampleCron()[0]
	entries := []CronEntry{dup, dup}

	n, err := s.ReplaceCronEntries(ctx, "host-a", entries, time.Now())
	if err != nil {
		t.Fatalf("重复行不该让整批失败: %v", err)
	}
	if n != 1 {
		t.Errorf("重复行应当只存 1 条，实际 %d", n)
	}
}

func TestReplaceCronEntriesRejectsEmptyMachine(t *testing.T) {
	s := migrated(t)

	if _, err := s.ReplaceCronEntries(context.Background(), "", sampleCron(), time.Now()); err == nil {
		t.Fatal("machineID 为空应当报错")
	}
}

func TestCronHashDiffersOnAnyChange(t *testing.T) {
	a := CronHash("0 1 * * * bash /a.sh")
	b := CronHash("0 2 * * * bash /a.sh")
	if a == b {
		t.Error("改了时间点应当算另一条任务")
	}
	if len(a) != 64 {
		t.Errorf("哈希应当是 64 位十六进制，实际 %d", len(a))
	}
}

func TestCronEntriesSameHashDifferentSourceFileAndRunAs(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()
	e := CronEntry{
		Source: "cron_d", SourceFile: "/etc/cron.d/a", RunAs: "root",
		Schedule: "0 1 * * *", Command: "bash /a.sh", ScriptPath: "/a.sh",
		Enabled: true, Raw: "0 1 * * * root bash /a.sh", RawHash: "same", LineNo: 1,
	}
	e2 := e
	e2.SourceFile = "/etc/cron.d/b"
	n, err := s.ReplaceCronEntries(ctx, "host-a", []CronEntry{e, e2}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("不同 source_file 的相同行应各自保留，实际 %d", n)
	}
	runAs, err := s.CronScriptRunAs(ctx, "host-a", "/a.sh")
	if err != nil || runAs != "root" {
		t.Errorf("CronScriptRunAs = %q err=%v，期望 root", runAs, err)
	}
	// 同一脚本配置不同运行用户时拒绝。
	e3 := e
	e3.RunAs = "www-data"
	if _, err := s.ReplaceCronEntries(ctx, "host-a", []CronEntry{e, e3}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CronScriptRunAs(ctx, "host-a", "/a.sh"); err == nil {
		t.Error("多个不同 run_as 应当报错")
	}
}
