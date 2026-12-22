package cronop

import (
	"context"
	"testing"

	"paw/internal/cronparse"
)

// convert 只上报任务，标签注释与空行不进去——留着只会让 CP 侧多出几百条噪音。
func TestConvertSkipsLabelsAndBlanks(t *testing.T) {
	text := "#每日任务\n0 1 * * * bash /a.sh\n\n#\n#0 2 * * * bash /b.sh\n"

	got := convert(text, cronparse.SourceUserCrontab, "")

	if len(got) != 2 {
		t.Fatalf("应当只上报 2 条任务，实际 %d: %+v", len(got), got)
	}
	if !got[0].Enabled {
		t.Error("第一条应当是生效任务")
	}
	if got[1].Enabled {
		t.Error("第二条应当是被注释掉的禁用任务")
	}
	if got[0].Description != "每日任务" {
		t.Errorf("标签描述没带上: %q", got[0].Description)
	}
	if got[0].RawHash == "" || len(got[0].RawHash) != 64 {
		t.Errorf("RawHash 应当是 64 位十六进制，实际 %q", got[0].RawHash)
	}
}

func TestConvertCarriesPaths(t *testing.T) {
	text := "0 1 * * * cd /data/x; bash run.sh > ./logs/a.log\n"

	got := convert(text, cronparse.SourceUserCrontab, "")
	if len(got) != 1 {
		t.Fatalf("应当有 1 条，实际 %d", len(got))
	}
	if got[0].ScriptPath != "/data/x/run.sh" {
		t.Errorf("ScriptPath = %q, 期望 /data/x/run.sh", got[0].ScriptPath)
	}
	if got[0].LogPath != "/data/x/logs/a.log" {
		t.Errorf("LogPath = %q, 期望 /data/x/logs/a.log", got[0].LogPath)
	}
}

func TestConvertSetsSourceFile(t *testing.T) {
	text := "0 1 * * * root bash /a.sh\n"

	got := convert(text, cronparse.SourceCronD, "/etc/cron.d/backup")
	if len(got) != 1 {
		t.Fatalf("应当有 1 条，实际 %d", len(got))
	}
	if got[0].SourceFile != "/etc/cron.d/backup" {
		t.Errorf("SourceFile = %q", got[0].SourceFile)
	}
	if got[0].RunAs != "root" {
		t.Errorf("RunAs = %q, 期望 root", got[0].RunAs)
	}
}

// 采集读不到任何来源时返回空清单而不是错误：一台机没有任何定时任务是正常状态。
func TestCollectOnEmptyHostDoesNotFail(t *testing.T) {
	report, err := Collect(context.Background())
	if err != nil {
		t.Fatalf("采集不该报错: %v", err)
	}
	if report.CollectedAt == "" {
		t.Error("CollectedAt 应当填上")
	}
	// 测试机上有没有 crontab 不确定，只断言不报错、结构完整。
	for _, e := range report.Entries {
		if e.Source == "" || e.Raw == "" {
			t.Errorf("条目缺字段: %+v", e)
		}
	}
}
