package cronparse

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("读样本 %s 失败: %v", name, err)
	}
	return string(b)
}

// TestSampleBaseline 钉住两份合成 crontab 的基准数字。
//
// 这几个数字不是从旧文档抄的，是拿当前解析器跑出来的。解析规则一改，这里立刻
// 会红——这正是它的用途。
func TestSampleBaseline(t *testing.T) {
	var total Counts

	for _, name := range []string{"sample-01.crontab", "sample-02.crontab"} {
		entries, err := Parse(load(t, name), SourceUserCrontab)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", name, err)
		}

		c := Count(entries)
		total.Active += c.Active
		total.Disabled += c.Disabled
		total.Label += c.Label
		total.Invalid += c.Invalid

		if c.Invalid != 0 {
			for _, e := range entries {
				if e.Kind == KindInvalid {
					t.Errorf("%s 第 %d 行解析失败: %s", name, e.LineNo, e.Raw)
				}
			}
		}
	}

	const (
		wantActive   = 5
		wantDisabled = 3
		wantLabel    = 9
		wantInvalid  = 0
	)

	if total.Active != wantActive {
		t.Errorf("活动任务 = %d, 期望 %d", total.Active, wantActive)
	}
	if total.Disabled != wantDisabled {
		t.Errorf("禁用任务 = %d, 期望 %d", total.Disabled, wantDisabled)
	}
	if total.Label != wantLabel {
		t.Errorf("标签注释 = %d, 期望 %d", total.Label, wantLabel)
	}
	if total.Invalid != wantInvalid {
		t.Errorf("解析失败 = %d, 期望 %d", total.Invalid, wantInvalid)
	}
}

// 禁用判定：去掉所有前导 # 之后仍是合法 cron。样本里有 `#####9 9 * * *`。
func TestDisabledDetection(t *testing.T) {
	cases := []struct {
		line string
		want Kind
	}{
		{"6 6,12 * * * cd /x;bash cleanup.sh", KindActive},
		{"#6 6,12 * * * cd /x;bash cleanup.sh", KindDisabled},
		{"#####9 9 * * * cd /srv/app/demo;bash old.sh", KindDisabled},
		{"#每日任务", KindLabel},
		{"#定时报表", KindLabel},
		{"#", KindLabel},
		{"", KindEmpty},
		{"   ", KindEmpty},
		// 普通英文句子不能被当成被禁用的任务——五个词全是字母，
		// 校验不严就会误判。
		{"# this is a note about something", KindLabel},
	}

	for _, c := range cases {
		e, err := ParseLine(c.line, SourceUserCrontab)
		if err != nil {
			t.Errorf("ParseLine(%q) 报错: %v", c.line, err)
			continue
		}
		if e.Kind != c.want {
			t.Errorf("ParseLine(%q) 的 Kind = %s, 期望 %s", c.line, e.Kind, c.want)
		}
	}
}

func TestInvalidLine(t *testing.T) {
	if _, err := ParseLine("这不是 cron 也不是注释", SourceUserCrontab); err == nil {
		t.Fatal("非法行应当报错")
	}
}

// 解析不了的行要出现在结果里（KindInvalid），不能静默丢掉。
func TestParseKeepsInvalidLines(t *testing.T) {
	text := "0 1 * * * bash /a.sh\n这不是 cron\n0 2 * * * bash /b.sh\n"

	entries, err := Parse(text, SourceUserCrontab)
	if err != nil {
		t.Fatalf("Parse 不该整体失败: %v", err)
	}

	c := Count(entries)
	if c.Active != 2 || c.Invalid != 1 {
		t.Errorf("应当 2 条活动 + 1 条非法，实际 %+v", c)
	}
}

// 标签归属：紧邻在上的标签注释成为下一条任务的描述。
func TestLabelAttachesToNextEntry(t *testing.T) {
	text := "#每日任务\n01 23 * * * bash /a.sh\n#每日汇总\n13 23 * * * bash /b.sh\n"

	entries, err := Parse(text, SourceUserCrontab)
	if err != nil {
		t.Fatalf("Parse 失败: %v", err)
	}

	var active []Entry
	for _, e := range entries {
		if e.Kind == KindActive {
			active = append(active, e)
		}
	}
	if len(active) != 2 {
		t.Fatalf("应当有 2 条活动任务，实际 %d", len(active))
	}
	if active[0].Description != "每日任务" {
		t.Errorf("第一条描述 = %q, 期望 每日任务", active[0].Description)
	}
	if active[1].Description != "每日汇总" {
		t.Errorf("第二条描述 = %q, 期望 每日汇总", active[1].Description)
	}
}

// 空行切断标签归属——隔着空行的标签不该贴到下面的任务上。
func TestBlankLineClearsLabel(t *testing.T) {
	text := "#某标签\n\n0 1 * * * bash /a.sh\n"

	entries, _ := Parse(text, SourceUserCrontab)
	for _, e := range entries {
		if e.Kind == KindActive && e.Description != "" {
			t.Errorf("隔着空行的标签不该贴上来，实际 %q", e.Description)
		}
	}
}

func TestScriptPathExtraction(t *testing.T) {
	cases := []struct {
		cmd  string
		want string
	}{
		// cd 之后用相对路径
		{"cd /srv/app/demo;bash cleanup.sh >clear.log", "/srv/app/demo/cleanup.sh"},
		{"cd /srv/app/demo;./report.sh >x.log", "/srv/app/demo/report.sh"},
		// 绝对路径直接给
		{"bash /srv/app/demo/x.sh arg1 > log 2>&1", "/srv/app/demo/x.sh"},
		// . 加载环境后继续找
		{". ~/.bash_profile;cd /srv/app/demo;bash cleanup.sh >clear.log", "/srv/app/demo/cleanup.sh"},
		// 没 cd 的相对路径：解析不出来就空着，不猜
		{"bash sync_job.sh x", "sync_job.sh"},
	}

	for _, c := range cases {
		e := Entry{Command: c.cmd}
		analyzeCommand(&e)
		if e.ScriptPath != c.want {
			t.Errorf("命令 %q\n  脚本路径 = %q\n  期望 %q", c.cmd, e.ScriptPath, c.want)
		}
	}
}

// 日志路径里常有 “ `date +\%Y\%m` “ 这种带空格的日期模板，不能被空格截断。
func TestLogPathKeepsDateTemplate(t *testing.T) {
	cmd := "cd /data/x; bash a.sh > ./logs/a.`date +\\%Y\\%m`.log"

	e := Entry{Command: cmd}
	analyzeCommand(&e)

	if e.LogPath == "" {
		t.Fatal("没提取到日志路径")
	}
	if !strings.Contains(e.LogPath, "date") {
		t.Errorf("日期模板被截断了: %q", e.LogPath)
	}
	if strings.Contains(e.LogPath, `\%`) {
		t.Errorf("\\%% 应当还原成 %%，实际 %q", e.LogPath)
	}
	if !strings.HasPrefix(e.LogPath, "/data/x/") {
		t.Errorf("相对日志路径应当拼上 cd 目录，实际 %q", e.LogPath)
	}
}

// `2>&1` 里的 > 不是日志重定向。
func TestLogPathIgnoresFdRedirect(t *testing.T) {
	e := Entry{Command: "bash /a.sh 2>&1"}
	analyzeCommand(&e)

	if e.LogPath != "" {
		t.Errorf("2>&1 不该被当成日志路径，实际 %q", e.LogPath)
	}
}

// 条件语句包裹的任务要标 Note，不能静默丢掉也不能假装看懂了。
func TestControlFlowNote(t *testing.T) {
	e := Entry{Command: "if [ -f /x ]; then bash /a.sh; fi"}
	analyzeCommand(&e)

	found := false
	for _, n := range e.Notes {
		if strings.Contains(n, "不可完整恢复") {
			found = true
		}
	}
	if !found {
		t.Errorf("含条件语句的命令应当标 Note，实际 %v", e.Notes)
	}
}

// 6 段格式（/etc/crontab）第 6 段是用户名。
func TestSixFieldFormat(t *testing.T) {
	e, err := ParseLine("0 1 * * * root bash /a.sh", SourceEtcCrontab)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if e.RunAs != "root" {
		t.Errorf("RunAs = %q, 期望 root", e.RunAs)
	}
	if e.Command != "bash /a.sh" {
		t.Errorf("Command = %q, 期望 bash /a.sh", e.Command)
	}
	if e.ScriptPath != "/a.sh" {
		t.Errorf("ScriptPath = %q, 期望 /a.sh", e.ScriptPath)
	}
}

// 5 段格式下第 6 个词是命令起点，不能被当成用户名。
func TestFiveFieldDoesNotEatCommand(t *testing.T) {
	e, err := ParseLine("0 1 * * * bash /a.sh", SourceUserCrontab)
	if err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if e.RunAs != "" {
		t.Errorf("用户 crontab 不该有 RunAs，实际 %q", e.RunAs)
	}
	if e.Command != "bash /a.sh" {
		t.Errorf("Command = %q, 期望 bash /a.sh", e.Command)
	}
}

// 管道后面的段不是脚本入口。
func TestPipeDoesNotConfuseScriptPath(t *testing.T) {
	e := Entry{Command: "bash /a.sh | tee /tmp/out.log"}
	analyzeCommand(&e)

	if e.ScriptPath != "/a.sh" {
		t.Errorf("ScriptPath = %q, 期望 /a.sh", e.ScriptPath)
	}
}

// 默认传参：脚本名后面、重定向前面的那串参数。
func TestArgsExtraction(t *testing.T) {
	cases := []struct {
		line string
		path string
		args string
	}{
		{
			"2 6 * * * cd /srv/app/demo/sync ; bash sync_job.sh sync_job >sync_job.`date +\\%Y\\%m`.log",
			"/srv/app/demo/sync/sync_job.sh",
			"sync_job",
		},
		{
			"6 6,12 * * * . ~/.bash_profile;cd /srv/app/demo;bash cleanup.sh >clear.log",
			"/srv/app/demo/cleanup.sh",
			"",
		},
		{
			"10 8 * * * bash /a/b.sh arg1 arg2 >/var/log/x.log 2>&1",
			"/a/b.sh",
			"arg1 arg2",
		},
		{
			"0 6 5,6,7 * * cd /srv/app/demo/bin;./daily.sh",
			"/srv/app/demo/bin/daily.sh",
			"",
		},
	}
	for _, c := range cases {
		e, err := ParseLine(c.line, SourceUserCrontab)
		if err != nil {
			t.Fatalf("解析失败: %v", err)
		}
		if e.ScriptPath != c.path {
			t.Errorf("ScriptPath = %q, 期望 %q", e.ScriptPath, c.path)
		}
		if e.Args != c.args {
			t.Errorf("Args = %q, 期望 %q", e.Args, c.args)
		}
	}
}

// 两份合成样本：每条活动任务都定位到了脚本，多数带日志和默认传参。
func TestSampleArgsBaseline(t *testing.T) {
	for _, c := range []struct {
		name                        string
		wantPath, wantLog, wantArgs int
	}{
		{"sample-01.crontab", 3, 3, 2},
		{"sample-02.crontab", 2, 2, 0},
	} {
		es, _ := Parse(load(t, c.name), SourceUserCrontab)
		var path, log, args int
		for _, e := range es {
			if e.Kind != KindActive {
				continue
			}
			if e.ScriptPath != "" {
				path++
			}
			if e.LogPath != "" {
				log++
			}
			if e.Args != "" {
				args++
			}
		}
		if path != c.wantPath || log != c.wantLog || args != c.wantArgs {
			t.Errorf("%s: path=%d log=%d args=%d，期望 %d/%d/%d",
				c.name, path, log, args, c.wantPath, c.wantLog, c.wantArgs)
		}
	}
}

func TestSplitArgsQuotesAndJoin(t *testing.T) {
	got, err := SplitArgs(`a "b c" 'd e' f\ g ""`)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a", "b c", "d e", "f g", ""}
	if len(got) != len(want) {
		t.Fatalf("SplitArgs = %q，期望 %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("第 %d 个 = %q，期望 %q", i, got[i], want[i])
		}
	}
	if _, err := SplitArgs(`"unclosed`); err == nil {
		t.Error("未闭合引号应当报错")
	}
	joined := joinArgs([]string{"a", "b c", "it's"})
	back, err := SplitArgs(joined)
	if err != nil {
		t.Fatalf("joinArgs 结果不可解析: %q err=%v", joined, err)
	}
	if len(back) != 3 || back[0] != "a" || back[1] != "b c" || back[2] != "it's" {
		t.Errorf("joinArgs 往返不对: %q -> %q", joined, back)
	}
}

func TestQuotedArgsPreserved(t *testing.T) {
	e, err := ParseLine(`0 1 * * * bash /a.sh "hello world" 'x y'`, SourceUserCrontab)
	if err != nil {
		t.Fatal(err)
	}
	args, err := SplitArgs(e.Args)
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 || args[0] != "hello world" || args[1] != "x y" {
		t.Errorf("带引号参数解析不对: %q (%q)", args, e.Args)
	}
}
