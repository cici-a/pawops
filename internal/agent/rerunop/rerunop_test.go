package rerunop

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"paw/internal/proto"
)

func TestRunRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	cases := []proto.ScriptRerunIn{
		{Dir: "", Script: "a.sh"},
		{Dir: "relative/dir", Script: "a.sh"},
		{Dir: dir, Script: ""},
		{Dir: dir, Script: "../a.sh"},
		{Dir: dir, Script: "sub/a.sh"},
		{Dir: dir, Script: "-a.sh"},
	}
	for _, c := range cases {
		if _, err := Run(c); err == nil {
			t.Errorf("应当拒绝 %+v", c)
		}
	}
}

// 重跑真的把脚本跑起来，输出追加到 ./log/<脚本名>_<yyyymmdd>.log。
func TestRunStartsScriptAndWritesLog(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("需要 bash")
	}

	dir := t.TempDir()
	script := filepath.Join(dir, "a.sh")
	if err := os.WriteFile(script, []byte("#!/bin/bash\necho \"args=$*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	out, err := Run(proto.ScriptRerunIn{Dir: dir, Script: "a.sh", Args: []string{"p1", "p2"}})
	if err != nil {
		t.Fatalf("重跑失败: %v", err)
	}
	if out.PID <= 0 {
		t.Errorf("应当返回 PID，实际 %d", out.PID)
	}
	wantLog := filepath.Join(dir, "log", "a.sh_"+time.Now().Format("20060102")+".log")
	if out.LogPath != wantLog {
		t.Errorf("日志路径 = %q, 期望 %q", out.LogPath, wantLog)
	}
	if !strings.Contains(out.Command, "bash a.sh p1 p2") {
		t.Errorf("命令描述不对: %q", out.Command)
	}

	// 后台跑，轮询等日志落盘。
	deadline := time.Now().Add(3 * time.Second)
	for {
		b, _ := os.ReadFile(out.LogPath)
		if strings.Contains(string(b), "args=p1 p2") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("日志里没看到脚本输出: %q", string(b))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// 参数里的 shell 元字符只是普通字符——不经过 shell，不会被解释。
func TestRunDoesNotInterpretShellMeta(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("需要 bash")
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b.sh"), []byte("#!/bin/bash\necho \"got=$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	out, err := Run(proto.ScriptRerunIn{Dir: dir, Script: "b.sh", Args: []string{"; rm -rf /"}})
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		b, _ := os.ReadFile(out.LogPath)
		if strings.Contains(string(b), "got=; rm -rf /") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("元字符被解释了？日志: %q", string(b))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestRunRejectsDifferentRunAs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.sh"), []byte("#!/bin/bash\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(proto.ScriptRerunIn{Dir: dir, Script: "a.sh", RunAs: "definitely-not-current-user"}); err == nil {
		t.Error("非当前用户的 run_as 应当拒绝")
	}
}
