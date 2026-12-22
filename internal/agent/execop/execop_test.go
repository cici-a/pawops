package execop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/module"
	"paw/internal/proto"
)

// 用测试二进制自己当被测程序：跨平台，且不需要额外的可执行文件。
func TestHelperProcess(t *testing.T) {
	if os.Getenv("PAW_EXEC_HELPER") != "1" {
		return
	}

	args := os.Args
	for i, a := range args {
		if a == "--" {
			args = args[i+1:]
			break
		}
	}

	switch args[0] {
	case "echo":
		fmt.Fprint(os.Stdout, strings.Join(args[1:], "|"))
	case "exit":
		os.Exit(3)
	case "big":
		fmt.Fprint(os.Stdout, strings.Repeat("x", MaxOutput+1024))
	case "sleep":
		time.Sleep(30 * time.Second)
	}
	os.Exit(0)
}

func selfOps(t *testing.T) *Ops {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("取可执行文件路径失败: %v", err)
	}
	dir := filepath.Dir(exe)
	return New(module.Whitelist{Exec: []string{dir}})
}

func selfEntry(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("取可执行文件路径失败: %v", err)
	}
	return exe
}

func helperArgs(extra ...string) []string {
	return append([]string{"-test.run=TestHelperProcess", "--"}, extra...)
}

// argv 里的 shell 元字符必须原样传给程序，不被任何 shell 解释。
func TestArgvIsPassedLiterally(t *testing.T) {
	t.Setenv("PAW_EXEC_HELPER", "1")

	out, err := selfOps(t).Run(context.Background(), proto.ExecIn{
		ExecEntry: selfEntry(t),
		Argv:      helperArgs("echo", "; rm -rf /", "a b", "中文"),
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}

	want := "; rm -rf /|a b|中文"
	if !strings.Contains(out.Stdout, want) {
		t.Errorf("参数没原样到达。stdout=%q，期望包含 %q", out.Stdout, want)
	}
}

// exit code 非零不是工具失败：程序跑起来了，只是它自己返回了非零。
func TestNonZeroExitIsNotAnError(t *testing.T) {
	t.Setenv("PAW_EXEC_HELPER", "1")

	out, err := selfOps(t).Run(context.Background(), proto.ExecIn{
		ExecEntry: selfEntry(t),
		Argv:      helperArgs("exit"),
	})
	if err != nil {
		t.Fatalf("非零退出不该返回 error: %v", err)
	}
	if out.ExitCode != 3 {
		t.Errorf("exitCode 应当是 3，实际 %d", out.ExitCode)
	}
}

func TestOutsideExecRootsRejected(t *testing.T) {
	ops := New(module.Whitelist{Exec: []string{"/nonexistent-dir"}})

	_, err := ops.Run(context.Background(), proto.ExecIn{
		ExecEntry: "/bin/sh",
		Argv:      []string{"-c", "echo hi"},
	})
	if err == nil {
		t.Fatal("白名单外的可执行文件必须被拒")
	}
}

func TestEmptyExecEntryRejected(t *testing.T) {
	_, err := selfOps(t).Run(context.Background(), proto.ExecIn{})
	if err == nil {
		t.Fatal("空 execEntry 必须被拒")
	}
}

// 超量输出要截断，而且必须显式标 Truncated。
func TestOutputTruncationIsMarked(t *testing.T) {
	t.Setenv("PAW_EXEC_HELPER", "1")

	out, err := selfOps(t).Run(context.Background(), proto.ExecIn{
		ExecEntry: selfEntry(t),
		Argv:      helperArgs("big"),
	})
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}
	if !out.Truncated {
		t.Error("输出超过上限必须标 Truncated")
	}
	if len(out.Stdout) > MaxOutput {
		t.Errorf("stdout 应当被截到 %d 字节以内，实际 %d", MaxOutput, len(out.Stdout))
	}
}

func TestTimeoutIsMarked(t *testing.T) {
	t.Setenv("PAW_EXEC_HELPER", "1")

	out, err := selfOps(t).Run(context.Background(), proto.ExecIn{
		ExecEntry:      selfEntry(t),
		Argv:           helperArgs("sleep"),
		TimeoutSeconds: 1,
	})
	if err != nil {
		t.Fatalf("超时不该是基础设施错误: %v", err)
	}
	if !out.TimedOut {
		t.Error("超时必须标 TimedOut")
	}
}
