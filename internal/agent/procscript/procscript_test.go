package procscript

import (
	"errors"
	"strings"
	"testing"
)

func TestCleanScriptName(t *testing.T) {
	ok := map[string]string{
		"start.sh":     "start.sh",
		"bin/start.sh": "bin/start.sh",
		"./stop.sh":    "stop.sh",
	}
	for in, want := range ok {
		got, err := CleanScriptName(in)
		if err != nil || got != want {
			t.Errorf("CleanScriptName(%q)=%q,%v，期望 %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "/bin/sh", `bin\start.sh`, "..", "../start.sh", "a/../../b"} {
		if _, err := CleanScriptName(bad); err == nil {
			t.Errorf("CleanScriptName(%q) 应拒绝", bad)
		}
	}
}

func TestLimitedBufferTruncatesExplicitly(t *testing.T) {
	b := &limitedBuffer{max: 4}
	if n, _ := b.Write([]byte("abcd")); n != 4 || b.truncated {
		t.Fatalf("恰好写满不应标记截断: n=%d truncated=%v", n, b.truncated)
	}
	if n, _ := b.Write([]byte("e")); n != 1 || !b.truncated {
		t.Fatalf("超出上限应标记截断: n=%d truncated=%v", n, b.truncated)
	}
	if b.buf.String() != "abcd" {
		t.Fatalf("缓冲内容不对: %q", b.buf.String())
	}
}

func TestStopScriptBenign(t *testing.T) {
	if !StopScriptBenign("", nil) {
		t.Error("无错误应视为成功")
	}
	if !StopScriptBenign("No such process", errors.New("exit status 1")) {
		t.Error("No such process 应视为成功")
	}
	if !StopScriptBenign("进程不存在", errors.New("exit status 1")) {
		t.Error("进程不存在应视为成功")
	}
	if StopScriptBenign("permission denied", errors.New("exit status 1")) {
		t.Error("权限错误不应视为成功")
	}
	if !strings.Contains("脚本执行超时（1m0s）", "超时") {
		t.Fatal("unreachable")
	}
}
