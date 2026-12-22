package diskop

import (
	"context"
	"runtime"
	"testing"
)

func TestDfReturnsRows(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("df 只在 Linux 上实现")
	}

	out, err := Df(context.Background())
	if err != nil {
		t.Fatalf("Df 失败: %v", err)
	}
	if len(out.Rows) == 0 {
		t.Fatal("至少应当有一行")
	}

	hasRoot := false
	for _, r := range out.Rows {
		if r.MountPoint == "" || r.Filesystem == "" {
			t.Errorf("行缺字段: %+v", r)
		}
		if r.UsePct < 0 || r.UsePct > 100 {
			t.Errorf("使用率越界: %+v", r)
		}
		if r.Size > 0 && r.Used > r.Size {
			t.Errorf("已用大于容量: %+v", r)
		}
		if r.MountPoint == "/" {
			hasRoot = true
		}
	}
	if !hasRoot {
		t.Errorf("应当包含 / 挂载点，实际 %+v", out.Rows)
	}
}

func TestUnescapeOctal(t *testing.T) {
	if got := unescape(`/mnt/disk\0401`); got != "/mnt/disk 1" {
		t.Errorf("八进制转义没还原: %q", got)
	}
	if got := unescape("/plain/path"); got != "/plain/path" {
		t.Errorf("无转义时不该改: %q", got)
	}
}
