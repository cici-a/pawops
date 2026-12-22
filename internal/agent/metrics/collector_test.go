package metrics

import (
	"context"
	"runtime"
	"testing"
	"time"
)

func TestCollectReturnsSamples(t *testing.T) {
	c := New()
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect 失败: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("至少应当有一个采样点")
	}

	// cpu.count 来自 runtime，任何平台都该有。
	found := false
	for _, s := range got {
		if s.Metric == "cpu.count" && s.Value == float64(runtime.NumCPU()) {
			found = true
		}
	}
	if !found {
		t.Errorf("缺少 cpu.count 或值不对: %+v", got)
	}
}

// 第一次采样没有 CPU 使用率——要两次差分。缺值就是缺值，不能用 0 填充。
func TestFirstCollectHasNoCPUUsage(t *testing.T) {
	c := New()
	got, _ := c.Collect(context.Background())

	for _, s := range got {
		if s.Metric == "cpu.usage" {
			t.Fatalf("第一次采样不该有 cpu.usage，实际 %+v", s)
		}
	}
}

// 第二次采样在 Linux 上应当有 cpu.usage。
func TestSecondCollectHasCPUUsageOnLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("/proc 只在 Linux 上有")
	}

	c := New()
	_, _ = c.Collect(context.Background())
	// /proc/stat 的粒度是 USER_HZ（10ms）一 tick。两次紧挨着采，jiffies 还没
	// 走，差值就是 0——那不是 bug，是没得测。等一会儿再采。
	time.Sleep(200 * time.Millisecond)

	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect 失败: %v", err)
	}

	found := false
	for _, s := range got {
		if s.Metric == "cpu.usage" {
			found = true
			if s.Value < 0 || s.Value > 100 {
				t.Errorf("cpu.usage 应当在 0~100 之间，实际 %v", s.Value)
			}
		}
	}
	if !found {
		t.Errorf("第二次采样应当有 cpu.usage，实际 %+v", got)
	}
}
