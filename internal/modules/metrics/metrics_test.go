package metrics

import (
	"context"
	"testing"
	"time"

	"paw/internal/module"
	"paw/internal/module/modtest"
)

func TestContract(t *testing.T) { modtest.RunContract(t, "metrics") }

type fakeStore struct {
	points  []Point
	latest  []LatestPoint
	lastErr error
}

func (f fakeStore) Query(ctx context.Context, machineID, metric, dim string, from, to time.Time, step int) ([]Point, error) {
	if f.lastErr != nil {
		return nil, f.lastErr
	}
	return f.points, nil
}

func (f fakeStore) Latest(ctx context.Context, metric string) ([]LatestPoint, error) {
	if f.lastErr != nil {
		return nil, f.lastErr
	}
	return f.latest, nil
}

func withStore(t *testing.T, s Store) {
	t.Helper()
	prev := store
	Configure(s)
	t.Cleanup(func() { Configure(prev) })
}

func TestModuleShape(t *testing.T) {
	m, ok := module.Get("metrics")
	if !ok {
		t.Fatal("metrics 模块没注册")
	}
	if m.Plane != module.PlaneLocal {
		t.Errorf("metrics 必须是 PlaneLocal：数据由 agent 上报，查询在 CP 本地做")
	}
	if len(m.Tools) != 2 {
		t.Errorf("应当有 2 个工具，实际 %d", len(m.Tools))
	}
}

func TestQueryRejectsEmptyMachineOrMetric(t *testing.T) {
	withStore(t, fakeStore{})
	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)

	if _, err := query(context.Background(), call, QueryIn{Metric: "cpu.usage"}); err == nil {
		t.Error("缺 machineId 应当报错")
	}
	if _, err := query(context.Background(), call, QueryIn{MachineID: "h"}); err == nil {
		t.Error("缺 metric 应当报错")
	}
}

func TestQueryRejectsBadTime(t *testing.T) {
	withStore(t, fakeStore{})
	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)

	_, err := query(context.Background(), call, QueryIn{
		MachineID: "h", Metric: "cpu.usage", From: "昨天",
	})
	if err == nil {
		t.Error("非法时间应当报错")
	}
}

func TestTopSortsAndFlags(t *testing.T) {
	withStore(t, fakeStore{
		latest: []LatestPoint{
			{MachineID: "host-a", Value: 20},
			{MachineID: "host-b", Value: 90},
			{MachineID: "host-c", Value: 60},
		},
	})

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	page, err := top(context.Background(), call, TopIn{Metric: "disk.used_pct"})
	if err != nil {
		t.Fatalf("top 失败: %v", err)
	}
	if len(page.Items) != 3 {
		t.Fatalf("应当返回 3 条，实际 %d", len(page.Items))
	}

	if page.Items[0].MachineID != "host-b" {
		t.Errorf("应当按值降序，第一条是 %s", page.Items[0].MachineID)
	}
	if len(page.Items[0].Flags) == 0 || page.Items[0].Flags[0] != "disk_high" {
		t.Errorf("超过 85%% 应当标 disk_high，实际 %v", page.Items[0].Flags)
	}
	if len(page.Items[1].Flags) != 0 {
		t.Errorf("60%% 不该有标记，实际 %v", page.Items[1].Flags)
	}
}

func TestTopLimit(t *testing.T) {
	withStore(t, fakeStore{latest: []LatestPoint{
		{MachineID: "a", Value: 1}, {MachineID: "b", Value: 2}, {MachineID: "c", Value: 3},
	}})

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	page, err := top(context.Background(), call, TopIn{Metric: "cpu.usage", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 {
		t.Errorf("limit=2 应当只返回 2 条，实际 %d", len(page.Items))
	}
}

func TestTopRejectsOversizeLimit(t *testing.T) {
	withStore(t, fakeStore{})

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	if _, err := top(context.Background(), call, TopIn{Metric: "cpu.usage", Limit: MaxLimit + 1}); err == nil {
		t.Error("limit 超上限应当报错")
	}
}

func TestFlagsFor(t *testing.T) {
	cases := []struct {
		metric string
		value  float64
		cores  float64
		want   string
	}{
		{"cpu.usage", 90, 0, "cpu_high"},
		{"cpu.usage", 10, 0, ""},
		{"mem.used_pct", 95, 0, "mem_low"},
		{"disk.used_pct", 86, 0, "disk_high"},
		{"disk.inode_pct", 86, 0, "inode_high"},
		{"load1", 9, 4, "load_high"},
		{"load1", 5, 4, ""},
		{"load1", 9, 0, ""}, // 不知道核数就不标，不能瞎标
	}

	for _, c := range cases {
		got := flagsFor(c.metric, c.value, c.cores)
		gotStr := ""
		if len(got) > 0 {
			gotStr = got[0]
		}
		if gotStr != c.want {
			t.Errorf("flagsFor(%s, %v, %v) = %q, 期望 %q", c.metric, c.value, c.cores, gotStr, c.want)
		}
	}
}

func TestWithoutStoreFailsLoudly(t *testing.T) {
	prev := store
	Configure(nil)
	t.Cleanup(func() { Configure(prev) })

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	if _, err := query(context.Background(), call, QueryIn{MachineID: "h", Metric: "m"}); err == nil {
		t.Error("没注入 store 时应当报错")
	}
	if _, err := top(context.Background(), call, TopIn{Metric: "m"}); err == nil {
		t.Error("没注入 store 时应当报错")
	}
}
