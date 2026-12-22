package metricstore

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"paw/internal/core/store"
)

func newStore(t *testing.T) *MetricStore {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	return New(st)
}

func TestMetricsTableCreated(t *testing.T) {
	ms := newStore(t)

	if _, err := ms.Count(context.Background(), "host-a"); err != nil {
		t.Fatalf("metrics 表没建出来: %v", err)
	}
}

// 同一个 1 分钟桶里写两次，min/max 取极值、avg 按样本数加权。
func TestWriteAggregatesIntoMinuteBucket(t *testing.T) {
	ms := newStore(t)
	ctx := context.Background()
	now := time.Now()

	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 10}}, now); err != nil {
		t.Fatal(err)
	}
	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 30}}, now); err != nil {
		t.Fatal(err)
	}

	pts, err := ms.Query(ctx, "host-a", "cpu.usage", "", now.Add(-time.Hour), now.Add(time.Hour), StepMinute)
	if err != nil {
		t.Fatalf("Query 失败: %v", err)
	}
	if len(pts) != 1 {
		t.Fatalf("同一个分钟桶应当只有 1 个点，实际 %d", len(pts))
	}

	p := pts[0]
	if p.Min != 10 || p.Max != 30 {
		t.Errorf("min/max = %v/%v, 期望 10/30", p.Min, p.Max)
	}
	if p.Avg != 20 {
		t.Errorf("avg = %v, 期望 20", p.Avg)
	}
	if p.Samples != 2 {
		t.Errorf("samples = %d, 期望 2", p.Samples)
	}
}

func TestWriteSeparatesByDim(t *testing.T) {
	ms := newStore(t)
	ctx := context.Background()
	now := time.Now()

	if err := ms.Write(ctx, "host-a", []Sample{
		{Metric: "disk.used_pct", Dim: "/data", Value: 40},
		{Metric: "disk.used_pct", Dim: "/var", Value: 80},
	}, now); err != nil {
		t.Fatal(err)
	}

	pts, err := ms.Query(ctx, "host-a", "disk.used_pct", "/var", now.Add(-time.Hour), now.Add(time.Hour), StepMinute)
	if err != nil {
		t.Fatal(err)
	}
	if len(pts) != 1 || pts[0].Avg != 80 {
		t.Errorf("按 dim 过滤没生效: %+v", pts)
	}
}

// 时间窗超过保留期必须报错，不静默截断。
func TestQueryRejectsWindowBeyondRetention(t *testing.T) {
	ms := newStore(t)
	ctx := context.Background()
	now := time.Now()

	_, err := ms.Query(ctx, "host-a", "cpu.usage", "",
		now.Add(-30*24*time.Hour), now, StepMinute)
	if err == nil {
		t.Fatal("超过保留期的查询应当报错")
	}
}

func TestQueryRejectsBadStep(t *testing.T) {
	ms := newStore(t)
	now := time.Now()

	if _, err := ms.Query(context.Background(), "host-a", "cpu.usage", "",
		now.Add(-time.Hour), now, 120); err == nil {
		t.Fatal("step 只能是 60 或 300")
	}
}

// 滚动：超过 7 天的 1 分钟桶变成 5 分钟桶，1 分钟桶被删掉。
func TestRollupToFiveMinutes(t *testing.T) {
	ms := newStore(t)
	ctx := context.Background()
	// 对齐到 5 分钟边界：两个 1 分钟桶必须落在同一个 5 分钟桶里，否则按
	// 当前时刻的分钟数会有 1/5 的概率跨桶，测试随钟点随机失败。
	old := time.Now().Truncate(5 * time.Minute).Add(-10 * 24 * time.Hour)

	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 10}}, old); err != nil {
		t.Fatal(err)
	}
	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 50}}, old.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	n, err := ms.Rollup(ctx, time.Now())
	if err != nil {
		t.Fatalf("Rollup 失败: %v", err)
	}
	if n != 2 {
		t.Errorf("应当删掉 2 条 1 分钟桶，实际 %d", n)
	}

	// 1 分钟桶没了。
	if c, _ := ms.Count(ctx, "host-a"); c != 0 {
		t.Errorf("滚动后 1 分钟桶应当清空，实际 %d", c)
	}

	// 5 分钟桶里有一条聚合值。
	pts, err := ms.Query(ctx, "host-a", "cpu.usage", "",
		old.Add(-time.Hour), time.Now(), StepFiveMinutes)
	if err != nil {
		t.Fatalf("查 5 分钟桶失败: %v", err)
	}
	if len(pts) != 1 {
		t.Fatalf("应当有 1 条 5 分钟桶，实际 %d", len(pts))
	}
	if pts[0].Min != 10 || pts[0].Max != 50 || pts[0].Avg != 30 {
		t.Errorf("聚合值不对: %+v", pts[0])
	}
}

// 超过 90 天的 5 分钟桶被删掉。
func TestPruneRemovesAncientBuckets(t *testing.T) {
	ms := newStore(t)
	ctx := context.Background()

	ancient := time.Now().Add(-100 * 24 * time.Hour)
	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 1}}, ancient); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.Rollup(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}

	n, err := ms.Prune(ctx, time.Now())
	if err != nil {
		t.Fatalf("Prune 失败: %v", err)
	}
	if n != 1 {
		t.Errorf("应当删掉 1 条，实际 %d", n)
	}
}

func TestLatestReturnsPerMachineNewest(t *testing.T) {
	ms := newStore(t)
	ctx := context.Background()
	now := time.Now()

	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 10}}, now.Add(-2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := ms.Write(ctx, "host-a", []Sample{{Metric: "cpu.usage", Value: 70}}, now); err != nil {
		t.Fatal(err)
	}
	if err := ms.Write(ctx, "host-b", []Sample{{Metric: "cpu.usage", Value: 30}}, now); err != nil {
		t.Fatal(err)
	}

	pts, err := ms.Latest(ctx, "cpu.usage")
	if err != nil {
		t.Fatalf("Latest 失败: %v", err)
	}
	if len(pts) != 2 {
		t.Fatalf("应当返回 2 台机，实际 %d", len(pts))
	}
	if pts[0].MachineID != "host-a" || pts[0].Value != 70 {
		t.Errorf("应当按值降序且取最新桶，实际 %+v", pts[0])
	}
}
