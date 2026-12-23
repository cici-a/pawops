package diskusage

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"paw/internal/proto"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{t: t}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("随机源失败")
}

func waitJobState(t *testing.T, m *Manager, id, want string) proto.DiskUsageStatusOut {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		st := m.Status(id)
		if st.State == want {
			return st
		}
		if st.State == proto.DiskUsageStateUnknown ||
			st.State == proto.DiskUsageStateDone ||
			st.State == proto.DiskUsageStateFailed {
			t.Fatalf("任务 %s 状态为 %s，期望 %s（error=%s）", id, st.State, want, st.Error)
		}
		if time.Now().After(deadline) {
			t.Fatalf("等待任务 %s 状态 %s 超时，当前 %s", id, want, st.State)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestNewManagerDefaults(t *testing.T) {
	m := NewManager()
	if m.timeout != DefaultTimeout {
		t.Errorf("timeout=%v，期望 %v", m.timeout, DefaultTimeout)
	}
	if m.jobTTL != DefaultJobTTL {
		t.Errorf("jobTTL=%v，期望 %v", m.jobTTL, DefaultJobTTL)
	}
	if m.maxEntries != DefaultMaxEntries {
		t.Errorf("maxEntries=%d，期望 %d", m.maxEntries, DefaultMaxEntries)
	}
	if m.maxDirs != DefaultMaxDirs {
		t.Errorf("maxDirs=%d，期望 %d", m.maxDirs, DefaultMaxDirs)
	}
	if m.now == nil || m.scanFn == nil || m.randReader == nil {
		t.Errorf("默认依赖不应为空")
	}
}

func TestManagerStartBusyDoneAndClone(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := newFakeClock(base)
	m := NewManager()
	m.now = clock.Now

	gate := make(chan struct{})
	m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
		if opts.MountPoint != "/" {
			return proto.DiskUsageResult{}, errors.New("挂载点未传入扫描函数")
		}
		if opts.MaxEntries != DefaultMaxEntries || opts.MaxDirs != DefaultMaxDirs {
			return proto.DiskUsageResult{}, errors.New("扫描限额未传入默认值")
		}
		<-gate
		return proto.DiskUsageResult{
			ScannedEntries: 3,
			Filesystems: []proto.DiskUsageFS{{
				Filesystem: "/dev/sda1",
				MountPoint: "/",
				Type:       "ext4",
				Size:       1000,
			}},
			TopDirs:  []proto.DiskUsageDir{{Path: "/a", Size: 100}},
			TopFiles: []proto.DiskUsageFile{{Path: "/a/f", Size: 50}},
		}, nil
	}

	out, err := m.Start("/")
	if err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	if out.State != proto.DiskUsageStateRunning {
		t.Errorf("Start 状态=%s，期望 running", out.State)
	}
	if len(out.JobID) != 16 {
		t.Errorf("JobID 长度=%d，期望 16: %q", len(out.JobID), out.JobID)
	}
	if decoded, err := hex.DecodeString(out.JobID); err != nil || len(decoded) != 8 {
		t.Errorf("JobID 不是 8 字节 hex: %q err=%v", out.JobID, err)
	}
	if out.StartedAt != base.Format(time.RFC3339) {
		t.Errorf("StartedAt=%q，期望 %q", out.StartedAt, base.Format(time.RFC3339))
	}

	st := m.Status(out.JobID)
	if st.State != proto.DiskUsageStateRunning {
		t.Errorf("运行中状态=%s", st.State)
	}
	if st.StartedAt != out.StartedAt || st.Result != nil {
		t.Errorf("运行中状态内容错误: %+v", st)
	}

	if _, err := m.Start("/"); !errors.Is(err, ErrBusy) {
		t.Errorf("运行中再次 Start 应返回 ErrBusy，实际 %v", err)
	} else if !strings.Contains(err.Error(), proto.DiskUsageBusyMsg) {
		t.Errorf("ErrBusy 应包含固定文案: %v", err)
	}

	clock.Advance(1500 * time.Millisecond)
	close(gate)

	st = waitJobState(t, m, out.JobID, proto.DiskUsageStateDone)
	finishTime := base.Add(1500 * time.Millisecond)
	if st.StartedAt != out.StartedAt {
		t.Errorf("Status StartedAt=%q，期望 %q", st.StartedAt, out.StartedAt)
	}
	if st.FinishedAt != finishTime.Format(time.RFC3339) {
		t.Errorf("Status FinishedAt=%q，期望 %q", st.FinishedAt, finishTime.Format(time.RFC3339))
	}
	if st.Error != "" {
		t.Errorf("成功任务不应有错误: %q", st.Error)
	}
	if st.Result == nil {
		t.Fatal("成功任务应包含 Result")
	}
	if st.Result.StartedAt != out.StartedAt || st.Result.FinishedAt != st.FinishedAt {
		t.Errorf("Result 时间字段错误: %+v", st.Result)
	}
	if st.Result.DurationMs != 1500 {
		t.Errorf("DurationMs=%d，期望 1500", st.Result.DurationMs)
	}
	if len(st.Result.Filesystems) != 1 || len(st.Result.TopDirs) != 1 || len(st.Result.TopFiles) != 1 {
		t.Errorf("Result 内容错误: %+v", st.Result)
	}
	if st.Result.MountPoint != "/" {
		t.Errorf("Result.MountPoint=%q，期望 /", st.Result.MountPoint)
	}

	// 修改 Status 返回的切片不应影响 Manager 内部结果。
	st.Result.Filesystems[0].MountPoint = "mutated"
	st.Result.TopDirs[0].Path = "mutated"
	st.Result.TopFiles[0].Path = "mutated"
	st2 := m.Status(out.JobID)
	if st2.Result == nil || st2.Result.Filesystems[0].MountPoint != "/" ||
		st2.Result.TopDirs[0].Path != "/a" || st2.Result.TopFiles[0].Path != "/a/f" {
		t.Errorf("Status 暴露了内部可变切片: %+v", st2.Result)
	}
}

func TestManagerFailed(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := newFakeClock(base)
	m := NewManager()
	m.now = clock.Now
	m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
		return proto.DiskUsageResult{}, errors.New("磁盘扫描失败")
	}

	out, err := m.Start("/")
	if err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	st := waitJobState(t, m, out.JobID, proto.DiskUsageStateFailed)
	if st.Error != "磁盘扫描失败" {
		t.Errorf("Error=%q，期望 磁盘扫描失败", st.Error)
	}
	if st.Result != nil {
		t.Errorf("失败任务不应有 Result: %+v", st.Result)
	}
	if st.StartedAt == "" || st.FinishedAt == "" {
		t.Errorf("失败任务应填写起止时间: %+v", st)
	}
}

func TestManagerUnknownAndTTL(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := newFakeClock(base)
	m := NewManager()
	m.now = clock.Now
	m.jobTTL = 10 * time.Second
	m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
		return proto.DiskUsageResult{}, nil
	}

	unknown := m.Status("0123456789abcdef")
	if unknown.State != proto.DiskUsageStateUnknown ||
		unknown.JobID != "0123456789abcdef" ||
		unknown.Error != "分析任务不存在或已过期" {
		t.Errorf("未知任务返回错误: %+v", unknown)
	}

	out, err := m.Start("/")
	if err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	st := waitJobState(t, m, out.JobID, proto.DiskUsageStateDone)
	if st.Result == nil {
		t.Fatal("成功任务应包含 Result")
	}
	if st.Result.Filesystems == nil || st.Result.TopDirs == nil || st.Result.TopFiles == nil {
		t.Errorf("空结果切片不应为 nil: %+v", st.Result)
	}

	clock.Advance(9 * time.Second)
	if st = m.Status(out.JobID); st.State != proto.DiskUsageStateDone {
		t.Errorf("TTL 未到期前应仍为 done，实际 %s", st.State)
	}
	clock.Advance(2 * time.Second)
	st = m.Status(out.JobID)
	if st.State != proto.DiskUsageStateUnknown || st.Error != "分析任务不存在或已过期" {
		t.Errorf("TTL 到期后应返回 unknown: %+v", st)
	}

	out2, err := m.Start("/")
	if err != nil {
		t.Fatalf("过期后重新 Start 失败: %v", err)
	}
	if out2.JobID == out.JobID {
		t.Errorf("新任务 JobID 不应与旧任务相同")
	}
	waitJobState(t, m, out2.JobID, proto.DiskUsageStateDone)
}

func TestManagerReplacesFinishedJob(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	m := NewManager()
	m.now = clock.Now
	m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
		return proto.DiskUsageResult{ScannedEntries: 1}, nil
	}

	out1, err := m.Start("/")
	if err != nil {
		t.Fatalf("第一次 Start 失败: %v", err)
	}
	waitJobState(t, m, out1.JobID, proto.DiskUsageStateDone)

	out2, err := m.Start("/")
	if err != nil {
		t.Fatalf("已结束任务应允许被替换: %v", err)
	}
	if out2.JobID == out1.JobID {
		t.Errorf("新任务 JobID 不应与旧任务相同")
	}
	if st := m.Status(out1.JobID); st.State != proto.DiskUsageStateUnknown {
		t.Errorf("旧 jobId 应返回 unknown: %+v", st)
	}
	waitJobState(t, m, out2.JobID, proto.DiskUsageStateDone)
}

func TestManagerTimeoutPartialResult(t *testing.T) {
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	clock := newFakeClock(base)
	m := NewManager()
	m.now = clock.Now
	m.timeout = 20 * time.Millisecond
	ctxErrCh := make(chan error, 1)
	m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
		<-ctx.Done()
		ctxErrCh <- ctx.Err()
		clock.Advance(200 * time.Millisecond)
		return proto.DiskUsageResult{
			ScannedEntries:  1,
			Truncated:       true,
			TruncatedReason: "扫描超时，结果不完整",
			TopFiles:        []proto.DiskUsageFile{{Path: "/partial", Size: 1}},
		}, nil
	}

	out, err := m.Start("/")
	if err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	st := waitJobState(t, m, out.JobID, proto.DiskUsageStateDone)
	select {
	case ctxErr := <-ctxErrCh:
		if !errors.Is(ctxErr, context.DeadlineExceeded) {
			t.Errorf("扫描上下文错误=%v，期望 DeadlineExceeded", ctxErr)
		}
	case <-time.After(time.Second):
		t.Fatal("扫描函数未收到超时上下文")
	}
	if st.Result == nil || !st.Result.Truncated ||
		!strings.Contains(st.Result.TruncatedReason, "扫描超时") {
		t.Errorf("超时部分结果错误: %+v", st.Result)
	}
	if st.Result.DurationMs != 200 {
		t.Errorf("DurationMs=%d，期望 200", st.Result.DurationMs)
	}
	if st.Result.Filesystems == nil || st.Result.TopDirs == nil {
		t.Errorf("部分结果空切片不应为 nil: %+v", st.Result)
	}
}

func TestManagerConfiguredLimits(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	m := NewManager()
	m.now = clock.Now
	m.maxEntries = 7
	m.maxDirs = 9
	got := make(chan scanOptions, 1)
	m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
		got <- opts
		return proto.DiskUsageResult{}, nil
	}

	out, err := m.Start("/data")
	if err != nil {
		t.Fatalf("Start 失败: %v", err)
	}
	waitJobState(t, m, out.JobID, proto.DiskUsageStateDone)
	select {
	case opts := <-got:
		if opts.MaxEntries != 7 || opts.MaxDirs != 9 || opts.MountPoint != "/data" {
			t.Errorf("扫描配置=%+v，期望 MaxEntries=7 MaxDirs=9 MountPoint=/data", opts)
		}
	case <-time.After(time.Second):
		t.Fatal("未收到扫描调用")
	}
}

func TestManagerRandomFailure(t *testing.T) {
	m := NewManager()
	m.randReader = failingReader{}
	out, err := m.Start("/")
	if err == nil {
		t.Fatal("随机数失败时 Start 应返回错误")
	}
	if !strings.Contains(err.Error(), "随机源失败") {
		t.Errorf("错误未包装随机源失败: %v", err)
	}
	if out.JobID != "" {
		t.Errorf("失败时不应返回 JobID: %+v", out)
	}

	m.mu.Lock()
	if m.current != nil {
		t.Errorf("随机数失败时不应创建任务")
	}
	m.mu.Unlock()
}

func TestManagerStartEmptyMountPoint(t *testing.T) {
	m := NewManager()
	for _, mp := range []string{"", "   "} {
		out, err := m.Start(mp)
		if err == nil || !strings.Contains(err.Error(), "挂载点不能为空") {
			t.Errorf("Start(%q) 应返回空挂载点错误，实际 out=%+v err=%v", mp, out, err)
		}
		if out.JobID != "" {
			t.Errorf("Start(%q) 失败时不应返回 JobID: %+v", mp, out)
		}
	}
	m.mu.Lock()
	if m.current != nil {
		t.Errorf("空挂载点不应创建任务")
	}
	m.mu.Unlock()
}

func TestManagerResultMountPoint(t *testing.T) {
	t.Run("preserveScanResult", func(t *testing.T) {
		m := NewManager()
		m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
			return proto.DiskUsageResult{MountPoint: "/from-scan"}, nil
		}
		out, err := m.Start("/data")
		if err != nil {
			t.Fatalf("Start 失败: %v", err)
		}
		st := waitJobState(t, m, out.JobID, proto.DiskUsageStateDone)
		if st.Result == nil || st.Result.MountPoint != "/from-scan" {
			t.Errorf("应保留扫描结果设置的 MountPoint，实际: %+v", st.Result)
		}
	})

	t.Run("fallbackToRequested", func(t *testing.T) {
		m := NewManager()
		m.scanFn = func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
			return proto.DiskUsageResult{}, nil
		}
		out, err := m.Start("/data")
		if err != nil {
			t.Fatalf("Start 失败: %v", err)
		}
		st := waitJobState(t, m, out.JobID, proto.DiskUsageStateDone)
		if st.Result == nil || st.Result.MountPoint != "/data" {
			t.Errorf("扫描结果为空时应回填传入挂载点，实际: %+v", st.Result)
		}
	})
}
