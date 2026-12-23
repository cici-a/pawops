// Package diskusage 在节点上执行主机磁盘容量分析。
//
// 扫描以异步任务的方式运行：Start 立即返回 jobId，Status 查询进度或结果。
// 结果只保存在 agent 内存中，任务结束后保留一段 TTL 便于前端轮询取回。
package diskusage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"paw/internal/proto"
)

const (
	// DefaultTimeout 是单次容量扫描的超时时间。
	// 慢速主机上整盘 lstat 可能接近一分钟，留足余量避免正常主机被截断。
	DefaultTimeout = 90 * time.Second
	// DefaultJobTTL 是扫描结束后结果在内存中的保留时间。
	DefaultJobTTL = 5 * time.Minute
	// DefaultMaxEntries 是单次扫描允许访问的最大条目数。
	DefaultMaxEntries int64 = 1_000_000
	// DefaultMaxDirs 是单次扫描允许访问的最大目录数。
	DefaultMaxDirs int64 = 200_000
)

// ErrBusy 表示同一主机已有容量分析任务正在运行。
var ErrBusy = errors.New(proto.DiskUsageBusyMsg)

const unknownJobError = "分析任务不存在或已过期"

// scanOptions 是底层扫描的限额与挂载点配置。
type scanOptions struct {
	MaxEntries int64
	MaxDirs    int64
	MountPoint string
}

// scanFunc 是扫描实现，测试中可注入替身。
type scanFunc func(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error)

// jobState 是内存中的单个扫描任务。
type jobState struct {
	id         string
	state      string
	startedAt  time.Time
	finishedAt time.Time
	errMsg     string
	result     *proto.DiskUsageResult
}

// Manager 管理主机上的磁盘容量扫描任务。
type Manager struct {
	mu         sync.Mutex
	current    *jobState
	timeout    time.Duration
	jobTTL     time.Duration
	maxEntries int64
	maxDirs    int64
	now        func() time.Time
	scanFn     scanFunc
	randReader io.Reader
}

// NewManager 创建使用默认配置的 Manager。
func NewManager() *Manager {
	return &Manager{
		timeout:    DefaultTimeout,
		jobTTL:     DefaultJobTTL,
		maxEntries: DefaultMaxEntries,
		maxDirs:    DefaultMaxDirs,
		now:        time.Now,
		scanFn:     scanDiskUsage,
		randReader: rand.Reader,
	}
}

// Start 启动一次异步扫描；挂载点为空返回错误，已有任务运行时返回 ErrBusy。
func (m *Manager) Start(mountPoint string) (proto.DiskUsageStartOut, error) {
	if strings.TrimSpace(mountPoint) == "" {
		return proto.DiskUsageStartOut{}, errors.New("diskusage: 挂载点不能为空")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowUTC()
	m.cleanupLocked(now)
	if m.current != nil && m.current.state == proto.DiskUsageStateRunning {
		return proto.DiskUsageStartOut{}, ErrBusy
	}

	jobID, err := m.newJobID()
	if err != nil {
		return proto.DiskUsageStartOut{}, err
	}

	timeout := m.timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxEntries := m.maxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	maxDirs := m.maxDirs
	if maxDirs <= 0 {
		maxDirs = DefaultMaxDirs
	}
	fn := m.scanFn
	if fn == nil {
		fn = scanDiskUsage
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	job := &jobState{
		id:        jobID,
		state:     proto.DiskUsageStateRunning,
		startedAt: now,
	}
	m.current = job

	out := proto.DiskUsageStartOut{
		JobID:     jobID,
		State:     proto.DiskUsageStateRunning,
		StartedAt: formatTime(now),
	}
	go m.run(job, ctx, cancel, fn, scanOptions{MaxEntries: maxEntries, MaxDirs: maxDirs, MountPoint: mountPoint})
	return out, nil
}

// Status 返回指定任务的状态与结果；未知或过期任务返回 unknown。
func (m *Manager) Status(jobID string) proto.DiskUsageStatusOut {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.nowUTC()
	m.cleanupLocked(now)
	if m.current == nil || m.current.id != jobID {
		return proto.DiskUsageStatusOut{
			JobID: jobID,
			State: proto.DiskUsageStateUnknown,
			Error: unknownJobError,
		}
	}

	job := m.current
	out := proto.DiskUsageStatusOut{
		JobID:     job.id,
		State:     job.state,
		StartedAt: formatTime(job.startedAt),
	}
	if !job.finishedAt.IsZero() {
		out.FinishedAt = formatTime(job.finishedAt)
	}
	switch job.state {
	case proto.DiskUsageStateDone:
		out.Result = cloneResult(job.result)
	case proto.DiskUsageStateFailed:
		out.Error = job.errMsg
	}
	return out
}

// run 在后台执行扫描并写回任务状态。
func (m *Manager) run(job *jobState, ctx context.Context, cancel context.CancelFunc, fn scanFunc, opts scanOptions) {
	defer cancel()

	res, err := fn(ctx, opts)

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current != job {
		return
	}
	finished := m.nowUTC()
	job.finishedAt = finished
	if err != nil {
		job.state = proto.DiskUsageStateFailed
		job.errMsg = err.Error()
		job.result = nil
		return
	}

	res.StartedAt = formatTime(job.startedAt)
	res.FinishedAt = formatTime(finished)
	res.DurationMs = finished.Sub(job.startedAt).Milliseconds()
	if res.DurationMs < 0 {
		res.DurationMs = 0
	}
	if res.MountPoint == "" {
		res.MountPoint = opts.MountPoint
	}
	if res.Filesystems == nil {
		res.Filesystems = []proto.DiskUsageFS{}
	}
	if res.TopDirs == nil {
		res.TopDirs = []proto.DiskUsageDir{}
	}
	if res.TopFiles == nil {
		res.TopFiles = []proto.DiskUsageFile{}
	}
	job.result = &res
	job.state = proto.DiskUsageStateDone
}

// cleanupLocked 清理已过期的已结束任务；调用方需持有 m.mu。
func (m *Manager) cleanupLocked(now time.Time) {
	if m.current == nil || m.current.state == proto.DiskUsageStateRunning {
		return
	}
	ttl := m.jobTTL
	if ttl <= 0 {
		ttl = DefaultJobTTL
	}
	if !now.Before(m.current.finishedAt.Add(ttl)) {
		m.current = nil
	}
}

func (m *Manager) newJobID() (string, error) {
	var b [8]byte
	r := m.randReader
	if r == nil {
		r = rand.Reader
	}
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return "", fmt.Errorf("diskusage: 生成任务 ID 失败: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func (m *Manager) nowUTC() time.Time {
	if m.now != nil {
		return m.now().UTC()
	}
	return time.Now().UTC()
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// cloneResult 复制结果切片，避免 Status 调用方修改内部状态。
func cloneResult(in *proto.DiskUsageResult) *proto.DiskUsageResult {
	if in == nil {
		return nil
	}
	out := *in
	out.Filesystems = append([]proto.DiskUsageFS{}, in.Filesystems...)
	out.TopDirs = append([]proto.DiskUsageDir{}, in.TopDirs...)
	out.TopFiles = append([]proto.DiskUsageFile{}, in.TopFiles...)
	return &out
}
