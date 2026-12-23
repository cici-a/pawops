// Package fleet 是机队汇总监控的共享编排：CPU / 内存 / 磁盘三个维度的使用率
// 排名。控制台接口与 machine.fleet_summary MCP 工具都调它，避免两份实现分叉。
//
// CPU 与内存取 metrics 表最新 1 分钟桶（agent 每 30 秒上报）。
//
// 磁盘不用 metrics（里面的 disk.used_pct 是 used/size 公式，与主机详情页 df 的
// used/(used+avail) 对不上）：与主机详情页一样并行向每台节点要 fs.df（单台
// 超时由调用方给），取使用率最高的那个挂载点作为整机磁盘使用量。节点离线、
// 超时或解析失败就不给值。
package fleet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"paw/internal/core/metricstore"
	"paw/internal/proto"
)

// DefaultDiskDeadline 是取 df 的默认超时。节点在线时是毫秒级，离线时不该让
// 页面等 10 秒。
const DefaultDiskDeadline = 3 * time.Second

// DefaultStaleAfter 是 CPU/内存指标的新鲜度上限。agent 每 30 秒上报一次，
// 超过这个时间还没更新的机器视为离线/停报，不参与排名。
const DefaultStaleAfter = 5 * time.Minute

// DefaultOfflineAfter 是取磁盘时跳过机器的心跳阈值：最后心跳早于这个时间
// 就不再发 fs.df，避免离线机器拖慢整页。
const DefaultOfflineAfter = 2 * time.Minute

// DefaultDiskConcurrency 是同时向节点取 fs.df 的并发上限。
const DefaultDiskConcurrency = 16

// Node 是节点任务通道（*transport.Server 满足它）。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// Latest 取某指标每台机（与维度）的最新桶。
type Latest func(ctx context.Context, metric string) ([]metricstore.MachinePoint, error)

// Machine 是排名里要展示的机器身份。
type Machine struct {
	ID         string
	HostIP     string
	LastSeenAt string
}

// Entry 是某个维度排名里的一行。
//
// Value 为 nil 表示这台机还没有该指标的采样（刚注册、离线或首次采集还没
// 完成），排在最后、不占名次。Ts 是这条采样的时间（CPU/内存是桶时间，磁盘是
// 取 df 的时间），Dim 只在磁盘维度有意义（使用率最高的挂载点）。
type Entry struct {
	Rank      int      `json:"rank"`
	MachineID string   `json:"machineId"`
	HostIP    string   `json:"hostIp"`
	Value     *float64 `json:"value"`
	Ts        int64    `json:"ts,omitempty"`
	Dim       string   `json:"dim,omitempty"`
}

// Summary 是三份排名。三份列表都已按使用率从高到低排好，没有采样的机器在末尾。
type Summary struct {
	CPU  []Entry `json:"cpu"`
	Mem  []Entry `json:"mem"`
	Disk []Entry `json:"disk"`
}

// Options 是 Build 的运行时依赖。Node 可为 nil：此时磁盘全部无值，CPU/内存
// 照常出结果（用于测试或没有节点通道的场景）。
type Options struct {
	Node         Node
	Latest       Latest
	DiskDeadline time.Duration
	// StaleAfter 为 0 时用 DefaultStaleAfter。
	StaleAfter time.Duration
	// OfflineAfter 为 0 时用 DefaultOfflineAfter。
	OfflineAfter time.Duration
	// DiskConcurrency 为 0 时用 DefaultDiskConcurrency。
	DiskConcurrency int
	// Cache 可为 nil；非 nil 时缓存 fs.df 结果，避免刷新页面重复请求。
	Cache *DiskCache
	// DiskExcludeSystem 为 true 时，磁盘排名先排除系统挂载目录再取最高使用率。
	DiskExcludeSystem bool
}

// DiskCache 是 fs.df 的短期结果缓存，key 由节点实例与 machineID 组成，
// 避免测试里不同假节点互相命中。
type DiskCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]diskCacheEntry
}

type diskCacheEntry struct {
	rows []diskRow
	at   time.Time
}

// NewDiskCache 构造短期缓存；ttl <= 0 时用 10 秒。
func NewDiskCache(ttl time.Duration) *DiskCache {
	if ttl <= 0 {
		ttl = 10 * time.Second
	}
	return &DiskCache{ttl: ttl, entries: map[string]diskCacheEntry{}}
}

func (c *DiskCache) get(key string, now time.Time) ([]diskRow, time.Time, bool) {
	if c == nil {
		return nil, time.Time{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || now.Sub(e.at) > c.ttl {
		return nil, time.Time{}, false
	}
	return e.rows, e.at, true
}

func (c *DiskCache) set(key string, rows []diskRow, at time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries[key] = diskCacheEntry{rows: rows, at: at}
}

// sample 是某台机在某维度的最新取值。
type sample struct {
	value float64
	ts    int64
	dim   string
}

// diskRow 是 fs.df 返回的一行里机队排名需要的字段。
type diskRow struct {
	Type       string `json:"type"`
	UsePct     int    `json:"usePct"`
	MountPoint string `json:"mountPoint"`
}

// Build 计算三份排名。Latest 为 nil 直接报错（装配遗漏不该静默降级）。
func Build(ctx context.Context, machines []Machine, opt Options) (Summary, error) {
	if opt.Latest == nil {
		return Summary{}, errNoLatest
	}
	cpuPts, err := opt.Latest(ctx, "cpu.usage")
	if err != nil {
		return Summary{}, err
	}
	memPts, err := opt.Latest(ctx, "mem.used_pct")
	if err != nil {
		return Summary{}, err
	}

	deadline := opt.DiskDeadline
	if deadline <= 0 {
		deadline = DefaultDiskDeadline
	}

	stale := opt.StaleAfter
	if stale <= 0 {
		stale = DefaultStaleAfter
	}
	now := time.Now()
	offline := opt.OfflineAfter
	if offline <= 0 {
		offline = DefaultOfflineAfter
	}
	conc := opt.DiskConcurrency
	if conc <= 0 {
		conc = DefaultDiskConcurrency
	}
	return Summary{
		CPU:  rank(machines, newestPerMachine(cpuPts, now, stale)),
		Mem:  rank(machines, newestPerMachine(memPts, now, stale)),
		Disk: rank(machines, diskSamples(ctx, machines, opt.Node, deadline, offline, conc, opt.Cache, now, opt.DiskExcludeSystem)),
	}, nil
}

// errNoLatest 是装配错误：没有指标查询函数就算不出排名。
var errNoLatest = errors.New("fleet: 未配置指标查询函数")

// newestPerMachine 每台机取时间最新的桶（cpu/mem 只有一个维度），并丢弃
// 超过新鲜度窗口或明显来自未来的采样，避免离线机器以旧值参与排名。
func newestPerMachine(pts []metricstore.MachinePoint, now time.Time, stale time.Duration) map[string]sample {
	out := make(map[string]sample, len(pts))
	cutoff := now.Add(-stale).Unix()
	future := now.Add(time.Minute).Unix()
	for _, p := range pts {
		if p.Ts < cutoff || p.Ts > future {
			continue
		}
		cur, ok := out[p.MachineID]
		if !ok || p.Ts > cur.ts {
			out[p.MachineID] = sample{value: p.Value, ts: p.Ts, dim: p.Dim}
		}
	}
	return out
}

// diskSamples 向节点要 fs.df，取使用率最高的挂载点。并发受信号量限制，
// 离线机器直接跳过，结果可选用短期缓存。缓存保存原始 df 行，因此同一个
// 主机可以在不重复请求节点的情况下按“是否排除系统挂载”重新挑选。
func diskSamples(ctx context.Context, machines []Machine, node Node, deadline, offlineAfter time.Duration, concurrency int, cache *DiskCache, now time.Time, excludeSystem bool) map[string]sample {
	out := make(map[string]sample, len(machines))
	if node == nil || len(machines) == 0 {
		return out
	}
	if concurrency <= 0 {
		concurrency = DefaultDiskConcurrency
	}

	type diskRes struct {
		id string
		s  sample
		ok bool
	}
	ch := make(chan diskRes, len(machines))
	sem := make(chan struct{}, concurrency)
	nodeKey := fmt.Sprintf("%p", node)
	pending := 0
	for _, m := range machines {
		if isOffline(m.LastSeenAt, now, offlineAfter) {
			continue
		}
		key := nodeKey + "|" + m.ID
		if rows, at, ok := cache.get(key, now); ok {
			if s, ok := pickDiskSample(rows, excludeSystem, at); ok {
				out[m.ID] = s
			}
			continue
		}
		pending++
		go func(m Machine, key string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			raw, err := node.Run(ctx, m.ID, "fs.df", []byte(`{}`), deadline)
			if err != nil {
				ch <- diskRes{id: m.ID}
				return
			}
			if _, pending := raw.(proto.Pending); pending {
				ch <- diskRes{id: m.ID}
				return
			}
			b, err := json.Marshal(raw)
			if err != nil {
				ch <- diskRes{id: m.ID}
				return
			}
			var resp struct {
				Rows []diskRow `json:"rows"`
			}
			if err := json.Unmarshal(b, &resp); err != nil {
				ch <- diskRes{id: m.ID}
				return
			}
			if len(resp.Rows) == 0 {
				ch <- diskRes{id: m.ID}
				return
			}
			at := time.Now()
			cache.set(key, resp.Rows, at)
			s, ok := pickDiskSample(resp.Rows, excludeSystem, at)
			ch <- diskRes{id: m.ID, s: s, ok: ok}
		}(m, key)
	}
	for i := 0; i < pending; i++ {
		r := <-ch
		if r.ok {
			out[r.id] = r.s
		}
	}
	return out
}

// pickDiskSample 从原始 df 行中取最高使用率；excludeSystem 为 true 时跳过
// 系统挂载目录和伪文件系统。
func pickDiskSample(rows []diskRow, excludeSystem bool, at time.Time) (sample, bool) {
	best, dim, ok := -1, "", false
	for _, r := range rows {
		if excludeSystem && isSystemMount(r.MountPoint, r.Type) {
			continue
		}
		if !ok || r.UsePct > best {
			best, dim, ok = r.UsePct, r.MountPoint, true
		}
	}
	if !ok {
		return sample{}, false
	}
	return sample{value: float64(best), ts: at.Unix(), dim: dim}, true
}

// systemMountPrefixes 是“排除系统挂载目录”时要跳过的挂载点根路径。
// /boot/efi、/dev/shm 等子挂载由前缀匹配覆盖；/ 单独精确匹配。
var systemMountPrefixes = []string{"/boot", "/dev", "/proc", "/sys", "/run", "/tmp", "/var", "/usr", "/opt", "/home"}

// pseudoFS 是伪文件系统和内存文件系统；这些挂载点不代表磁盘容量。
var pseudoFS = map[string]bool{
	"tmpfs": true,
	"proc":  true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "pstore": true, "securityfs": true,
	"debugfs": true, "tracefs": true, "configfs": true, "fusectl": true,
	"mqueue": true, "hugetlbfs": true, "binfmt_misc": true, "autofs": true,
	"rpc_pipefs": true, "nsfs": true, "bpf": true, "efivarfs": true,
	"selinuxfs": true, "ramfs": true, "nfsd": true,
}

func isSystemMount(mountPoint, fstype string) bool {
	if pseudoFS[strings.ToLower(strings.TrimSpace(fstype))] {
		return true
	}
	mp := path.Clean(mountPoint)
	if mp == "/" {
		return true
	}
	for _, prefix := range systemMountPrefixes {
		if mp == prefix || strings.HasPrefix(mp, prefix+"/") {
			return true
		}
	}
	return false
}

// isOffline 解析最后心跳时间；字段为空或解析失败时不跳过，兼容尚未写入
// last_seen_at 的机器与旧测试。
func isOffline(lastSeen string, now time.Time, offlineAfter time.Duration) bool {
	if lastSeen == "" || offlineAfter <= 0 {
		return false
	}
	t, err := time.Parse(time.RFC3339, lastSeen)
	if err != nil {
		return false
	}
	return now.Sub(t) > offlineAfter
}

// rank 把每台机的取值排成一份降序排名：有值的按使用率从高到低占名次 1..k，
// 没值的排在末尾、名次 0。
func rank(machines []Machine, samples map[string]sample) []Entry {
	out := make([]Entry, 0, len(machines))
	for _, m := range machines {
		e := Entry{MachineID: m.ID, HostIP: m.HostIP}
		if s, ok := samples[m.ID]; ok {
			v := s.value
			e.Value = &v
			e.Ts = s.ts
			e.Dim = s.dim
		}
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.Value != nil) != (b.Value != nil) {
			return a.Value != nil
		}
		if a.Value != nil && *a.Value != *b.Value {
			return *a.Value > *b.Value
		}
		if a.HostIP != b.HostIP {
			return a.HostIP < b.HostIP
		}
		return a.MachineID < b.MachineID
	})
	n := 0
	for i := range out {
		if out[i].Value == nil {
			out[i].Rank = 0
			continue
		}
		n++
		out[i].Rank = n
	}
	return out
}
