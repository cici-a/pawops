// Package metrics 提供主机指标查询：metrics.query 与 metrics.top。
//
// PlaneLocal：读 CP 自己的库。数据由 agent 每 30 秒上报（见 agent/metrics）。
//
// 阈值标记只是标记，不是告警：它回答"这台机现在有没有不对劲"，不做通知，
// 不触发任何动作。
package metrics

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"paw/internal/module"
)

// Name 同时是工具名前缀与 capability 名。
const Name = "metrics"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"query", "top"}

// Point 是查询返回的一个桶。
type Point struct {
	Ts      int64   `json:"ts"`
	Min     float64 `json:"min"`
	Max     float64 `json:"max"`
	Avg     float64 `json:"avg"`
	Samples int     `json:"samples"`
}

// LatestPoint 是某台机某个指标的最新值。
type LatestPoint struct {
	MachineID string  `json:"machineId"`
	Dim       string  `json:"dim,omitempty"`
	Ts        int64   `json:"ts"`
	Value     float64 `json:"value"`
}

// TopItem 是 top 的一行，带阈值标记。
type TopItem struct {
	LatestPoint
	Flags []string `json:"flags,omitempty"`
}

// Store 是指标数据的读取接口，由 cmd 在启动时注入。
type Store interface {
	Query(ctx context.Context, machineID, metric, dim string, from, to time.Time, step int) ([]Point, error)
	Latest(ctx context.Context, metric string) ([]LatestPoint, error)
}

var store Store

// Configure 注入存储实现。cmd 启动时必须调用。
func Configure(s Store) { store = s }

var errNoStore = errors.New("metrics 模块未配置存储：cmd 启动时忘了调用 all.Wire")

// 阈值。超了只是打个标记，不告警。
const (
	CPUTimeout   = 85.0 // CPU 使用率 %
	MemLowPct    = 90.0 // 内存已用 %
	DiskHighPct  = 85.0 // 磁盘或 inode 已用 %
	LoadPerCore  = 2.0  // load1 > 核数 × 2
	DefaultLimit = 20
	MaxLimit     = 200
	DefaultStep  = 60
)

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "metrics.query",
		SubPerm:     "query",
		Description: "按机器、指标与时间窗查主机指标（1 分钟或 5 分钟桶）。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, query)

	module.AddTool(m, module.Tool{
		Name:        "metrics.top",
		SubPerm:     "top",
		Description: "按某个指标给全网机器排序取前 N，并对超过阈值的机器打标记。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, top)

	module.Register(m)
}

// QueryIn 是 metrics.query 的入参。
type QueryIn struct {
	MachineID string `json:"machineId"`
	Metric    string `json:"metric"`
	Dim       string `json:"dim,omitempty"`
	// From / To 是 RFC3339。留空时默认最近 1 小时。
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Step 是 60 或 300，留空默认 60。
	Step int `json:"step,omitempty"`
}

func query(ctx context.Context, c *module.Call, in QueryIn) (module.Page[Point], error) {
	if store == nil {
		return module.Page[Point]{}, errNoStore
	}
	if in.MachineID == "" || in.Metric == "" {
		return module.Page[Point]{}, errors.New("machineId 与 metric 都不能为空")
	}

	to := time.Now()
	if in.To != "" {
		t, err := time.Parse(time.RFC3339, in.To)
		if err != nil {
			return module.Page[Point]{}, fmt.Errorf("to 不是合法 RFC3339: %w", err)
		}
		to = t
	}

	from := to.Add(-time.Hour)
	if in.From != "" {
		t, err := time.Parse(time.RFC3339, in.From)
		if err != nil {
			return module.Page[Point]{}, fmt.Errorf("from 不是合法 RFC3339: %w", err)
		}
		from = t
	}

	step := in.Step
	if step == 0 {
		step = DefaultStep
	}

	pts, err := store.Query(ctx, in.MachineID, in.Metric, in.Dim, from, to, step)
	if err != nil {
		return module.Page[Point]{}, err
	}

	return module.Page[Point]{Items: pts}, nil
}

// TopIn 是 metrics.top 的入参。
type TopIn struct {
	Metric string `json:"metric"`
	Dim    string `json:"dim,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func top(ctx context.Context, c *module.Call, in TopIn) (module.Page[TopItem], error) {
	if store == nil {
		return module.Page[TopItem]{}, errNoStore
	}
	if in.Metric == "" {
		return module.Page[TopItem]{}, errors.New("metric 不能为空")
	}

	limit := in.Limit
	if limit <= 0 {
		limit = DefaultLimit
	}
	if limit > MaxLimit {
		return module.Page[TopItem]{}, fmt.Errorf("limit 上限 %d，收到 %d", MaxLimit, limit)
	}

	pts, err := store.Latest(ctx, in.Metric)
	if err != nil {
		return module.Page[TopItem]{}, err
	}

	// load1 的阈值要看核数，所以单独取一份 cpu.count。
	var cores map[string]float64
	if in.Metric == "load1" {
		cores = map[string]float64{}
		if cs, err := store.Latest(ctx, "cpu.count"); err == nil {
			for _, p := range cs {
				cores[p.MachineID] = p.Value
			}
		}
	}

	items := make([]TopItem, 0, len(pts))
	for _, p := range pts {
		if in.Dim != "" && p.Dim != in.Dim {
			continue
		}
		items = append(items, TopItem{LatestPoint: p, Flags: flagsFor(in.Metric, p.Value, cores[p.MachineID])})
	}

	sort.SliceStable(items, func(i, j int) bool { return items[i].Value > items[j].Value })

	if len(items) > limit {
		items = items[:limit]
	}
	return module.Page[TopItem]{Items: items}, nil
}

// flagsFor 按指标给出阈值标记。没超阈值返回 nil。
func flagsFor(metric string, v, cores float64) []string {
	switch metric {
	case "cpu.usage":
		if v > CPUTimeout {
			return []string{"cpu_high"}
		}
	case "mem.used_pct":
		if v > MemLowPct {
			return []string{"mem_low"}
		}
	case "disk.used_pct":
		if v > DiskHighPct {
			return []string{"disk_high"}
		}
	case "disk.inode_pct":
		if v > DiskHighPct {
			return []string{"inode_high"}
		}
	case "load1":
		if cores > 0 && v > cores*LoadPerCore {
			return []string{"load_high"}
		}
	}
	return nil
}
