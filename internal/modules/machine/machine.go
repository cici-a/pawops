// Package machine 提供机队查询：list 与 describe、机队汇总监控
// （fleet_summary），以及主机详情页上的磁盘（df）与默认权限（查询命令权限）
// 读写。
//
// 这些工具都是 PlaneLocal：list / describe / query_perms / fleet_summary 的
// CPU/内存读 CP 自己的库，disk 与 fleet_summary 的磁盘经节点通道向 agent 要
// 一份 fs.df。
//
// machine.enroll 不在这里：签发一次性凭据能让一台陌生机器加入纳管，等于扩大
// 系统边界，与 token.create 同类。它只走管理端（AGENT.md 硬规则 3）。
//
// machine.query_perms.set 是那条硬规则的一个例外：按用户明确指示把主机详情页
// 的"编辑默认权限"暴露成 MCP 工具。它非只读、恒需人工审批。
package machine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"paw/internal/core/fleet"
	"paw/internal/core/metricstore"
	"paw/internal/core/querycmd"
	"paw/internal/module"
	"paw/internal/proto"
)

// Name 同时是工具名前缀与 capability 名。
const Name = "machine"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"list", "describe", "disk", "fleet_summary", "query_perms", "query_perms_set"}

// Record 是机器在 MCP 与界面上的公开视图。**不含 secret**。
type Record struct {
	MachineID        string   `json:"machineId"`
	HostIP           string   `json:"hostIp,omitempty"`
	MachineIDSource  string   `json:"machineIdSource"` // declared（下载时指定）/ self（agent 自报）
	Platform         string   `json:"platform"`
	AgentVersion     string   `json:"agentVersion"`
	Capabilities     []string `json:"capabilities"`
	WhitelistVersion int      `json:"whitelistVersion"`
	AppliedVersion   int      `json:"appliedVersion"`
	EnrolledAt       string   `json:"enrolledAt"`
	LastSeenAt       string   `json:"lastSeenAt,omitempty"`
}

// Detail 在 Record 之上带白名单全文。
type Detail struct {
	Record
	Whitelist module.Whitelist `json:"whitelist"`
	// Applied 为 false 表示节点还没确认最新白名单。界面上不能显示"已生效"。
	Applied bool `json:"applied"`
}

// Store 是机器数据的读取接口，由 cmd 在启动时注入。
//
// 模块在 init() 里注册，那时候拿不到依赖，所以用 Configure 注入而不是构造参数。
type Store interface {
	ListMachines(ctx context.Context) ([]Record, error)
	GetMachine(ctx context.Context, machineID string) (Detail, error)
	// QueryPerms 返回机器勾选的查询命令；nil 表示从没配置过（默认全勾）。
	QueryPerms(ctx context.Context, machineID string) ([]string, error)
	// SetQueryPerms 整表替换勾选结果，返回机器是否存在。
	SetQueryPerms(ctx context.Context, machineID string, cmds []string) (bool, error)
	// LatestMetric 取某指标每台机（与维度）的最新 1 分钟桶，机队汇总排名用。
	LatestMetric(ctx context.Context, metric string) ([]metricstore.MachinePoint, error)
}

// Node 是节点调用接口，由 transport 实现。只有 disk 用它。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

var fleetDiskCache = fleet.NewDiskCache(10 * time.Second)

var (
	store Store
	node  Node
)

// Configure 注入存储实现。cmd 启动时必须调用，否则工具都会报错。
func Configure(s Store) {
	store = s
	fleetDiskCache = fleet.NewDiskCache(10 * time.Second)
}

// ConfigureNode 注入节点通道。WireRuntime 阶段调用（那时 tasks 才建好）。
func ConfigureNode(n Node) {
	node = n
	fleetDiskCache = fleet.NewDiskCache(10 * time.Second)
}

var errNoStore = errors.New("machine 模块未配置存储：cmd 启动时忘了调用 machine.Configure")

var errNoNode = errors.New("machine 模块未配置节点通道：cmd 启动时忘了调用 machine.ConfigureNode")

const diskDeadline = 3 * time.Second

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "machine.list",
		SubPerm:     "list",
		Description: "列出全部纳管机器。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, list)

	module.AddTool(m, module.Tool{
		Name:        "machine.describe",
		SubPerm:     "describe",
		Description: "查看一台机器的白名单、能力与白名单生效状态。只读。调 fs.* 之前先用它确认这台机允许读哪些路径。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, describe)

	module.AddTool(m, module.Tool{
		Name:        "machine.disk",
		SubPerm:     "disk",
		Description: "查看一台机器的磁盘使用情况（df 实时结果）：文件系统、类型、容量、已用、可用、使用率、挂载点。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, disk)

	module.AddTool(m, module.Tool{
		Name:        "machine.fleet_summary",
		SubPerm:     "fleet_summary",
		Description: "机队汇总监控：按 CPU、内存、磁盘三个维度列出全部主机的使用率排名（默认从高到低），每行含排名、主机 IP、使用量；磁盘取实时 df 中使用率最高的挂载点。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, fleetSummary)

	module.AddTool(m, module.Tool{
		Name:        "machine.query_perms.get",
		SubPerm:     "query_perms",
		Description: "查看一台机器的默认权限（查询命令权限）勾选状态：分组列出每条查询命令是否允许。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, queryPermsGet)

	module.AddTool(m, module.Tool{
		Name:        "machine.query_perms.set",
		SubPerm:     "query_perms_set",
		Description: "整表替换一台机器的默认权限（查询命令权限）：传完整允许的查询命令列表（如 [\"df\",\"ps\"]），空数组表示全部不勾。会改变 exec.run 允许的查询命令，需人工审批。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
	}, queryPermsSet)

	module.Register(m)
}

type ListInput struct{}

type DescribeInput struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
}

type DiskInput struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
}

type FleetSummaryInput struct{}

type QueryPermsGetInput struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
}

type QueryPermsSetInput struct {
	MachineID string   `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Allowed   []string `json:"allowed" jsonschema:"完整允许的查询命令列表，空数组表示全部不勾"`
}

// DiskRow 是 df 的一行，字段与 agent/diskop 的 JSON 对齐。
type DiskRow struct {
	Filesystem string `json:"filesystem"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Used       int64  `json:"used"`
	Avail      int64  `json:"avail"`
	UsePct     int    `json:"usePct"`
	MountPoint string `json:"mountPoint"`
}

// DiskOut 是 machine.disk 的结果。
type DiskOut struct {
	MachineID   string    `json:"machineId"`
	Rows        []DiskRow `json:"rows"`
	CollectedAt string    `json:"collectedAt"`
}

// QueryPermEntry 是一条可勾选的查询命令及其当前状态。
type QueryPermEntry struct {
	Cmd     string `json:"cmd"`
	Label   string `json:"label"`
	Checked bool   `json:"checked"`
}

// QueryPermGroup 是一类查询命令。
type QueryPermGroup struct {
	Name    string           `json:"name"`
	Entries []QueryPermEntry `json:"entries"`
}

// QueryPermsOut 是默认权限的完整状态。
type QueryPermsOut struct {
	MachineID string           `json:"machineId"`
	Groups    []QueryPermGroup `json:"groups"`
	Allowed   int              `json:"allowed"`
	Total     int              `json:"total"`
}

func list(ctx context.Context, c *module.Call, in ListInput) (module.Page[Record], error) {
	if store == nil {
		return module.Page[Record]{}, errNoStore
	}

	recs, err := store.ListMachines(ctx)
	if err != nil {
		return module.Page[Record]{}, err
	}
	if recs == nil {
		// 返回空数组而不是 null：前端与模型都少一个分支要处理。
		recs = []Record{}
	}

	return module.Page[Record]{Items: recs}, nil
}

func describe(ctx context.Context, c *module.Call, in DescribeInput) (Detail, error) {
	if store == nil {
		return Detail{}, errNoStore
	}

	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return Detail{}, errors.New("machineId 不能为空")
	}

	return store.GetMachine(ctx, id)
}

// disk 实时向节点要一份 df。节点离线或超时返回错误，不返回空列表假装正常。
func disk(ctx context.Context, c *module.Call, in DiskInput) (DiskOut, error) {
	if store == nil {
		return DiskOut{}, errNoStore
	}
	if node == nil {
		return DiskOut{}, errNoNode
	}

	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return DiskOut{}, errors.New("machineId 不能为空")
	}
	if _, err := store.GetMachine(ctx, id); err != nil {
		return DiskOut{}, err
	}

	raw, err := node.Run(ctx, id, "fs.df", []byte(`{}`), diskDeadline)
	if err != nil {
		return DiskOut{}, err
	}
	if p, ok := raw.(proto.Pending); ok {
		return DiskOut{}, fmt.Errorf("节点任务超时（pending %s）：%s", p.TaskID, p.State)
	}

	b, err := json.Marshal(raw)
	if err != nil {
		return DiskOut{}, fmt.Errorf("节点结果序列化失败: %w", err)
	}
	var out struct {
		Rows []DiskRow `json:"rows"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return DiskOut{}, fmt.Errorf("节点结果解码失败: %w", err)
	}
	if out.Rows == nil {
		out.Rows = []DiskRow{}
	}

	return DiskOut{
		MachineID:   id,
		Rows:        out.Rows,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// fleetSummary 是机队汇总监控：CPU / 内存 / 磁盘三个维度的使用率排名。
// 与控制台机队页共用 internal/core/fleet 的编排，磁盘取实时 df。
func fleetSummary(ctx context.Context, c *module.Call, in FleetSummaryInput) (fleet.Summary, error) {
	if store == nil {
		return fleet.Summary{}, errNoStore
	}
	if node == nil {
		return fleet.Summary{}, errNoNode
	}

	recs, err := store.ListMachines(ctx)
	if err != nil {
		return fleet.Summary{}, err
	}
	machines := make([]fleet.Machine, 0, len(recs))
	for _, r := range recs {
		machines = append(machines, fleet.Machine{ID: r.MachineID, HostIP: r.HostIP, LastSeenAt: r.LastSeenAt})
	}
	return fleet.Build(ctx, machines, fleet.Options{
		Node:         node,
		Latest:       store.LatestMetric,
		DiskDeadline: diskDeadline,
		Cache:        fleetDiskCache,
	})
}

func queryPermsGet(ctx context.Context, c *module.Call, in QueryPermsGetInput) (QueryPermsOut, error) {
	if store == nil {
		return QueryPermsOut{}, errNoStore
	}

	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return QueryPermsOut{}, errors.New("machineId 不能为空")
	}
	if _, err := store.GetMachine(ctx, id); err != nil {
		return QueryPermsOut{}, err
	}

	stored, err := store.QueryPerms(ctx, id)
	if err != nil {
		return QueryPermsOut{}, err
	}
	return queryPermsOf(id, stored), nil
}

func queryPermsSet(ctx context.Context, c *module.Call, in QueryPermsSetInput) (QueryPermsOut, error) {
	if store == nil {
		return QueryPermsOut{}, errNoStore
	}

	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return QueryPermsOut{}, errors.New("machineId 不能为空")
	}
	if in.Allowed == nil {
		return QueryPermsOut{}, errors.New("allowed 必须是数组（可以是空数组），不能省略")
	}
	cmds, err := querycmd.Normalize(in.Allowed)
	if err != nil {
		return QueryPermsOut{}, err
	}

	found, err := store.SetQueryPerms(ctx, id, cmds)
	if err != nil {
		return QueryPermsOut{}, err
	}
	if !found {
		return QueryPermsOut{}, fmt.Errorf("机器 %s 未注册，先用 machine.list 看有哪些", id)
	}
	return queryPermsOf(id, cmds), nil
}

// queryPermsOf 把存储值（nil = 默认全勾）展开成分组状态。
func queryPermsOf(machineID string, stored []string) QueryPermsOut {
	effective := querycmd.Effective(stored)
	on := make(map[string]bool, len(effective))
	for _, c := range effective {
		on[c] = true
	}
	out := QueryPermsOut{
		MachineID: machineID,
		Groups:    make([]QueryPermGroup, 0, len(querycmd.Catalog)),
		Total:     querycmd.Total(),
	}
	for _, g := range querycmd.Catalog {
		pg := QueryPermGroup{Name: g.Name, Entries: make([]QueryPermEntry, 0, len(g.Entries))}
		for _, e := range g.Entries {
			checked := on[e.Cmd]
			if checked {
				out.Allowed++
			}
			pg.Entries = append(pg.Entries, QueryPermEntry{Cmd: e.Cmd, Label: e.Label, Checked: checked})
		}
		out.Groups = append(out.Groups, pg)
	}
	return out
}
