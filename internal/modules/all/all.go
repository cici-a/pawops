// Package all 把各模块的 init() 串起来，并集中做依赖注入。
//
// 增减模块只改这一个文件：加一行 import，模块就被编译进二进制并注册；
// 删一行，模块就从工具清单里消失。模块的代码与表都保留，不自动清理。
//
// 装配也放在这里而不是 cmd：模块的依赖关系是模块自己的事，cmd 只该知道
// "调一次 Wire"。新加一个需要存储的模块，改这一处就够，cmd 不用动。
package all

import (
	"context"
	"errors"
	"fmt"
	"time"

	"paw/internal/core/approval"
	"paw/internal/core/dbquery"
	"paw/internal/core/dispatch"
	"paw/internal/core/metricstore"
	"paw/internal/core/store"
	"paw/internal/module"
	"paw/internal/modules/be"
	"paw/internal/modules/container"
	"paw/internal/modules/db"
	_ "paw/internal/modules/exec"
	"paw/internal/modules/fe"
	"paw/internal/modules/file"
	"paw/internal/modules/machine"
	"paw/internal/modules/metrics"
	"paw/internal/modules/operation"
	"paw/internal/modules/script"

	// 文件管理（P1）。PlaneAgent 模块，CP 侧只声明，不需要注入。
	_ "paw/internal/modules/fs"
)

// Wire 把 CP 侧依赖注入给需要它的模块。cmd 启动时必须调用一次。
//
// 漏调的症状是某个工具第一次被调用时回"未配置存储"——所有单测都用假实现，
// 抓不到这种装配遗漏，只有真起一次服务才会暴露。
func Wire(st *store.Store) {
	machine.Configure(machineStore{st: st})
	metrics.Configure(metricsStore{st: st})
}

// machineStore 把 store 适配成 machine.Store。
//
// 适配器放在装配层而不是 store：store 不该为了某个模块的展示类型（Record /
// Detail）反过来依赖模块包。
type machineStore struct{ st *store.Store }

func (m machineStore) ListMachines(ctx context.Context) ([]machine.Record, error) {
	rows, err := m.st.ListMachineRows(ctx)
	if err != nil {
		return nil, err
	}

	out := make([]machine.Record, 0, len(rows))
	for _, r := range rows {
		out = append(out, recordOf(r))
	}
	return out, nil
}

func (m machineStore) GetMachine(ctx context.Context, id string) (machine.Detail, error) {
	row, ok, err := m.st.MachineByID(ctx, id)
	if err != nil {
		return machine.Detail{}, err
	}
	if !ok {
		return machine.Detail{}, fmt.Errorf("机器 %s 未注册，先用 machine.list 看有哪些", id)
	}

	return machine.Detail{
		Record:    recordOf(row),
		Whitelist: row.Whitelist,
		// 只在节点确认过的版本不低于当前版本时才算已生效。界面按这个显示，
		// 不能按 whitelist_version 显示——那是"已下发"，不是"已生效"。
		Applied: row.AppliedVersion >= row.WhitelistVersion,
	}, nil
}

// QueryPerms 读机器勾选的查询命令（nil = 从没配置过，默认全勾）。
func (m machineStore) QueryPerms(ctx context.Context, id string) ([]string, error) {
	row, ok, err := m.st.MachineByID(ctx, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("机器 %s 未注册，先用 machine.list 看有哪些", id)
	}
	return row.QueryPerms, nil
}

// SetQueryPerms 整表替换勾选的查询命令。
func (m machineStore) SetQueryPerms(ctx context.Context, id string, cmds []string) (bool, error) {
	return m.st.SetQueryPerms(ctx, id, cmds)
}

// LatestMetric 取某指标每台机（与维度）的最新 1 分钟桶，机队汇总排名用。
func (m machineStore) LatestMetric(ctx context.Context, metric string) ([]metricstore.MachinePoint, error) {
	return metricstore.New(m.st).Latest(ctx, metric)
}

func recordOf(r store.MachineRow) machine.Record {
	return machine.Record{
		MachineID:        r.ID,
		HostIP:           r.HostIP,
		MachineIDSource:  r.IDSource,
		Platform:         r.Platform,
		AgentVersion:     r.AgentVersion,
		Capabilities:     r.Capabilities,
		WhitelistVersion: r.WhitelistVersion,
		AppliedVersion:   r.AppliedVersion,
		EnrolledAt:       r.EnrolledAt,
		LastSeenAt:       r.LastSeenAt,
	}
}

// metricsStore 把 metricstore 适配成 metrics.Store。
//
// 适配器放这里而不是 metricstore：存储层不该为了某个模块的展示类型反过来
// 依赖模块包。
type metricsStore struct{ st *store.Store }

func (m metricsStore) Query(ctx context.Context, machineID, metric, dim string, from, to time.Time, step int) ([]metrics.Point, error) {
	pts, err := metricstore.New(m.st).Query(ctx, machineID, metric, dim, from, to, step)
	if err != nil {
		return nil, err
	}
	out := make([]metrics.Point, 0, len(pts))
	for _, p := range pts {
		out = append(out, metrics.Point{Ts: p.Ts, Min: p.Min, Max: p.Max, Avg: p.Avg, Samples: p.Samples})
	}
	return out, nil
}

func (m metricsStore) Latest(ctx context.Context, metric string) ([]metrics.LatestPoint, error) {
	pts, err := metricstore.New(m.st).Latest(ctx, metric)
	if err != nil {
		return nil, err
	}
	out := make([]metrics.LatestPoint, 0, len(pts))
	for _, p := range pts {
		out = append(out, metrics.LatestPoint{MachineID: p.MachineID, Dim: p.Dim, Ts: p.Ts, Value: p.Value})
	}
	return out, nil
}

// ── 审批与节点调用（运行时依赖，dispatch / transport 建好之后才注入）──

// Node 是节点任务通道（*transport.Server 满足它），用于注入需要下发任务的模块。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// WireRuntime 注入依赖运行时对象的模块。
//
// 与 Wire 分开是因为 operation 要回调 dispatch，script / machine / file / fe 要调
// transport：这些对象在 dispatch.New / transport.New 之后才存在。
func WireRuntime(st *store.Store, ap *approval.Store, d *dispatch.Dispatcher, node Node, dbSvc *dbquery.Service) {
	operation.Configure(operationStore{ap: ap}, operationExec{d: d})
	script.Configure(scriptStore{st: st}, node)
	machine.ConfigureNode(node)
	file.Configure(node)
	fe.Configure(node)
	be.Configure(node)
	container.Configure(st, node)
	db.Configure(dbSvc)
}

type operationStore struct{ ap *approval.Store }

func (o operationStore) Get(ctx context.Context, id string) (operation.Record, bool, error) {
	a, ok, err := o.ap.Get(ctx, id)
	if err != nil || !ok {
		return operation.Record{}, ok, err
	}
	return approvalRecordOf(a), true, nil
}

func (o operationStore) List(ctx context.Context, userID, state string, limit int) ([]operation.Record, error) {
	list, err := o.ap.List(ctx, userID, approval.State(state), limit)
	if err != nil {
		return nil, err
	}
	out := make([]operation.Record, 0, len(list))
	for _, a := range list {
		out = append(out, approvalRecordOf(a))
	}
	return out, nil
}

func (o operationStore) Abandon(ctx context.Context, id string) error { return o.ap.Abandon(ctx, id) }

func approvalRecordOf(a approval.Approval) operation.Record {
	return operation.Record{
		ApprovalID: a.ID,
		TokenID:    a.TokenID,
		UserID:     a.UserID,
		MachineID:  a.MachineID,
		Tool:       a.Tool,
		Args:       a.Args,
		ArgsHash:   a.ArgsHash,
		State:      string(a.State),
		CreatedAt:  a.CreatedAt,
		ExpiresAt:  a.ExpiresAt,
		DecidedAt:  a.DecidedAt,
		DecidedBy:  a.DecidedBy,
		NonceUsed:  a.NonceUsed,
		Result:     a.Result,
		FinishedAt: a.FinishedAt,
	}
}

type operationExec struct{ d *dispatch.Dispatcher }

func (e operationExec) ExecuteApproved(ctx context.Context, id string) (*module.Result, error) {
	p, ok := dispatch.PrincipalFrom(ctx)
	if !ok {
		return nil, errors.New("operation: 上下文里没有调用者，无法执行审批单")
	}
	return e.d.CallApproved(ctx, p, id)
}

// ── script ──────────────────────────────────

type scriptStore struct{ st *store.Store }

func (s scriptStore) ListCronScripts(ctx context.Context, name, host string) ([]script.CronScript, error) {
	rows, err := s.st.ListCronScripts(ctx, name, host)
	if err != nil {
		return nil, err
	}
	out := make([]script.CronScript, 0, len(rows))
	for _, r := range rows {
		out = append(out, script.CronScript{
			MachineID:   r.MachineID,
			HostIP:      r.HostIP,
			Name:        r.Name,
			Description: r.Description,
			ScriptPath:  r.ScriptPath,
			LogPath:     r.LogPath,
			Schedule:    r.Schedule,
			Args:        r.Args,
		})
	}
	return out, nil
}

func (s scriptStore) CronScriptExists(ctx context.Context, machineID, scriptPath string) (bool, error) {
	return s.st.CronScriptExists(ctx, machineID, scriptPath)
}

func (s scriptStore) CronScriptRunAs(ctx context.Context, machineID, scriptPath string) (string, error) {
	return s.st.CronScriptRunAs(ctx, machineID, scriptPath)
}

func (s scriptStore) SetCronScriptMeta(ctx context.Context, machineID, scriptPath, description string) error {
	return s.st.UpsertScriptMeta(ctx, machineID, scriptPath, description)
}
