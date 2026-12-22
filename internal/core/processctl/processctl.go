// Package processctl 是控制台"进程管理"的 CP 侧编排。
//
// 配置清单保存在被管主机 agent.json 的 processConfigs，CP 不落库；
// 启动/停止脚本由节点 processop 在目标目录执行。
package processctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"paw/internal/proto"
)

const (
	// NodeDeadline 是普通配置类节点调用等待上限。
	NodeDeadline = 30 * time.Second
	// RunDeadline 覆盖节点侧 60 秒脚本超时。
	RunDeadline = 90 * time.Second

	// SummaryNodeDeadline 是批量汇总读取单台主机配置的超时。
	SummaryNodeDeadline = 10 * time.Second
	// SummaryConcurrency 是批量汇总的并发上限。
	SummaryConcurrency = 8
	// BatchConcurrency 是批量启停与批量解析配置的并发上限。
	BatchConcurrency = 8
	// BatchMaxItems 是单次批量启停请求的最大条数。
	BatchMaxItems = 20
	// DefaultOfflineAfter 是批量汇总判断主机离线的最后心跳阈值。
	DefaultOfflineAfter = 2 * time.Minute
)

// Node 是节点任务通道，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// Machine 是批量汇总需要的机器信息。
type Machine struct {
	ID           string
	HostIP       string
	LastSeenAt   string
	Capabilities []string
}

// SummaryFilter 是批量汇总的服务端过滤条件。
type SummaryFilter struct {
	IP   string
	Path string
	Mark string
}

// SummaryItem 是汇总清单的一行：主机身份 + 主机上的完整配置。
type SummaryItem struct {
	MachineID string `json:"machineId"`
	HostIP    string `json:"hostIp"`
	proto.ProcessConfig
}

// HostError 是某台主机读取配置失败的原因。
type HostError struct {
	MachineID string `json:"machineId"`
	HostIP    string `json:"hostIp"`
	Error     string `json:"error"`
}

// SummaryOut 是批量汇总结果；单机失败不阻断其他主机。
type SummaryOut struct {
	Items  []SummaryItem `json:"items"`
	Errors []HostError   `json:"errors"`
}

// BatchItem 是批量启停选中的一条配置。
type BatchItem struct {
	MachineID string `json:"machineId"`
	ID        string `json:"id"`
}

// BatchResult 是批量启停中一条配置的执行结果。
type BatchResult struct {
	MachineID string `json:"machineId"`
	HostIP    string `json:"hostIp"`
	ID        string `json:"id"`
	Mark      string `json:"mark"`
	Path      string `json:"path"`
	OK        bool   `json:"ok"`
	Output    string `json:"output"`
	Truncated bool   `json:"truncated"`
	Error     string `json:"error,omitempty"`
}

// BatchRunOut 是批量启停的汇总结果。
type BatchRunOut struct {
	Action    string        `json:"action"`
	Total     int           `json:"total"`
	Succeeded int           `json:"succeeded"`
	Failed    int           `json:"failed"`
	Results   []BatchResult `json:"results"`
}

func nodeCall[T any](ctx context.Context, n Node, machineID, kind string, in any, deadline time.Duration) (T, error) {
	var zero T
	if n == nil {
		return zero, errors.New("未配置节点通道")
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return zero, fmt.Errorf("构造请求失败: %w", err)
	}
	raw, err := n.Run(ctx, machineID, kind, payload, deadline)
	if err != nil {
		return zero, err
	}
	if _, pending := raw.(proto.Pending); pending {
		return zero, errors.New("节点未在超时内响应（可能离线）")
	}
	if _, pending := raw.(*proto.Pending); pending {
		return zero, errors.New("节点未在超时内响应（可能离线）")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return zero, errors.New("节点结果无法序列化")
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return zero, errors.New("节点结果格式不对")
	}
	return out, nil
}

func configListWithDeadline(ctx context.Context, n Node, machineID string, deadline time.Duration) (proto.ProcessConfigListOut, error) {
	out, err := nodeCall[proto.ProcessConfigListOut](ctx, n, machineID, "process.config.list", proto.ProcessConfigListIn{}, deadline)
	if err != nil {
		return proto.ProcessConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.ProcessConfig{}
	}
	return out, nil
}

func ConfigList(ctx context.Context, n Node, machineID string) (proto.ProcessConfigListOut, error) {
	return configListWithDeadline(ctx, n, machineID, NodeDeadline)
}

func ConfigPut(ctx context.Context, n Node, machineID string, in proto.ProcessConfigPutIn) (proto.ProcessConfigPutOut, error) {
	return nodeCall[proto.ProcessConfigPutOut](ctx, n, machineID, "process.config.put", in, NodeDeadline)
}

func ConfigDelete(ctx context.Context, n Node, machineID, id string) error {
	_, err := nodeCall[proto.ProcessConfigDeleteOut](ctx, n, machineID, "process.config.delete",
		proto.ProcessConfigDeleteIn{ID: id}, NodeDeadline)
	return err
}

func Start(ctx context.Context, n Node, machineID string, in proto.ProcessRunIn) (proto.ProcessRunOut, error) {
	return nodeCall[proto.ProcessRunOut](ctx, n, machineID, "process.start", in, RunDeadline)
}

func Stop(ctx context.Context, n Node, machineID string, in proto.ProcessRunIn) (proto.ProcessRunOut, error) {
	return nodeCall[proto.ProcessRunOut](ctx, n, machineID, "process.stop", in, RunDeadline)
}

func hostIP(m Machine) string {
	if ip := strings.TrimSpace(m.HostIP); ip != "" {
		return ip
	}
	return m.ID
}

func hostIPFromMap(ips map[string]string, machineID string) string {
	if ip := strings.TrimSpace(ips[machineID]); ip != "" {
		return ip
	}
	return machineID
}

func hasCapability(caps []string, want string) bool {
	for _, c := range caps {
		if c == want {
			return true
		}
	}
	return false
}

func isOffline(lastSeen string, now time.Time, offlineAfter time.Duration) bool {
	if strings.TrimSpace(lastSeen) == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, lastSeen)
	if err != nil {
		return true
	}
	return now.Sub(t) > offlineAfter
}

func matchFilter(m Machine, c proto.ProcessConfig, f SummaryFilter) bool {
	ipQ := strings.ToLower(strings.TrimSpace(f.IP))
	pathQ := strings.ToLower(strings.TrimSpace(f.Path))
	markQ := strings.ToLower(strings.TrimSpace(f.Mark))
	if ipQ != "" && !strings.Contains(strings.ToLower(hostIP(m)+" "+m.ID), ipQ) {
		return false
	}
	if pathQ != "" && !strings.Contains(strings.ToLower(c.Path), pathQ) {
		return false
	}
	if markQ != "" && !strings.Contains(strings.ToLower(c.Mark), markQ) {
		return false
	}
	return true
}

// Summary 实时汇总所有具备 process 能力且在线主机的配置清单，并按过滤条件筛选。
func Summary(ctx context.Context, n Node, machines []Machine, filter SummaryFilter) SummaryOut {
	out := SummaryOut{Items: []SummaryItem{}, Errors: []HostError{}}
	now := time.Now()
	candidates := make([]Machine, 0, len(machines))
	for _, m := range machines {
		if !hasCapability(m.Capabilities, "process") {
			continue
		}
		if isOffline(m.LastSeenAt, now, DefaultOfflineAfter) {
			out.Errors = append(out.Errors, HostError{MachineID: m.ID, HostIP: hostIP(m), Error: "主机离线（最后心跳超时）"})
			continue
		}
		candidates = append(candidates, m)
	}
	if n == nil {
		for _, m := range candidates {
			out.Errors = append(out.Errors, HostError{MachineID: m.ID, HostIP: hostIP(m), Error: "未配置节点通道"})
		}
		sortSummary(&out)
		return out
	}

	type result struct {
		m    Machine
		list proto.ProcessConfigListOut
		err  error
	}
	ch := make(chan result, len(candidates))
	sem := make(chan struct{}, SummaryConcurrency)
	var wg sync.WaitGroup
	for _, m := range candidates {
		wg.Add(1)
		go func(m Machine) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			list, err := configListWithDeadline(ctx, n, m.ID, SummaryNodeDeadline)
			ch <- result{m: m, list: list, err: err}
		}(m)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	for r := range ch {
		if r.err != nil {
			out.Errors = append(out.Errors, HostError{MachineID: r.m.ID, HostIP: hostIP(r.m), Error: r.err.Error()})
			continue
		}
		for _, c := range r.list.Items {
			if !matchFilter(r.m, c, filter) {
				continue
			}
			out.Items = append(out.Items, SummaryItem{MachineID: r.m.ID, HostIP: hostIP(r.m), ProcessConfig: c})
		}
	}
	sortSummary(&out)
	return out
}

func sortSummary(out *SummaryOut) {
	sort.SliceStable(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.HostIP != b.HostIP {
			return a.HostIP < b.HostIP
		}
		if a.MachineID != b.MachineID {
			return a.MachineID < b.MachineID
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.ID < b.ID
	})
	sort.SliceStable(out.Errors, func(i, j int) bool {
		a, b := out.Errors[i], out.Errors[j]
		if a.HostIP != b.HostIP {
			return a.HostIP < b.HostIP
		}
		return a.MachineID < b.MachineID
	})
}

// BatchRun 按选中的 (machineId, id) 实时解析各主机最新配置后批量启动/停止。
// 单条失败写入 results，不中断其他条目。
func BatchRun(ctx context.Context, n Node, action string, items []BatchItem, hostIPs map[string]string) (BatchRunOut, error) {
	if action != "start" && action != "stop" {
		return BatchRunOut{}, errors.New("批量动作只能是 start 或 stop")
	}
	if n == nil {
		return BatchRunOut{}, errors.New("未配置节点通道")
	}
	out := BatchRunOut{Action: action, Total: len(items), Results: make([]BatchResult, len(items))}
	if len(items) == 0 {
		return out, nil
	}

	machineSet := map[string]bool{}
	for _, it := range items {
		machineSet[it.MachineID] = true
	}
	type listResult struct {
		machineID string
		list      proto.ProcessConfigListOut
		err       error
	}
	listCh := make(chan listResult, len(machineSet))
	listSem := make(chan struct{}, BatchConcurrency)
	var listWG sync.WaitGroup
	for machineID := range machineSet {
		listWG.Add(1)
		go func(machineID string) {
			defer listWG.Done()
			listSem <- struct{}{}
			defer func() { <-listSem }()
			list, err := configListWithDeadline(ctx, n, machineID, SummaryNodeDeadline)
			listCh <- listResult{machineID: machineID, list: list, err: err}
		}(machineID)
	}
	go func() {
		listWG.Wait()
		close(listCh)
	}()
	configs := make(map[string]map[string]proto.ProcessConfig, len(machineSet))
	listErrs := map[string]error{}
	for r := range listCh {
		if r.err != nil {
			listErrs[r.machineID] = r.err
			continue
		}
		m := make(map[string]proto.ProcessConfig, len(r.list.Items))
		for _, c := range r.list.Items {
			m[c.ID] = c
		}
		configs[r.machineID] = m
	}

	sem := make(chan struct{}, BatchConcurrency)
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		go func(i int, it BatchItem) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := BatchResult{MachineID: it.MachineID, HostIP: hostIPFromMap(hostIPs, it.MachineID), ID: it.ID}
			if err := listErrs[it.MachineID]; err != nil {
				res.Error = "读配置清单失败: " + err.Error()
				out.Results[i] = res
				return
			}
			cfg, ok := configs[it.MachineID][it.ID]
			if !ok {
				res.Error = "配置不存在"
				out.Results[i] = res
				return
			}
			res.Mark = cfg.Mark
			res.Path = cfg.Path
			in := proto.ProcessRunIn{
				Path: cfg.Path, StartScript: cfg.StartScript, StopScript: cfg.StopScript,
				Note: cfg.Note, Mark: cfg.Mark,
			}
			var (
				runOut proto.ProcessRunOut
				err    error
			)
			if action == "stop" {
				runOut, err = Stop(ctx, n, it.MachineID, in)
			} else {
				runOut, err = Start(ctx, n, it.MachineID, in)
			}
			res.Output = runOut.Output
			res.Truncated = runOut.Truncated
			if err != nil {
				res.Error = err.Error()
				out.Results[i] = res
				return
			}
			res.OK = true
			if runOut.Config.ID == cfg.ID && runOut.Config.Mark != "" {
				res.Mark = runOut.Config.Mark
			}
			out.Results[i] = res
		}(i, it)
	}
	wg.Wait()
	for _, r := range out.Results {
		if r.OK {
			out.Succeeded++
		} else {
			out.Failed++
		}
	}
	return out, nil
}
