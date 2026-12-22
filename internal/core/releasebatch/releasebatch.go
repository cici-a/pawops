// Package releasebatch 是控制台"前端上线/后端上线"的 CP 侧批量编排：
// 批量汇总在线主机的配置清单，以及按相同标识批量上传同一个文件。
package releasebatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"paw/internal/core/berelelease"
	"paw/internal/core/fearchive"
	"paw/internal/core/ferelease"
	"paw/internal/proto"
)

const (
	// SummaryNodeDeadline 是批量汇总读取单台主机配置的超时。
	SummaryNodeDeadline = 10 * time.Second
	// SummaryConcurrency 是批量汇总的并发上限。
	SummaryConcurrency = 8
	// BatchConcurrency 是批量上传与配置解析的并发上限。
	BatchConcurrency = 4
	// BatchMaxItems 是单次批量上传请求的最大条数。
	BatchMaxItems = 20
	// MaxUploadBytes 是批量上传文件大小上限。
	MaxUploadBytes = 256 << 20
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

// HostError 是某台主机读取配置失败的原因。
type HostError struct {
	MachineID string `json:"machineId"`
	HostIP    string `json:"hostIp"`
	Error     string `json:"error"`
}

// SummaryItem 是前端上线/后端目录上线的汇总行。
type SummaryItem struct {
	MachineID string `json:"machineId"`
	HostIP    string `json:"hostIp"`
	proto.FeConfigItem
}

// FileSummaryItem 是后端单文件上线的汇总行。
type FileSummaryItem struct {
	MachineID string `json:"machineId"`
	HostIP    string `json:"hostIp"`
	proto.BeFileConfig
}

// SummaryOut 是前端上线/后端目录上线的汇总结果。
type SummaryOut struct {
	Items  []SummaryItem `json:"items"`
	Errors []HostError   `json:"errors"`
}

// FileSummaryOut 是后端单文件上线的汇总结果。
type FileSummaryOut struct {
	Items  []FileSummaryItem `json:"items"`
	Errors []HostError       `json:"errors"`
}

// BatchItem 是批量上传选中的一条配置。
type BatchItem struct {
	MachineID string `json:"machineId"`
	ID        string `json:"id"`
}

// BatchResult 是批量上传中一条配置的执行结果。
type BatchResult struct {
	MachineID     string `json:"machineId"`
	HostIP        string `json:"hostIp"`
	ID            string `json:"id"`
	Mark          string `json:"mark"`
	Path          string `json:"path"`
	Dir           string `json:"dir,omitempty"`
	FileName      string `json:"fileName,omitempty"`
	OK            bool   `json:"ok"`
	Skipped       bool   `json:"skipped,omitempty"`
	Message       string `json:"message,omitempty"`
	Target        string `json:"target,omitempty"`
	Backup        string `json:"backup,omitempty"`
	BackupCreated bool   `json:"backupCreated,omitempty"`
	Error         string `json:"error,omitempty"`
}

// BatchUploadOut 是批量上传的汇总结果。
type BatchUploadOut struct {
	Action    string        `json:"action"`
	Mark      string        `json:"mark"`
	Total     int           `json:"total"`
	Succeeded int           `json:"succeeded"`
	Failed    int           `json:"failed"`
	Skipped   int           `json:"skipped"`
	Results   []BatchResult `json:"results"`
}

type listFn func(ctx context.Context, n Node, machineID string, deadline time.Duration) ([]proto.FeConfigItem, error)
type fileListFn func(ctx context.Context, n Node, machineID string, deadline time.Duration) ([]proto.BeFileConfig, error)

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

func listFeConfigs(ctx context.Context, n Node, machineID string, deadline time.Duration) ([]proto.FeConfigItem, error) {
	out, err := nodeCall[proto.FeConfigListOut](ctx, n, machineID, "fe.config.list", proto.FeConfigListIn{}, deadline)
	if err != nil {
		return nil, err
	}
	if out.Items == nil {
		return []proto.FeConfigItem{}, nil
	}
	return out.Items, nil
}

func listBeDirConfigs(ctx context.Context, n Node, machineID string, deadline time.Duration) ([]proto.FeConfigItem, error) {
	out, err := nodeCall[proto.FeConfigListOut](ctx, n, machineID, "be.dir.config.list", proto.FeConfigListIn{}, deadline)
	if err != nil {
		return nil, err
	}
	if out.Items == nil {
		return []proto.FeConfigItem{}, nil
	}
	return out.Items, nil
}

func listBeFileConfigs(ctx context.Context, n Node, machineID string, deadline time.Duration) ([]proto.BeFileConfig, error) {
	out, err := nodeCall[proto.BeFileConfigListOut](ctx, n, machineID, "be.file.config.list", proto.BeFileConfigListIn{}, deadline)
	if err != nil {
		return nil, err
	}
	if out.Items == nil {
		return []proto.BeFileConfig{}, nil
	}
	return out.Items, nil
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

func matchFilter(hostIP, machineID, path, mark string, f SummaryFilter) bool {
	ipQ := strings.ToLower(strings.TrimSpace(f.IP))
	pathQ := strings.ToLower(strings.TrimSpace(f.Path))
	markQ := strings.ToLower(strings.TrimSpace(f.Mark))
	if ipQ != "" && !strings.Contains(strings.ToLower(hostIP+" "+machineID), ipQ) {
		return false
	}
	if pathQ != "" && !strings.Contains(strings.ToLower(path), pathQ) {
		return false
	}
	if markQ != "" && !strings.Contains(strings.ToLower(mark), markQ) {
		return false
	}
	return true
}

func SummaryFe(ctx context.Context, n Node, machines []Machine, filter SummaryFilter) SummaryOut {
	return summaryFe(ctx, n, machines, filter, "fe", listFeConfigs)
}

func SummaryBeDir(ctx context.Context, n Node, machines []Machine, filter SummaryFilter) SummaryOut {
	return summaryFe(ctx, n, machines, filter, "be", listBeDirConfigs)
}

func summaryFe(ctx context.Context, n Node, machines []Machine, filter SummaryFilter, capability string, list listFn) SummaryOut {
	out := SummaryOut{Items: []SummaryItem{}, Errors: []HostError{}}
	now := time.Now()
	eligible := make([]Machine, 0, len(machines))
	for _, m := range machines {
		if !hasCapability(m.Capabilities, capability) {
			continue
		}
		if isOffline(m.LastSeenAt, now, DefaultOfflineAfter) {
			out.Errors = append(out.Errors, HostError{MachineID: m.ID, HostIP: hostIP(m), Error: "主机离线或心跳超时"})
			continue
		}
		eligible = append(eligible, m)
	}
	if len(eligible) == 0 {
		return out
	}
	var mu sync.Mutex
	sem := make(chan struct{}, SummaryConcurrency)
	var wg sync.WaitGroup
	for _, m := range eligible {
		m := m
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			items, err := list(ctx, n, m.ID, SummaryNodeDeadline)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Errors = append(out.Errors, HostError{MachineID: m.ID, HostIP: hostIP(m), Error: err.Error()})
				return
			}
			for _, c := range items {
				if matchFilter(hostIP(m), m.ID, c.Path, c.Mark, filter) {
					out.Items = append(out.Items, SummaryItem{MachineID: m.ID, HostIP: hostIP(m), FeConfigItem: c})
				}
			}
		}()
	}
	wg.Wait()
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.HostIP != b.HostIP {
			return a.HostIP < b.HostIP
		}
		if a.Mark != b.Mark {
			return a.Mark < b.Mark
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Dir != b.Dir {
			return a.Dir < b.Dir
		}
		return a.ID < b.ID
	})
	sort.Slice(out.Errors, func(i, j int) bool { return out.Errors[i].MachineID < out.Errors[j].MachineID })
	return out
}

func SummaryBeFile(ctx context.Context, n Node, machines []Machine, filter SummaryFilter) FileSummaryOut {
	out := FileSummaryOut{Items: []FileSummaryItem{}, Errors: []HostError{}}
	now := time.Now()
	eligible := make([]Machine, 0, len(machines))
	for _, m := range machines {
		if !hasCapability(m.Capabilities, "be") {
			continue
		}
		if isOffline(m.LastSeenAt, now, DefaultOfflineAfter) {
			out.Errors = append(out.Errors, HostError{MachineID: m.ID, HostIP: hostIP(m), Error: "主机离线或心跳超时"})
			continue
		}
		eligible = append(eligible, m)
	}
	if len(eligible) == 0 {
		return out
	}
	var mu sync.Mutex
	sem := make(chan struct{}, SummaryConcurrency)
	var wg sync.WaitGroup
	for _, m := range eligible {
		m := m
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			items, err := listBeFileConfigs(ctx, n, m.ID, SummaryNodeDeadline)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Errors = append(out.Errors, HostError{MachineID: m.ID, HostIP: hostIP(m), Error: err.Error()})
				return
			}
			for _, c := range items {
				if matchFilter(hostIP(m), m.ID, c.Path, c.Mark, filter) {
					out.Items = append(out.Items, FileSummaryItem{MachineID: m.ID, HostIP: hostIP(m), BeFileConfig: c})
				}
			}
		}()
	}
	wg.Wait()
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.HostIP != b.HostIP {
			return a.HostIP < b.HostIP
		}
		if a.Mark != b.Mark {
			return a.Mark < b.Mark
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.FileName != b.FileName {
			return a.FileName < b.FileName
		}
		return a.ID < b.ID
	})
	sort.Slice(out.Errors, func(i, j int) bool { return out.Errors[i].MachineID < out.Errors[j].MachineID })
	return out
}

type resolvedItem struct {
	machineID   string
	hostIP      string
	id          string
	mark        string
	path        string
	dir         string
	fileName    string
	stopScript  string
	startScript string
	note        string
}

func normalizeBatchItems(items []BatchItem) ([]BatchItem, error) {
	if len(items) == 0 {
		return nil, errors.New("请选择要操作的配置")
	}
	if len(items) > BatchMaxItems {
		return nil, fmt.Errorf("单次批量最多 %d 条", BatchMaxItems)
	}
	seen := map[string]bool{}
	out := make([]BatchItem, 0, len(items))
	for _, it := range items {
		mid := strings.TrimSpace(it.MachineID)
		id := strings.TrimSpace(it.ID)
		if mid == "" || id == "" {
			return nil, errors.New("machineId 和 id 均不能为空")
		}
		key := mid + "\x00" + id
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, BatchItem{MachineID: mid, ID: id})
	}
	return out, nil
}

func resolveFeItems(ctx context.Context, n Node, items []BatchItem, hostIPs map[string]string, list listFn) ([]resolvedItem, error) {
	// 每台主机只拉一次配置清单。
	byHost := map[string][]string{}
	hostOrder := []string{}
	for _, it := range items {
		if _, ok := byHost[it.MachineID]; !ok {
			hostOrder = append(hostOrder, it.MachineID)
		}
		byHost[it.MachineID] = append(byHost[it.MachineID], it.ID)
	}
	type hostResult struct {
		items []proto.FeConfigItem
		err   error
	}
	results := make(map[string]hostResult, len(hostOrder))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, BatchConcurrency)
	for _, host := range hostOrder {
		host := host
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			cs, err := list(ctx, n, host, releaseNodeDeadline)
			mu.Lock()
			results[host] = hostResult{items: cs, err: err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	byID := map[string]map[string]proto.FeConfigItem{}
	for _, host := range hostOrder {
		r := results[host]
		if r.err != nil {
			return nil, fmt.Errorf("读取主机 %s 配置清单失败: %w", host, r.err)
		}
		byID[host] = map[string]proto.FeConfigItem{}
		for _, c := range r.items {
			byID[host][c.ID] = c
		}
	}
	out := make([]resolvedItem, 0, len(items))
	for _, it := range items {
		c, ok := byID[it.MachineID][it.ID]
		if !ok {
			return nil, fmt.Errorf("配置不存在：%s/%s", it.MachineID, it.ID)
		}
		out = append(out, resolvedItem{
			machineID: it.MachineID, hostIP: hostIPFromMap(hostIPs, it.MachineID), id: c.ID,
			mark: strings.TrimSpace(c.Mark), path: c.Path, dir: c.Dir, note: c.Note,
		})
	}
	return out, nil
}

func resolveBeFileItems(ctx context.Context, n Node, items []BatchItem, hostIPs map[string]string) ([]resolvedItem, error) {
	byHost := map[string][]string{}
	hostOrder := []string{}
	for _, it := range items {
		if _, ok := byHost[it.MachineID]; !ok {
			hostOrder = append(hostOrder, it.MachineID)
		}
		byHost[it.MachineID] = append(byHost[it.MachineID], it.ID)
	}
	type hostResult struct {
		items []proto.BeFileConfig
		err   error
	}
	results := make(map[string]hostResult, len(hostOrder))
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, BatchConcurrency)
	for _, host := range hostOrder {
		host := host
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			cs, err := listBeFileConfigs(ctx, n, host, releaseNodeDeadline)
			mu.Lock()
			results[host] = hostResult{items: cs, err: err}
			mu.Unlock()
		}()
	}
	wg.Wait()
	byID := map[string]map[string]proto.BeFileConfig{}
	for _, host := range hostOrder {
		r := results[host]
		if r.err != nil {
			return nil, fmt.Errorf("读取主机 %s 配置清单失败: %w", host, r.err)
		}
		byID[host] = map[string]proto.BeFileConfig{}
		for _, c := range r.items {
			byID[host][c.ID] = c
		}
	}
	out := make([]resolvedItem, 0, len(items))
	for _, it := range items {
		c, ok := byID[it.MachineID][it.ID]
		if !ok {
			return nil, fmt.Errorf("配置不存在：%s/%s", it.MachineID, it.ID)
		}
		out = append(out, resolvedItem{
			machineID: it.MachineID, hostIP: hostIPFromMap(hostIPs, it.MachineID), id: c.ID,
			mark: strings.TrimSpace(c.Mark), path: c.Path, fileName: c.FileName,
			stopScript: c.StopScript, startScript: c.StartScript, note: c.Note,
		})
	}
	return out, nil
}

func validateSameMark(resolved []resolvedItem) (string, error) {
	first := ""
	seen := []string{}
	seenFold := map[string]bool{}
	for _, r := range resolved {
		if r.mark == "" {
			return "", errors.New("存在未设置标识的配置，禁止批量操作")
		}
		if first == "" {
			first = r.mark
		} else if !strings.EqualFold(first, r.mark) {
			if !seenFold[strings.ToLower(first)] {
				seenFold[strings.ToLower(first)] = true
				seen = append(seen, first)
			}
			if !seenFold[strings.ToLower(r.mark)] {
				seenFold[strings.ToLower(r.mark)] = true
				seen = append(seen, r.mark)
			}
		}
	}
	if len(seen) > 0 {
		return "", fmt.Errorf("勾选的配置标识不一致，禁止批量操作（需完全相同）：%s", strings.Join(seen, "、"))
	}
	return first, nil
}

type uploadMode int

const (
	modeFe uploadMode = iota
	modeBeDir
	modeBeFile
)

func BatchUploadFe(ctx context.Context, n Node, items []BatchItem, hostIPs map[string]string, filePath, zipName string, size int64, sum, operator string) (BatchUploadOut, error) {
	return batchUpload(ctx, n, modeFe, items, hostIPs, filePath, zipName, size, sum, operator)
}

func BatchUploadBeDir(ctx context.Context, n Node, items []BatchItem, hostIPs map[string]string, filePath, zipName string, size int64, sum, operator string) (BatchUploadOut, error) {
	return batchUpload(ctx, n, modeBeDir, items, hostIPs, filePath, zipName, size, sum, operator)
}

func BatchUploadBeFile(ctx context.Context, n Node, items []BatchItem, hostIPs map[string]string, filePath, zipName string, size int64, sum, operator string) (BatchUploadOut, error) {
	return batchUpload(ctx, n, modeBeFile, items, hostIPs, filePath, zipName, size, sum, operator)
}

func batchUpload(ctx context.Context, n Node, mode uploadMode, items []BatchItem, hostIPs map[string]string, filePath, zipName string, size int64, sum, operator string) (BatchUploadOut, error) {
	normalized, err := normalizeBatchItems(items)
	if err != nil {
		return BatchUploadOut{}, err
	}
	if n == nil {
		return BatchUploadOut{}, errors.New("未配置节点通道")
	}
	if size <= 0 {
		return BatchUploadOut{}, errors.New("上传文件为空")
	}
	if size > MaxUploadBytes {
		return BatchUploadOut{}, fmt.Errorf("文件超过上限 %d MiB", MaxUploadBytes>>20)
	}
	var resolved []resolvedItem
	if mode == modeBeFile {
		resolved, err = resolveBeFileItems(ctx, n, normalized, hostIPs)
	} else {
		var list listFn = listFeConfigs
		if mode == modeBeDir {
			list = listBeDirConfigs
		}
		resolved, err = resolveFeItems(ctx, n, normalized, hostIPs, list)
	}
	if err != nil {
		return BatchUploadOut{}, err
	}
	mark, err := validateSameMark(resolved)
	if err != nil {
		return BatchUploadOut{}, err
	}
	// 目录模式先按目标目录名校验 zip 结构；不匹配的项作为单项失败。
	zipErr := map[string]error{}
	if mode == modeFe || mode == modeBeDir {
		for _, r := range resolved {
			if _, ok := zipErr[r.dir]; ok {
				continue
			}
			if _, e := fearchive.InspectZip(filePath, r.dir); e != nil {
				zipErr[r.dir] = e
			} else {
				zipErr[r.dir] = nil
			}
		}
	}
	results := make([]BatchResult, len(resolved))
	sem := make(chan struct{}, BatchConcurrency)
	var wg sync.WaitGroup
	for i := range resolved {
		i := i
		r := resolved[i]
		results[i] = BatchResult{MachineID: r.machineID, HostIP: r.hostIP, ID: r.id, Mark: r.mark, Path: r.path, Dir: r.dir, FileName: r.fileName}
		if e := zipErr[r.dir]; e != nil && (mode == modeFe || mode == modeBeDir) {
			results[i].Error = e.Error()
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			switch mode {
			case modeFe:
				out, err := ferelease.Upload(ctx, n, r.machineID, r.path, r.dir, filePath, zipName, size, sum, operator, r.mark)
				fillFeResult(&results[i], out, err)
			case modeBeDir:
				out, err := berelease.DirUpload(ctx, n, r.machineID, r.path, r.dir, filePath, zipName, size, sum, operator, r.mark)
				fillFeResult(&results[i], out, err)
			case modeBeFile:
				out, err := berelease.FileUpload(ctx, n, r.machineID, proto.BeFileUploadOpenIn{
					Path: r.path, FileName: r.fileName, StopScript: r.stopScript, StartScript: r.startScript,
					Mark: r.mark, ConfigID: r.id,
				}, filePath, size, sum, operator, r.note)
				if err != nil {
					results[i].Error = err.Error()
					return
				}
				results[i].OK = true
				results[i].Target = out.Target
				results[i].Message = out.Message
				results[i].Backup = out.Backup
				results[i].BackupCreated = out.BackupCreated
			}
		}()
	}
	wg.Wait()
	out := BatchUploadOut{Action: "upload", Mark: mark, Total: len(results), Results: results}
	for _, r := range results {
		switch {
		case !r.OK:
			out.Failed++
		case r.Skipped:
			out.Skipped++
		default:
			out.Succeeded++
		}
	}
	return out, nil
}

func fillFeResult(dst *BatchResult, out proto.FeDeployOut, err error) {
	if err != nil {
		dst.Error = err.Error()
		return
	}
	dst.OK = true
	dst.Skipped = out.Skipped
	dst.Message = out.Message
	dst.Target = out.Target
	dst.Backup = out.Backup
	dst.BackupCreated = out.BackupCreated
}

// releaseNodeDeadline 与 ferelease/berelelease 的普通节点调用超时保持一致。
const releaseNodeDeadline = 30 * time.Second
