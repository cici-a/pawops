package web

// 控制台"进程管理"页的后端：配置清单 CRUD、批量汇总与批量启停。
//
// 配置清单保存在被管主机 agent.json 的 processConfigs，CP 不落库；
// 所有写操作执行前写 started 审计，失败即中止。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"paw/internal/core/processctl"
	"paw/internal/proto"
)

type processRunResp struct {
	MachineID string `json:"machineId"`
	proto.ProcessRunOut
}

func processMarkError(mark string, required bool) string {
	if mark == "" {
		if required {
			return "标识不能为空"
		}
		return ""
	}
	if len([]rune(mark)) > 64 {
		return "标识不能超过 64 字"
	}
	return ""
}

func (c *Console) handleProcessConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok || !c.needNode(w) {
			return
		}
		out, err := processctl.ConfigList(r.Context(), c.node, machineID)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPost, http.MethodPut:
		var in struct {
			MachineID   string `json:"machineId"`
			ID          string `json:"id"`
			Mark        string `json:"mark"`
			Path        string `json:"path"`
			StartScript string `json:"startScript"`
			StopScript  string `json:"stopScript"`
			Note        string `json:"note"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		machineID := strings.TrimSpace(in.MachineID)
		if machineID == "" {
			writeJSONError(w, http.StatusBadRequest, "machineId 不能为空")
			return
		}
		mark := strings.TrimSpace(in.Mark)
		if msg := processMarkError(mark, true); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
		if strings.TrimSpace(in.Path) == "" || strings.TrimSpace(in.StartScript) == "" || strings.TrimSpace(in.StopScript) == "" {
			writeJSONError(w, http.StatusBadRequest, "目录、启动脚本、停止脚本均不能为空")
			return
		}
		if !c.needNode(w) {
			return
		}
		summary := beAuditSummary("process.config.put", machineID, mark, in.Path, in.StartScript, in.StopScript, in.Note)
		if !c.beAuditStart(w, r, "process.config.put", machineID, summary) {
			return
		}
		out, err := processctl.ConfigPut(r.Context(), c.node, machineID, proto.ProcessConfigPutIn{
			ID: in.ID, Mark: mark, Path: in.Path, StartScript: in.StartScript, StopScript: in.StopScript, Note: in.Note,
		})
		c.beAuditDone(r, "process.config.put", machineID, summary, err)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodDelete:
		machineID, ok := queryMachine(w, r)
		if !ok || !c.needNode(w) {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSONError(w, http.StatusBadRequest, "id 不能为空")
			return
		}
		summary := beAuditSummary("process.config.delete", machineID, id)
		if !c.beAuditStart(w, r, "process.config.delete", machineID, summary) {
			return
		}
		err := processctl.ConfigDelete(r.Context(), c.node, machineID, id)
		c.beAuditDone(r, "process.config.delete", machineID, summary, err)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		consoleMethodNotAllowed(w, "GET, POST, DELETE")
	}
}

func (c *Console) handleProcessRun(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in struct {
		MachineID   string `json:"machineId"`
		ID          string `json:"id"`
		Mark        string `json:"mark"`
		Path        string `json:"path"`
		StartScript string `json:"startScript"`
		StopScript  string `json:"stopScript"`
		Note        string `json:"note"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	machineID := strings.TrimSpace(in.MachineID)
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 不能为空")
		return
	}
	mark := strings.TrimSpace(in.Mark)
	// 直接执行必须填标识；从配置清单行发起时带 id，旧配置允许空标识。
	if msg := processMarkError(mark, strings.TrimSpace(in.ID) == ""); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	if strings.TrimSpace(in.Path) == "" || strings.TrimSpace(in.StartScript) == "" || strings.TrimSpace(in.StopScript) == "" {
		writeJSONError(w, http.StatusBadRequest, "目录、启动脚本、停止脚本均不能为空")
		return
	}
	if !c.needNode(w) {
		return
	}
	tool := "process." + action
	summary := beAuditSummary(tool, machineID, mark, in.Path, in.StartScript, in.StopScript, in.Note)
	if !c.beAuditStart(w, r, tool, machineID, summary) {
		return
	}
	req := proto.ProcessRunIn{Path: in.Path, StartScript: in.StartScript, StopScript: in.StopScript, Note: in.Note, Mark: mark}
	var (
		out proto.ProcessRunOut
		err error
	)
	if action == "stop" {
		out, err = processctl.Stop(r.Context(), c.node, machineID, req)
	} else {
		out, err = processctl.Start(r.Context(), c.node, machineID, req)
	}
	c.beAuditDone(r, tool, machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, processRunResp{MachineID: machineID, ProcessRunOut: out})
}

func (c *Console) handleProcessBatchConfigs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !c.needNode(w) {
		return
	}
	rows, err := c.st.ListMachineRows(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	machines := make([]processctl.Machine, 0, len(rows))
	for _, m := range rows {
		machines = append(machines, processctl.Machine{
			ID: m.ID, HostIP: m.HostIP, LastSeenAt: m.LastSeenAt, Capabilities: m.Capabilities,
		})
	}
	q := r.URL.Query()
	out := processctl.Summary(r.Context(), c.node, machines, processctl.SummaryFilter{
		IP: q.Get("ip"), Path: q.Get("path"), Mark: q.Get("mark"),
	})
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleProcessBatchRun(w http.ResponseWriter, r *http.Request, action string) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in struct {
		Items []struct {
			MachineID string `json:"machineId"`
			ID        string `json:"id"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if len(in.Items) == 0 {
		writeJSONError(w, http.StatusBadRequest, "请选择要操作的配置")
		return
	}
	items := make([]processctl.BatchItem, 0, len(in.Items))
	seen := map[string]bool{}
	for _, raw := range in.Items {
		machineID := strings.TrimSpace(raw.MachineID)
		id := strings.TrimSpace(raw.ID)
		if machineID == "" || id == "" {
			writeJSONError(w, http.StatusBadRequest, "machineId 和 id 均不能为空")
			return
		}
		key := machineID + "\x00" + id
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, processctl.BatchItem{MachineID: machineID, ID: id})
	}
	if len(items) > processctl.BatchMaxItems {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("单次批量最多 %d 条", processctl.BatchMaxItems))
		return
	}
	if !c.needNode(w) {
		return
	}
	rows, err := c.st.ListMachineRows(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	hostIPs := map[string]string{}
	for _, m := range rows {
		if ip := strings.TrimSpace(m.HostIP); ip != "" {
			hostIPs[m.ID] = ip
		}
	}
	tool := "process.batch." + action
	parts := []string{tool, fmt.Sprintf("count=%d", len(items))}
	for _, it := range items {
		parts = append(parts, it.MachineID+":"+it.ID)
	}
	summary := beAuditSummary(parts...)
	if !c.beAuditStart(w, r, tool, "", summary) {
		return
	}
	out, err := processctl.BatchRun(r.Context(), c.node, action, items, hostIPs)
	if err != nil {
		c.beAuditDone(r, tool, "", summary, err)
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	code := "ok"
	if out.Failed > 0 {
		if out.Succeeded > 0 {
			code = "partial"
		} else {
			code = "error"
		}
	}
	finalSummary := beAuditSummary(summary, fmt.Sprintf("succeeded=%d failed=%d", out.Succeeded, out.Failed))
	_ = c.auditWrite(r.Context(), tool, "", finalSummary, code)
	writeJSON(w, http.StatusOK, out)
}
