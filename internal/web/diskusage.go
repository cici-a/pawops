package web

// 控制台磁盘容量分析后端：转发节点上的异步扫描与状态查询。
//
// 扫描本身在节点上执行，CP 只负责鉴权、功能开关与审计；结果不落库，
// 也不暴露成 MCP 工具。

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"paw/internal/proto"
)

// SetFeatures 设置控制台功能开关。未列出的功能视为启用，显式 false 才关闭。
func (c *Console) SetFeatures(features map[string]bool) {
	c.features = features
}

// featureOn 判断控制台功能是否启用。零值 / nil 视为全启用。
func (c *Console) featureOn(name string) bool {
	if c == nil {
		return true
	}
	v, ok := c.features[name]
	if !ok {
		return true
	}
	return v
}

// handleMachineDiskUsage 处理 /api/machines/{id}/disk/usage。
//
// GET 查询扫描状态（需带 jobId），POST 启动一次新扫描；两者都只转发给节点。
func (c *Console) handleMachineDiskUsage(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, "GET, POST")
		return
	}
	if !c.featureOn("diskusage") {
		writeJSONError(w, http.StatusForbidden, "功能未启用")
		return
	}
	if _, found, err := c.st.MachineByID(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	} else if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+id)
		return
	}
	if !c.needNode(w) {
		return
	}

	if r.Method == http.MethodPost {
		c.startDiskUsage(w, r, id)
		return
	}
	c.queryDiskUsage(w, r, id)
}

// startDiskUsage 启动节点扫描。写操作先落 started 审计，失败即中止；
// 所有结果分支都补齐 error/ok 审计。
func (c *Console) startDiskUsage(w http.ResponseWriter, r *http.Request, id string) {
	var in proto.DiskUsageStartIn
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	mountPoint := strings.TrimSpace(in.MountPoint)
	if mountPoint == "" {
		writeJSONError(w, http.StatusBadRequest, "请选择挂载点")
		return
	}
	if !validMountPoint(mountPoint) {
		writeJSONError(w, http.StatusBadRequest, "挂载点必须是绝对路径且不能含 ..")
		return
	}
	mountPoint = path.Clean(mountPoint)

	const tool = "disk.usage.scan"
	summary := beAuditSummary("容量分析", "machine="+id, "mountPoint="+mountPoint)
	if !c.beAuditStart(w, r, tool, id, summary) {
		return
	}
	payload, err := json.Marshal(proto.DiskUsageStartIn{MountPoint: mountPoint})
	if err != nil {
		c.beAuditDone(r, tool, id, summary, err)
		writeJSONError(w, http.StatusInternalServerError, "构造请求失败")
		return
	}

	raw, err := c.node.Run(r.Context(), id, "diskusage.scan.start", payload, 3*time.Second)
	if err != nil {
		c.beAuditDone(r, tool, id, summary, err)
		if strings.Contains(err.Error(), proto.DiskUsageBusyMsg) {
			writeJSONError(w, http.StatusConflict, "已有容量分析任务进行中，请等待当前扫描完成")
			return
		}
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, pending := raw.(proto.Pending); pending {
		c.beAuditDone(r, tool, id, summary, errors.New("节点未在超时内响应（离线？）"))
		writeJSONError(w, http.StatusGatewayTimeout, "节点未在超时内响应（离线？）")
		return
	}

	var out proto.DiskUsageStartOut
	b, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		c.beAuditDone(r, tool, id, summary, errors.New("节点结果格式不对"))
		writeJSONError(w, http.StatusBadGateway, "节点结果格式不对")
		return
	}
	c.beAuditDone(r, tool, id, summary, nil)
	writeJSON(w, http.StatusOK, out)
}

// validMountPoint 校验挂载点必须是绝对路径且不含 ".." 段。
func validMountPoint(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// queryDiskUsage 查询扫描状态。只读，不写审计；state 为 unknown/failed
// 时也原样 200 返回，由前端展示错误。
func (c *Console) queryDiskUsage(w http.ResponseWriter, r *http.Request, id string) {
	jobID := strings.TrimSpace(r.URL.Query().Get("jobId"))
	if jobID == "" {
		writeJSONError(w, http.StatusBadRequest, "缺 jobId")
		return
	}
	payload, err := json.Marshal(proto.DiskUsageStatusIn{JobID: jobID})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "构造请求失败")
		return
	}
	raw, err := c.node.Run(r.Context(), id, "diskusage.scan.status", payload, 3*time.Second)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, pending := raw.(proto.Pending); pending {
		writeJSONError(w, http.StatusGatewayTimeout, "节点未在超时内响应（离线？）")
		return
	}

	var out proto.DiskUsageStatusOut
	b, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "节点结果格式不对")
		return
	}
	writeJSON(w, http.StatusOK, out)
}
