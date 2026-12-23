package web

// 控制台进程解析接口：把 procscan.snapshot 转发给节点并原样返回结果。
//
// 只读，不写审计、不落库；功能开关与机器归属校验在 CP 侧完成。

import (
	"encoding/json"
	"net/http"
	"time"

	"paw/internal/proto"
)

// handleMachineProcScan 处理 /api/machines/{id}/processes。
func (c *Console) handleMachineProcScan(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !c.featureOn("procscan") {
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

	raw, err := c.node.Run(r.Context(), id, "procscan.snapshot", []byte("{}"), 5*time.Second)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if _, pending := raw.(proto.Pending); pending {
		writeJSONError(w, http.StatusGatewayTimeout, "节点未在超时内响应（离线？）")
		return
	}

	var out proto.ProcScanSnapshot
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
