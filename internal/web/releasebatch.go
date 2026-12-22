package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"paw/internal/core/releasebatch"
)

func releaseMarkError(mark string, required bool) string {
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

func (c *Console) releaseMachines(r *http.Request) ([]releasebatch.Machine, map[string]string, error) {
	rows, err := c.st.ListMachineRows(r.Context())
	if err != nil {
		return nil, nil, err
	}
	machines := make([]releasebatch.Machine, 0, len(rows))
	hostIPs := map[string]string{}
	for _, m := range rows {
		machines = append(machines, releasebatch.Machine{
			ID: m.ID, HostIP: m.HostIP, LastSeenAt: m.LastSeenAt, Capabilities: m.Capabilities,
		})
		if ip := strings.TrimSpace(m.HostIP); ip != "" {
			hostIPs[m.ID] = ip
		}
	}
	return machines, hostIPs, nil
}

func (c *Console) handleFeBatchConfigs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !c.needNode(w) {
		return
	}
	machines, _, err := c.releaseMachines(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	q := r.URL.Query()
	out := releasebatch.SummaryFe(r.Context(), c.node, machines, releasebatch.SummaryFilter{
		IP: q.Get("ip"), Path: q.Get("path"), Mark: q.Get("mark"),
	})
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleBeDirBatchConfigs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !c.needNode(w) {
		return
	}
	machines, _, err := c.releaseMachines(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	q := r.URL.Query()
	out := releasebatch.SummaryBeDir(r.Context(), c.node, machines, releasebatch.SummaryFilter{
		IP: q.Get("ip"), Path: q.Get("path"), Mark: q.Get("mark"),
	})
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleBeFileBatchConfigs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !c.needNode(w) {
		return
	}
	machines, _, err := c.releaseMachines(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	q := r.URL.Query()
	out := releasebatch.SummaryBeFile(r.Context(), c.node, machines, releasebatch.SummaryFilter{
		IP: q.Get("ip"), Path: q.Get("path"), Mark: q.Get("mark"),
	})
	writeJSON(w, http.StatusOK, out)
}

type batchUploadFile struct {
	items   []releasebatch.BatchItem
	tmpPath string
	zipName string
	size    int64
	sum     string
}

func parseReleaseBatchUpload(r *http.Request) (batchUploadFile, int, string) {
	var out batchUploadFile
	q := r.URL.Query()
	itemsRaw := strings.TrimSpace(q.Get("items"))
	if itemsRaw == "" {
		return out, http.StatusBadRequest, "请选择要操作的配置"
	}
	if len(itemsRaw) > 64<<10 {
		return out, http.StatusBadRequest, "items 过长"
	}
	if err := json.Unmarshal([]byte(itemsRaw), &out.items); err != nil {
		return out, http.StatusBadRequest, "items 不是合法 JSON"
	}
	if fn := strings.TrimSpace(q.Get("zipName")); fn != "" {
		out.zipName = fn
	}
	if out.zipName == "" {
		out.zipName = "frontend.zip"
	}
	if r.ContentLength > releasebatch.MaxUploadBytes {
		return out, http.StatusRequestEntityTooLarge, fmt.Sprintf("文件超过上限 %d MiB", releasebatch.MaxUploadBytes>>20)
	}
	tmp, err := os.CreateTemp("", "paw-console-batch-*")
	if err != nil {
		return out, http.StatusInternalServerError, "建临时文件失败"
	}
	tmpName := tmp.Name()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, releasebatch.MaxUploadBytes+1))
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return out, http.StatusBadRequest, "读上传文件失败: " + err.Error()
	}
	if n > releasebatch.MaxUploadBytes {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return out, http.StatusRequestEntityTooLarge, fmt.Sprintf("文件超过上限 %d MiB", releasebatch.MaxUploadBytes>>20)
	}
	if n == 0 {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return out, http.StatusBadRequest, "上传文件为空"
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return out, http.StatusInternalServerError, "写临时文件失败"
	}
	_ = tmp.Close()
	out.tmpPath = tmpName
	out.size = n
	out.sum = hex.EncodeToString(h.Sum(nil))
	return out, 0, ""
}

func batchAuditCode(out releasebatch.BatchUploadOut, err error) string {
	if err != nil {
		return "error"
	}
	if out.Failed > 0 {
		if out.Succeeded+out.Skipped > 0 {
			return "partial"
		}
		return "error"
	}
	return "ok"
}

func batchCoreErrorStatus(err error) int {
	if strings.Contains(err.Error(), "读取主机") {
		return http.StatusBadGateway
	}
	return http.StatusBadRequest
}

func (c *Console) handleReleaseBatchUpload(w http.ResponseWriter, r *http.Request, tool string, mode string) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !c.needNode(w) {
		return
	}
	up, status, msg := parseReleaseBatchUpload(r)
	if msg != "" {
		writeJSONError(w, status, msg)
		return
	}
	defer os.Remove(up.tmpPath)
	items := make([]releasebatch.BatchItem, 0, len(up.items))
	for _, it := range up.items {
		items = append(items, releasebatch.BatchItem{MachineID: it.MachineID, ID: it.ID})
	}
	_, hostIPs, err := c.releaseMachines(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "列机器失败")
		return
	}
	parts := []string{tool, fmt.Sprintf("count=%d", len(items)), up.zipName, fmt.Sprintf("size=%d", up.size), "sha256=" + up.sum}
	for _, it := range items {
		parts = append(parts, strings.TrimSpace(it.MachineID)+":"+strings.TrimSpace(it.ID))
	}
	summary := beAuditSummary(parts...)
	if !c.beAuditStart(w, r, tool, "", summary) {
		return
	}
	var out releasebatch.BatchUploadOut
	switch mode {
	case "fe":
		out, err = releasebatch.BatchUploadFe(r.Context(), c.node, items, hostIPs, up.tmpPath, up.zipName, up.size, up.sum, c.user)
	case "be-dir":
		out, err = releasebatch.BatchUploadBeDir(r.Context(), c.node, items, hostIPs, up.tmpPath, up.zipName, up.size, up.sum, c.user)
	case "be-file":
		out, err = releasebatch.BatchUploadBeFile(r.Context(), c.node, items, hostIPs, up.tmpPath, up.zipName, up.size, up.sum, c.user)
	default:
		err = errors.New("未知批量类型")
	}
	finalSummary := summary
	if err == nil {
		finalSummary = beAuditSummary(summary, fmt.Sprintf("mark=%s succeeded=%d skipped=%d failed=%d", out.Mark, out.Succeeded, out.Skipped, out.Failed))
	}
	_ = c.auditWrite(r.Context(), tool, "", finalSummary, batchAuditCode(out, err))
	if err != nil {
		writeJSONError(w, batchCoreErrorStatus(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleFeBatchUpload(w http.ResponseWriter, r *http.Request) {
	c.handleReleaseBatchUpload(w, r, "fe.batch.upload", "fe")
}

func (c *Console) handleBeDirBatchUpload(w http.ResponseWriter, r *http.Request) {
	c.handleReleaseBatchUpload(w, r, "be.dir.batch.upload", "be-dir")
}

func (c *Console) handleBeFileBatchUpload(w http.ResponseWriter, r *http.Request) {
	c.handleReleaseBatchUpload(w, r, "be.file.batch.upload", "be-file")
}
