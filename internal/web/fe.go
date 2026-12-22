package web

// 控制台"前端上线"页的后端。
//
// 只走管理端（Basic Auth）。CP 先校验目标与 zip 结构，再经 internal/core/ferelease
// 分片下发到节点；备份、切换、回退都在节点侧完成。保留数量与目标配置清单存在
// 被管主机 agent.json，CP 不落库。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"paw/internal/core/fearchive"
	"paw/internal/core/ferelease"
	"paw/internal/proto"
)

const feMaxBytes = fearchive.MaxZipBytes

func queryMachine(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := strings.TrimSpace(r.URL.Query().Get("machineId"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 不能为空")
		return "", false
	}
	return id, true
}

// handleFeState GET /console/api/fe/state?machineId=&path=&dir=
func (c *Console) handleFeState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	machineID, ok := queryMachine(w, r)
	if !ok {
		return
	}
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return
	}
	parent := r.URL.Query().Get("path")
	dir := r.URL.Query().Get("dir")
	if _, _, err := fearchive.CheckTarget(parent, dir); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := ferelease.State(r.Context(), c.node, machineID, parent, dir)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleFeConfig GET/POST/DELETE /console/api/fe/config
func (c *Console) handleFeConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok {
			return
		}
		if c.node == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
			return
		}
		out, err := ferelease.ConfigList(r.Context(), c.node, machineID)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPost, http.MethodPut:
		var in struct {
			MachineID string `json:"machineId"`
			ID        string `json:"id"`
			Mark      string `json:"mark"`
			Path      string `json:"path"`
			Dir       string `json:"dir"`
			Note      string `json:"note"`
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
		if msg := releaseMarkError(mark, true); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
		if _, _, err := fearchive.CheckTarget(in.Path, in.Dir); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if c.node == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
			return
		}
		out, err := ferelease.ConfigPut(r.Context(), c.node, machineID, in.ID, in.Path, in.Dir, in.Note, mark)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodDelete:
		machineID, ok := queryMachine(w, r)
		if !ok {
			return
		}
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			writeJSONError(w, http.StatusBadRequest, "id 不能为空")
			return
		}
		if c.node == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
			return
		}
		if err := ferelease.ConfigDelete(r.Context(), c.node, machineID, id); err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})

	default:
		consoleMethodNotAllowed(w, "GET, POST, DELETE")
	}
}

// handleFeSettings GET/PUT /console/api/fe/settings
func (c *Console) handleFeSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok {
			return
		}
		if c.node == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
			return
		}
		out, err := ferelease.SettingsGet(r.Context(), c.node, machineID)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)

	case http.MethodPut, http.MethodPost:
		var in struct {
			MachineID string `json:"machineId"`
			Keep      int    `json:"keep"`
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
		if in.Keep < 1 || in.Keep > fearchive.MaxKeep {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("保留数量必须在 1~%d 之间", fearchive.MaxKeep))
			return
		}
		if c.node == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
			return
		}
		out, err := ferelease.SettingsSet(r.Context(), c.node, machineID, in.Keep)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)

	default:
		consoleMethodNotAllowed(w, "GET, PUT")
	}
}

// handleFeUpload POST /console/api/fe/upload?machineId=&path=&dir=&zipName=
func (c *Console) handleFeUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	machineID, ok := queryMachine(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	parent := q.Get("path")
	dir := q.Get("dir")
	zipName := strings.TrimSpace(q.Get("zipName"))
	if zipName == "" {
		zipName = "frontend.zip"
	}
	mark := strings.TrimSpace(q.Get("mark"))
	if msg := releaseMarkError(mark, false); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	cleanParent, cleanDir, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return
	}
	if mark == "" {
		list, lerr := ferelease.ConfigList(r.Context(), c.node, machineID)
		if lerr != nil {
			writeJSONError(w, http.StatusBadGateway, lerr.Error())
			return
		}
		if !feConfigTargetExists(list.Items, cleanParent, cleanDir) {
			writeJSONError(w, http.StatusBadRequest, "新目标上传必须填写标识")
			return
		}
	}
	if r.ContentLength > feMaxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("zip 超过上限 %d MiB", feMaxBytes>>20))
		return
	}

	tmp, err := os.CreateTemp("", "paw-console-fe-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "建临时文件失败")
		return
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, feMaxBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "读请求体失败: "+err.Error())
		return
	}
	if n > feMaxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("zip 超过上限 %d MiB", feMaxBytes>>20))
		return
	}
	if n == 0 {
		writeJSONError(w, http.StatusBadRequest, "zip 文件为空")
		return
	}
	if err := tmp.Sync(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写临时文件失败")
		return
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读临时文件失败")
		return
	}

	// CP 侧先校验 zip 结构，避免把一个不合规的包传给节点。
	plan, err := fearchive.InspectZip(tmpName, dir)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = plan
	sum := hex.EncodeToString(h.Sum(nil))
	summary := beAuditSummary("fe.upload", machineID, cleanParent, cleanDir, zipName, fmt.Sprintf("size=%d", n), "sha256="+sum, "mark="+mark)
	if !c.beAuditStart(w, r, "fe.upload", machineID, summary) {
		return
	}
	out, err := ferelease.Upload(r.Context(), c.node, machineID, parent, dir, tmpName, zipName, n, sum, c.user, mark)
	c.beAuditDone(r, "fe.upload", machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleFeRollback POST /console/api/fe/rollback
func (c *Console) handleFeRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in struct {
		MachineID string `json:"machineId"`
		Path      string `json:"path"`
		Dir       string `json:"dir"`
		Backup    string `json:"backup"`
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
	if _, _, err := fearchive.CheckTarget(in.Path, in.Dir); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Backup == "" {
		writeJSONError(w, http.StatusBadRequest, "backup 不能为空")
		return
	}
	summary := beAuditSummary("fe.rollback", machineID, in.Path, in.Dir, in.Backup)
	if !c.beAuditStart(w, r, "fe.rollback", machineID, summary) {
		return
	}
	out, err := ferelease.Rollback(r.Context(), c.node, machineID, in.Path, in.Dir, in.Backup, c.user)
	c.beAuditDone(r, "fe.rollback", machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func feConfigTargetExists(items []proto.FeConfigItem, parent, dir string) bool {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return false
	}
	real := clean
	if r, rerr := filepath.EvalSymlinks(clean); rerr == nil {
		real = r
	}
	for _, it := range items {
		if it.Dir == name && (it.Path == clean || it.Path == real) {
			return true
		}
	}
	return false
}
