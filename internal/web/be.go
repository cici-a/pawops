package web

// 控制台"后端上线"页的后端：目录模式（复用前端上线引擎）与单文件模式。
//
// 只走管理端（Basic Auth）。所有写操作在执行前写 started 审计，失败即中止；
// 节点返回二次启动失败的告警时，以 important 结果码写入事件菜单。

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

	"paw/internal/core/berelelease"
	"paw/internal/core/fearchive"
	"paw/internal/proto"
)

const (
	beFileMaxBytes    = 256 << 20
	beImportantMark   = "【重要告警】"
	beAuditMaxSummary = 1200
)

func beAuditSummary(parts ...string) string {
	s := strings.Join(parts, " ")
	if len(s) > beAuditMaxSummary {
		return s[:beAuditMaxSummary]
	}
	return s
}

func beAuditCode(err error) string {
	if err == nil {
		return "ok"
	}
	msg := err.Error()
	if strings.Contains(msg, beImportantMark) {
		return "important"
	}
	if strings.Contains(msg, "告警") {
		return "warning"
	}
	return "error"
}

func (c *Console) beAuditStart(w http.ResponseWriter, r *http.Request, tool, machineID, summary string) bool {
	if err := c.auditWrite(r.Context(), tool, machineID, summary, "started"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败，操作已中止")
		return false
	}
	return true
}

func (c *Console) beAuditDone(r *http.Request, tool, machineID, summary string, err error) {
	_ = c.auditWrite(r.Context(), tool, machineID, summary, beAuditCode(err))
}

func (c *Console) needNode(w http.ResponseWriter) bool {
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return false
	}
	return true
}

// ── 目录模式 ────────────────────────────────

func (c *Console) handleBeDirState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	machineID, ok := queryMachine(w, r)
	if !ok || !c.needNode(w) {
		return
	}
	parent, dir := r.URL.Query().Get("path"), r.URL.Query().Get("dir")
	if _, _, err := fearchive.CheckTarget(parent, dir); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	out, err := berelease.DirState(r.Context(), c.node, machineID, parent, dir)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleBeDirConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok || !c.needNode(w) {
			return
		}
		out, err := berelease.DirConfigList(r.Context(), c.node, machineID)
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
		if !c.needNode(w) {
			return
		}
		summary := beAuditSummary("be.dir.config.put", machineID, mark, in.Path, in.Dir, in.Note)
		if !c.beAuditStart(w, r, "be.dir.config.put", machineID, summary) {
			return
		}
		out, err := berelease.DirConfigPut(r.Context(), c.node, machineID, in.ID, in.Path, in.Dir, in.Note, mark)
		c.beAuditDone(r, "be.dir.config.put", machineID, summary, err)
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
		summary := beAuditSummary("be.dir.config.delete", machineID, id)
		if !c.beAuditStart(w, r, "be.dir.config.delete", machineID, summary) {
			return
		}
		err := berelease.DirConfigDelete(r.Context(), c.node, machineID, id)
		c.beAuditDone(r, "be.dir.config.delete", machineID, summary, err)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		consoleMethodNotAllowed(w, "GET, POST, DELETE")
	}
}

func (c *Console) handleBeDirSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok || !c.needNode(w) {
			return
		}
		out, err := berelease.DirSettingsGet(r.Context(), c.node, machineID)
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
		if !c.needNode(w) {
			return
		}
		summary := beAuditSummary("be.dir.settings.set", machineID, fmt.Sprintf("keep=%d", in.Keep))
		if !c.beAuditStart(w, r, "be.dir.settings.set", machineID, summary) {
			return
		}
		out, err := berelease.DirSettingsSet(r.Context(), c.node, machineID, in.Keep)
		c.beAuditDone(r, "be.dir.settings.set", machineID, summary, err)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
	default:
		consoleMethodNotAllowed(w, "GET, PUT")
	}
}

func (c *Console) handleBeDirUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	machineID, ok := queryMachine(w, r)
	if !ok || !c.needNode(w) {
		return
	}
	q := r.URL.Query()
	parent, dir := q.Get("path"), q.Get("dir")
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
	if mark == "" {
		list, lerr := berelease.DirConfigList(r.Context(), c.node, machineID)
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
	tmp, err := os.CreateTemp("", "paw-console-be-dir-*")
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
	if _, err := fearchive.InspectZip(tmpName, dir); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	summary := beAuditSummary("be.dir.upload", machineID, cleanParent, cleanDir, zipName, fmt.Sprintf("size=%d", n), "mark="+mark)
	if !c.beAuditStart(w, r, "be.dir.upload", machineID, summary) {
		return
	}
	out, err := berelease.DirUpload(r.Context(), c.node, machineID, parent, dir, tmpName, zipName, n, sum, c.user, mark)
	c.beAuditDone(r, "be.dir.upload", machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleBeDirRollback(w http.ResponseWriter, r *http.Request) {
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
	if !c.needNode(w) {
		return
	}
	summary := beAuditSummary("be.dir.rollback", machineID, in.Path, in.Dir, in.Backup)
	if !c.beAuditStart(w, r, "be.dir.rollback", machineID, summary) {
		return
	}
	out, err := berelease.DirRollback(r.Context(), c.node, machineID, in.Path, in.Dir, in.Backup, c.user)
	c.beAuditDone(r, "be.dir.rollback", machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ── 单文件模式 ──────────────────────────────

func (c *Console) handleBeFileState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	machineID, ok := queryMachine(w, r)
	if !ok || !c.needNode(w) {
		return
	}
	path := r.URL.Query().Get("path")
	fileName := strings.TrimSpace(r.URL.Query().Get("fileName"))
	if path == "" || fileName == "" {
		writeJSONError(w, http.StatusBadRequest, "path 与 fileName 不能为空")
		return
	}
	out, err := berelease.FileState(r.Context(), c.node, machineID, path, fileName)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleBeFileConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok || !c.needNode(w) {
			return
		}
		out, err := berelease.FileConfigList(r.Context(), c.node, machineID)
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
			FileName    string `json:"fileName"`
			StopScript  string `json:"stopScript"`
			StartScript string `json:"startScript"`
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
		if msg := releaseMarkError(mark, true); msg != "" {
			writeJSONError(w, http.StatusBadRequest, msg)
			return
		}
		if strings.TrimSpace(in.Path) == "" || strings.TrimSpace(in.FileName) == "" || strings.TrimSpace(in.StopScript) == "" || strings.TrimSpace(in.StartScript) == "" {
			writeJSONError(w, http.StatusBadRequest, "路径、文件名、停进程脚本、启动进程脚本均不能为空")
			return
		}
		if !c.needNode(w) {
			return
		}
		summary := beAuditSummary("be.file.config.put", machineID, mark, in.Path, in.FileName, in.Note)
		if !c.beAuditStart(w, r, "be.file.config.put", machineID, summary) {
			return
		}
		out, err := berelease.FileConfigPut(r.Context(), c.node, machineID, proto.BeFileConfigPutIn{
			ID: in.ID, Mark: mark, Path: in.Path, FileName: in.FileName,
			StopScript: in.StopScript, StartScript: in.StartScript, Note: in.Note,
		})
		c.beAuditDone(r, "be.file.config.put", machineID, summary, err)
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
		summary := beAuditSummary("be.file.config.delete", machineID, id)
		if !c.beAuditStart(w, r, "be.file.config.delete", machineID, summary) {
			return
		}
		err := berelease.FileConfigDelete(r.Context(), c.node, machineID, id)
		c.beAuditDone(r, "be.file.config.delete", machineID, summary, err)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		consoleMethodNotAllowed(w, "GET, POST, DELETE")
	}
}

func (c *Console) handleBeFileSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		machineID, ok := queryMachine(w, r)
		if !ok || !c.needNode(w) {
			return
		}
		out, err := berelease.FileSettingsGet(r.Context(), c.node, machineID)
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
		if in.Keep < 1 || in.Keep > 50 {
			writeJSONError(w, http.StatusBadRequest, "保留数量必须在 1~50 之间")
			return
		}
		if !c.needNode(w) {
			return
		}
		summary := beAuditSummary("be.file.settings.set", machineID, fmt.Sprintf("keep=%d", in.Keep))
		if !c.beAuditStart(w, r, "be.file.settings.set", machineID, summary) {
			return
		}
		out, err := berelease.FileSettingsSet(r.Context(), c.node, machineID, in.Keep)
		c.beAuditDone(r, "be.file.settings.set", machineID, summary, err)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, out)
	default:
		consoleMethodNotAllowed(w, "GET, PUT")
	}
}

func (c *Console) handleBeFileUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	machineID, ok := queryMachine(w, r)
	if !ok || !c.needNode(w) {
		return
	}
	q := r.URL.Query()
	path := strings.TrimSpace(q.Get("path"))
	fileName := strings.TrimSpace(q.Get("fileName"))
	stopScript := strings.TrimSpace(q.Get("stopScript"))
	startScript := strings.TrimSpace(q.Get("startScript"))
	note := q.Get("note")
	configID := strings.TrimSpace(q.Get("configId"))
	mark := strings.TrimSpace(q.Get("mark"))
	if msg := releaseMarkError(mark, false); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	if path == "" || fileName == "" || stopScript == "" || startScript == "" {
		writeJSONError(w, http.StatusBadRequest, "路径、文件名、停进程脚本、启动进程脚本均不能为空")
		return
	}
	if mark == "" {
		list, lerr := berelease.FileConfigList(r.Context(), c.node, machineID)
		if lerr != nil {
			writeJSONError(w, http.StatusBadGateway, lerr.Error())
			return
		}
		if !beFileConfigExists(list.Items, configID, path, fileName) {
			writeJSONError(w, http.StatusBadRequest, "新目标上传必须填写标识")
			return
		}
	}
	if r.ContentLength > beFileMaxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("文件超过上限 %d MiB", beFileMaxBytes>>20))
		return
	}
	tmp, err := os.CreateTemp("", "paw-console-be-file-*")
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
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, beFileMaxBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "读请求体失败: "+err.Error())
		return
	}
	if n > beFileMaxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("文件超过上限 %d MiB", beFileMaxBytes>>20))
		return
	}
	if n == 0 {
		writeJSONError(w, http.StatusBadRequest, "上传文件为空")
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
	sum := hex.EncodeToString(h.Sum(nil))
	summary := beAuditSummary("be.file.upload", machineID, path, fileName, fmt.Sprintf("size=%d", n), "sha256="+sum, "mark="+mark)
	if !c.beAuditStart(w, r, "be.file.upload", machineID, summary) {
		return
	}
	out, err := berelease.FileUpload(r.Context(), c.node, machineID, proto.BeFileUploadOpenIn{
		Path: path, FileName: fileName, StopScript: stopScript, StartScript: startScript, Mark: mark, ConfigID: configID,
	}, tmpName, n, sum, c.user, note)
	c.beAuditDone(r, "be.file.upload", machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func beFileConfigExists(items []proto.BeFileConfig, configID, path, fileName string) bool {
	clean := filepath.Clean(path)
	for _, it := range items {
		if configID != "" && it.ID == configID {
			return true
		}
		if it.FileName == fileName && (it.Path == path || it.Path == clean || filepath.Clean(it.Path) == clean) {
			return true
		}
	}
	return false
}

func (c *Console) handleBeFileRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in struct {
		MachineID   string `json:"machineId"`
		Path        string `json:"path"`
		FileName    string `json:"fileName"`
		Backup      string `json:"backup"`
		StopScript  string `json:"stopScript"`
		StartScript string `json:"startScript"`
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
	if strings.TrimSpace(in.Path) == "" || strings.TrimSpace(in.FileName) == "" || strings.TrimSpace(in.Backup) == "" {
		writeJSONError(w, http.StatusBadRequest, "路径、文件名、备份名均不能为空")
		return
	}
	if !c.needNode(w) {
		return
	}
	summary := beAuditSummary("be.file.rollback", machineID, in.Path, in.FileName, in.Backup)
	if !c.beAuditStart(w, r, "be.file.rollback", machineID, summary) {
		return
	}
	out, err := berelease.FileRollback(r.Context(), c.node, machineID, proto.BeFileRollbackIn{
		Path: in.Path, FileName: in.FileName, Backup: in.Backup,
		StopScript: in.StopScript, StartScript: in.StartScript, Operator: c.user,
	})
	c.beAuditDone(r, "be.file.rollback", machineID, summary, err)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}
