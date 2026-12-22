package web

// 控制台"上传下载"页的后端。
//
// 只走管理端（Basic Auth）。同一套功能也已按用户要求暴露成 MCP 工具
// （internal/modules/file：file.upload / file.download / file.backups /
// file.restore / file.settings.get），两边共用 internal/core/filexfer 的
// 编排；控制台这里只负责 HTTP 层的鉴权、流式收字节与响应头。
// 节点侧仍走 guard 的读写白名单二次校验。
//
// 上传：浏览器把文件原样 POST 过来，CP 落临时文件、算 sha256，再交给
// filexfer.Upload——先 probe 目标现状，内容相同就直接返回"已存在相同文件，
// 未执行上传"（幂等，一个字节都不往节点传）；否则分片下发（每片 ≤ 1 MiB），
// 节点 commit 时校验 sha256、按"一天一次"规则备份当天副本、原子替换目标、
// 按保留数量裁剪历史副本。
//
// 下载：由 filexfer.Download 先 stat 拿大小，再分片读到内存，读全并核对
// sha256 后才写响应头——中途失败时响应还没开始，能老老实实回错误。
//
// CP 不落库：主机上的 bak_<文件名>_<yyyymmdd> 副本文件本身就是记录来源，
// 历史副本保留数量（keep）存在被管主机 agent.json 的 fileBackupKeep 里，
// CP 每次现读现用，不在 CP 侧另存副本。

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"

	"paw/internal/core/filexfer"
)

const fileMaxBytes = 64 << 20

// requireMachinePath 校验 query 里的 machineId 与 path，失败时已写响应。
func (c *Console) requireMachinePath(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	machineID := strings.TrimSpace(r.URL.Query().Get("machineId"))
	filePath := strings.TrimSpace(r.URL.Query().Get("path"))
	if machineID == "" || filePath == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 与 path 都不能为空")
		return "", "", false
	}
	if err := filexfer.CheckPath(filePath); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return "", "", false
	}
	if _, found, err := c.st.MachineByID(r.Context(), machineID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return "", "", false
	} else if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+machineID)
		return "", "", false
	}
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return "", "", false
	}
	return machineID, filePath, true
}

// ── 设置（历史副本保留数量）────────────────
//
// keep 属于主机配置，存在被管主机 agent.json 的 fileBackupKeep 里。目前 pawd
// 没有写回配置文件的通道，所以这里只有 GET，PUT 明确拒绝而不是假装成功。

type fileSettings struct {
	Keep int `json:"keep"`
}

func (c *Console) handleFileSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		if r.Method == http.MethodPut || r.Method == http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed,
				"历史副本保留数量存在被管主机的 agent.json（fileBackupKeep）里，控制台只读")
			return
		}
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	machineID := strings.TrimSpace(r.URL.Query().Get("machineId"))
	if machineID == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId 不能为空")
		return
	}
	if _, found, err := c.st.MachineByID(r.Context(), machineID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	} else if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+machineID)
		return
	}
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return
	}
	keep, err := filexfer.Keep(r.Context(), c.node, machineID)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, fileSettings{Keep: keep})
}

// ── 历史副本与回退 ─────────────────────────

func (c *Console) handleFileBackups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	machineID, filePath, ok := c.requireMachinePath(w, r)
	if !ok {
		return
	}
	out, err := filexfer.Backups(r.Context(), c.node, machineID, filePath)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (c *Console) handleFileRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in struct {
		MachineID string `json:"machineId"`
		Path      string `json:"path"`
		Backup    string `json:"backup"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if in.MachineID == "" || in.Path == "" || in.Backup == "" {
		writeJSONError(w, http.StatusBadRequest, "machineId、path、backup 都不能为空")
		return
	}
	if err := filexfer.CheckPath(in.Path); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, found, err := c.st.MachineByID(r.Context(), in.MachineID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	} else if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+in.MachineID)
		return
	}
	if c.node == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "未配置节点通道")
		return
	}

	keep, err := filexfer.Keep(r.Context(), c.node, in.MachineID)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	out, err := filexfer.Restore(r.Context(), c.node, in.MachineID, in.Path, in.Backup, keep)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ── 上传 ───────────────────────────────────

// handleFileUpload 接收浏览器上传的文件并下发到目标主机。
//
// 请求体是文件原始字节（不是 multipart），machineId 与 path 在 query 里。
func (c *Console) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	machineID, filePath, ok := c.requireMachinePath(w, r)
	if !ok {
		return
	}
	ctx := r.Context()

	keep, err := filexfer.Keep(ctx, c.node, machineID)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	// 落到 CP 的临时文件并算 sha256，不把整个文件堆在内存里。
	tmp, err := os.CreateTemp("", "paw-console-upload-*")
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
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r.Body, fileMaxBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "读请求体失败: "+err.Error())
		return
	}
	if n > fileMaxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("文件超过上限 %d MiB", fileMaxBytes>>20))
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))

	out, err := filexfer.Upload(ctx, c.node, machineID, filePath, tmp, n, sum, keep)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ── 下载 ───────────────────────────────────

func (c *Console) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	machineID, filePath, ok := c.requireMachinePath(w, r)
	if !ok {
		return
	}

	_, data, err := filexfer.Download(r.Context(), c.node, machineID, filePath, fileMaxBytes)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, filexfer.ErrTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSONError(w, status, err.Error())
		return
	}

	name := path.Base(filePath)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`,
			asciiFallback(name), url.PathEscape(name)))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// asciiFallback 给 Content-Disposition 的老式 filename 参数留一个纯 ASCII 名字：
// 非 ASCII 字符换成下划线，真实文件名由 filename* 带出去。
func asciiFallback(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			b.WriteByte('_')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
