package web

// 主机详情页的 paths.read / writeRoots 编辑。
//
// 这两项是节点 guard 的读写白名单根目录，配得过宽等于把整机文件敞开：根目录
// "/" 与 /bin、/root、/etc 这类系统常规目录一律拒绝，必须写到具体业务目录
// （如 /opt/app/data）。保存后 whitelist_version +1，下一次心跳下发、节点 ack
// 后 appliedVersion 才追上——没追上就是"还没生效"，界面照常显示版本差。

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"paw/internal/core/safepath"
	"paw/internal/core/store"
)

// systemDirs 的判定已收敛到 core/safepath：除了整目录，还会拦截
// /etc/ssh、/etc/shadow、/root/.ssh 等敏感子树，避免白名单护栏被绕过。

// maxWhitelistRoots 是单个列表的条数上限，防止把白名单写成几千行。
const maxWhitelistRoots = 100

// normalizeWhitelistRoots 校验并规范化一组白名单根目录。
//
// 规则：必须是绝对路径、不含 ".." 段、清理后不能是 "/" 或系统常规目录、
// 去重保序。空列表合法（表示清空），但列表里出现空串算错误。
func normalizeWhitelistRoots(field string, in []string) ([]string, error) {
	if len(in) > maxWhitelistRoots {
		return nil, fmt.Errorf("%s 最多 %d 条，收到 %d 条", field, maxWhitelistRoots, len(in))
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("%s 里有空路径", field)
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("%s 的 %q 必须是绝对路径", field, p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				return nil, fmt.Errorf(`%s 的 %q 不能含 ".."`, field, p)
			}
		}
		clean := path.Clean(p)
		if safepath.IsProtectedRoot(clean) {
			return nil, fmt.Errorf("%s 不允许设为 %q：根目录、系统常规目录或敏感路径（/etc、/root/.ssh 等）不能当白名单根，请写到具体业务目录", field, clean)
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out, nil
}

// normalizeExecEntries 校验并规范化 execDirs / execFiles 列表。
// 允许系统二进制（如 /bin/echo、/usr/bin/id），但不允许根目录 "/"、相对路径或 ".."。
func normalizeExecEntries(in []string) ([]string, error) {
	if len(in) > maxWhitelistRoots {
		return nil, fmt.Errorf("execDirs 最多 %d 条，收到 %d 条", maxWhitelistRoots, len(in))
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("execDirs 里有空路径")
		}
		if strings.ContainsRune(p, 0) {
			return nil, fmt.Errorf("execDirs 的 %q 含非法字符", p)
		}
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("execDirs 的 %q 必须是绝对路径", p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == ".." {
				return nil, fmt.Errorf(`execDirs 的 %q 不能含 ".."`, p)
			}
		}
		clean := path.Clean(p)
		if clean == "/" {
			return nil, fmt.Errorf("execDirs 不允许设为 /")
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out, nil
}

// normalizeDenyPatterns 校验并规范化 denyPaths 规则列表。
// 规则可以是绝对路径、通配符（如 *.pem）或纯文件名，不要求绝对路径。
func normalizeDenyPatterns(in []string) ([]string, error) {
	if len(in) > maxWhitelistRoots {
		return nil, fmt.Errorf("denyPaths 最多 %d 条，收到 %d 条", maxWhitelistRoots, len(in))
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("denyPaths 里有空规则")
		}
		if strings.ContainsRune(p, 0) {
			return nil, fmt.Errorf("denyPaths 的 %q 含非法字符", p)
		}
		for _, seg := range strings.Split(strings.ReplaceAll(p, "\\", "/"), "/") {
			if seg == ".." {
				return nil, fmt.Errorf(`denyPaths 的 %q 不能含 ".."`, p)
			}
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// normalizeScriptDir 校验 managedScriptDir。空字符串表示不配置该目录。
func normalizeScriptDir(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("managedScriptDir 含非法字符")
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("managedScriptDir 必须是绝对路径")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf(`managedScriptDir 不能含 ".."`)
		}
	}
	clean := path.Clean(p)
	if safepath.IsProtectedRoot(clean) {
		return "", fmt.Errorf("managedScriptDir 不允许设为 %q：根目录、系统常规目录或敏感路径不能当脚本目录，请写到具体业务目录", clean)
	}
	return clean, nil
}

// handleMachineWhitelist 整表替换一台机器的 paths.read 与 writeRoots。
//
// 请求体 {"read":[...],"write":[...]}，两个字段都必须给（空数组表示清空）。
// 请求体还可以带 exec / deny / scriptDir 修改 execDirs / denyPaths / managedScriptDir；
// 未提供的字段保持原样。
func (c *Console) handleMachineWhitelist(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, "PUT")
		return
	}
	m, found, err := c.st.MachineByID(r.Context(), id)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "读机器失败")
		return
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+id)
		return
	}

	var in struct {
		Read      *[]string `json:"read"`
		Write     *[]string `json:"write"`
		Exec      *[]string `json:"exec"`
		Deny      *[]string `json:"deny"`
		ScriptDir *string   `json:"scriptDir"`
		Version   *int      `json:"version"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if in.Read == nil || in.Write == nil {
		writeJSONError(w, http.StatusBadRequest, "read 与 write 都必须提供（空数组表示清空）")
		return
	}

	read, err := normalizeWhitelistRoots("paths.read", *in.Read)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	write, err := normalizeWhitelistRoots("writeRoots", *in.Write)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var execEntries []string
	if in.Exec != nil {
		execEntries, err = normalizeExecEntries(*in.Exec)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var denyPatterns []string
	if in.Deny != nil {
		denyPatterns, err = normalizeDenyPatterns(*in.Deny)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var scriptDir string
	if in.ScriptDir != nil {
		scriptDir, err = normalizeScriptDir(*in.ScriptDir)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	expected := m.WhitelistVersion
	if in.Version != nil {
		expected = *in.Version
	}
	if expected != m.WhitelistVersion {
		writeJSONError(w, http.StatusConflict, "白名单已被其他人修改，请刷新后重试")
		return
	}
	wl := m.Whitelist
	wl.Read = read
	wl.Write = write
	if in.Exec != nil {
		wl.Exec = execEntries
	}
	if in.Deny != nil {
		wl.Deny = denyPatterns
	}
	if in.ScriptDir != nil {
		wl.ScriptDir = scriptDir
	}
	summary := fmt.Sprintf("read=%v write=%v version=%d", wl.Read, wl.Write, expected)
	if in.Exec != nil || in.Deny != nil || in.ScriptDir != nil {
		summary = fmt.Sprintf("read=%v write=%v exec=%v deny=%v scriptDir=%q version=%d", wl.Read, wl.Write, wl.Exec, wl.Deny, wl.ScriptDir, expected)
	}
	if err := c.auditWrite(r.Context(), "whitelist.set", id, summary, "started"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "写审计失败，未保存")
		return
	}
	updated, ok, err := c.st.SetWhitelistIfVersion(r.Context(), id, wl, expected)
	if err != nil {
		_ = c.auditWrite(r.Context(), "whitelist.set", id, summary, "error")
		if errors.Is(err, store.ErrWhitelistConflict) {
			writeJSONError(w, http.StatusConflict, "白名单已被其他人修改，请刷新后重试")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "保存白名单失败")
		return
	}
	if !ok {
		_ = c.auditWrite(r.Context(), "whitelist.set", id, summary, "error")
		writeJSONError(w, http.StatusNotFound, "机器不存在: "+id)
		return
	}
	if err := c.auditWrite(r.Context(), "whitelist.set", id, summary, "ok"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "保存成功但写审计失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"whitelist":        updated.Whitelist,
		"whitelistVersion": updated.WhitelistVersion,
		"appliedVersion":   updated.AppliedVersion,
	})
}
