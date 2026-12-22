package web

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// 事件/审批的参数摘要与复制文本。
//
// 审计里保存的 ParamsSummary 是原始入参脱敏后的 JSON，适合排障但不适合
// 直接给人或 agent 阅读。这里把「工具名 + 入参」翻译成统一的语义结构：
// action（做了什么）、target（操作对象）、params（脱敏后的关键参数），
// 再生成表格用的 summaryText 和复制给 agent 的 copyText（合法 JSON）。
//
// 脱敏必须在这里统一做：审批列表里的 args 目前是 MCP 原始入参，包含
// base64 文件内容和可能的口令字段，不能直接返回给页面或复制出去。

type callDigest struct {
	Action      string
	Target      string
	Params      map[string]any
	SummaryText string
}

type copyMachine struct {
	ID string `json:"id,omitempty"`
	IP string `json:"ip,omitempty"`
}

type copyPayload struct {
	Time        string         `json:"time,omitempty"`
	TimeUtc     string         `json:"timeUtc,omitempty"`
	Actor       string         `json:"actor,omitempty"`
	Action      string         `json:"action"`
	Tool        string         `json:"tool"`
	RelatedTool string         `json:"relatedTool,omitempty"`
	Machine     copyMachine    `json:"machine"`
	Target      string         `json:"target,omitempty"`
	Params      map[string]any `json:"params,omitempty"`
	Result      string         `json:"result,omitempty"`
	ResultCode  string         `json:"resultCode,omitempty"`
	ApprovalID  string         `json:"approvalId,omitempty"`
	DurationMs  *int64         `json:"durationMs,omitempty"`
	State       string         `json:"state,omitempty"`
	DecidedBy   string         `json:"decidedBy,omitempty"`
	DecidedAt   string         `json:"decidedAt,omitempty"`
	ExpiresAt   string         `json:"expiresAt,omitempty"`
}

var toolActions = map[string]string{
	"machine.list":            "查询主机列表",
	"machine.describe":        "查询主机详情",
	"machine.disk":            "查询主机磁盘",
	"machine.fleet_summary":   "查询机队资源汇总",
	"machine.query_perms.get": "查询默认查询权限",
	"machine.query_perms.set": "修改默认查询权限",
	"fs.list":                 "列目录",
	"fs.stat":                 "查看文件信息",
	"fs.read":                 "读取文件",
	"fs.range":                "读取文件片段",
	"fs.tail":                 "读取文件尾部",
	"fs.grep":                 "搜索文件内容",
	"metrics.query":           "查询监控指标",
	"metrics.top":             "查询指标排行",
	"exec.run":                "执行命令",
	"script.cron.list":        "查询脚本页",
	"script.cron.set_meta":    "修改脚本描述",
	"script.cron.run":         "重跑脚本",
	"file.settings.get":       "查询上传下载设置",
	"file.backups":            "查询文件备份",
	"file.download":           "下载文件",
	"file.upload":             "上传文件",
	"file.restore":            "回退文件",
	"fe.config.list":          "查询前端配置清单",
	"fe.upload":               "前端上线",
	"fe.rollback":             "前端回退",
	"be.file.config.list":     "查询单文件配置清单",
	"be.dir.config.list":      "查询目录配置清单",
	"be.file.upload":          "单文件上线",
	"be.file.rollback":        "单文件回退",
	"be.dir.upload":           "目录上线",
	"be.dir.rollback":         "目录回退",
	"operation.get":           "查询审批单",
	"operation.list":          "查询审批单列表",
	"operation.wait":          "等待审批结果",
	"operation.execute":       "执行审批操作",
	"operation.abandon":       "放弃审批单",
	"container.docker.query":  "Docker 只读查询",
	"container.k8s.query":     "Kubernetes 只读查询",
	"db.source.list":          "查询数据源列表",
	"db.query":                "数据库只读查询",
	"db.explain":              "数据库 EXPLAIN",
	"db.source.create":        "新增数据源",
	"db.source.update":        "修改数据源",
	"db.source.delete":        "删除数据源",
	"db.source.test":          "测试数据源连接",
}

func actionLabel(tool string) string {
	if a, ok := toolActions[tool]; ok {
		return a
	}
	return tool
}

func parseArgs(raw []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil || v == nil {
		return nil
	}
	return v
}

func digestFromArgs(tool string, raw []byte) callDigest {
	parsed := parseArgs(raw)
	d := callDigest{
		Action: actionLabel(tool),
		Params: map[string]any{},
	}
	if parsed != nil {
		d.Target = extractTarget(tool, parsed)
		d.Params = sanitizeArgs(parsed)
		removeParam(d.Params, "machineId")
	} else if s := strings.TrimSpace(string(raw)); s != "" && s != "{}" {
		d.Params["raw"] = truncateText(s, 300)
	}
	d.SummaryText = buildSummaryText(d)
	return d
}

func extractTarget(tool string, m map[string]any) string {
	str := func(k string) string {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	join := func(base, name string) string {
		base, name = strings.TrimSpace(base), strings.TrimSpace(name)
		switch {
		case base == "":
			return name
		case name == "":
			return base
		default:
			return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(name, "/")
		}
	}
	switch {
	case strings.HasPrefix(tool, "be.file.") || tool == "file.upload" || tool == "file.restore" || tool == "file.download" || tool == "file.backups":
		path := str("path")
		if name := str("fileName"); name != "" {
			return join(path, name)
		}
		return path
	case strings.HasPrefix(tool, "be.dir.") || strings.HasPrefix(tool, "fe."):
		if path := str("path"); path != "" || str("dir") != "" {
			return join(path, str("dir"))
		}
	case strings.HasPrefix(tool, "fs."):
		return str("path")
	case strings.HasPrefix(tool, "script."):
		if sp := str("scriptPath"); sp != "" {
			return sp
		}
		return str("scriptId")
	case tool == "exec.run":
		return str("execEntry")
	case strings.HasPrefix(tool, "operation."):
		return str("approvalId")
	case tool == "machine.query_perms.set" || tool == "machine.query_perms.get" || tool == "machine.describe" || tool == "machine.disk":
		return str("machineId")
	}
	return ""
}

var summaryHintKeys = []string{
	"backup", "zipName", "scriptPath", "execEntry", "args", "description",
	"keep", "enabled", "name", "host", "limit", "timeoutMs", "op", "sourceId",
}

func buildSummaryText(d callDigest) string {
	parts := []string{d.Action}
	if d.Target != "" && d.Target != d.Action {
		parts = append(parts, d.Target)
	}
	for _, k := range summaryHintKeys {
		v, ok := d.Params[k]
		if !ok || v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok || s == "" {
			continue
		}
		// target 已经包含脚本路径时不再重复。
		if (k == "scriptPath" || k == "execEntry") && strings.Contains(d.Target, s) {
			continue
		}
		parts = append(parts, k+"="+s)
	}
	return truncateText(strings.Join(parts, " "), 300)
}

func removeParam(m map[string]any, key string) {
	for k := range m {
		if strings.EqualFold(k, key) {
			delete(m, k)
		}
	}
}

func sanitizeArgs(v any) map[string]any {
	out := map[string]any{}
	if m, ok := sanitizeValue(v).(map[string]any); ok {
		return m
	}
	return out
}

func sanitizeValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			switch {
			case lk == "content" || lk == "zipcontent" || lk == "data" || lk == "body" || lk == "payload":
				out[k] = omittedContent(val)
			case strings.Contains(lk, "password") || strings.Contains(lk, "passwd") ||
				strings.Contains(lk, "token") || strings.Contains(lk, "secret") ||
				strings.Contains(lk, "authorization") || strings.Contains(lk, "credential"):
				out[k] = "***"
			default:
				out[k] = sanitizeValue(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeValue(item)
		}
		return out
	default:
		return v
	}
}

func omittedContent(v any) string {
	s, ok := v.(string)
	if !ok {
		return "<已省略>"
	}
	if s == "" {
		return ""
	}
	n := 0
	decoded := false
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			n = len(b)
			decoded = true
			break
		}
	}
	if decoded {
		return fmt.Sprintf("<已省略：base64 内容，约 %d 字节>", n)
	}
	return fmt.Sprintf("<已省略：%d 字符>", len(s))
}

func redactArgsJSON(raw string) string {
	m := parseArgs([]byte(raw))
	if m == nil {
		if strings.TrimSpace(raw) == "" {
			return "{}"
		}
		return `{"raw":"<无法解析的参数>"}`
	}
	b, err := marshalNoEscape(sanitizeValue(m))
	if err != nil {
		return "{}"
	}
	return string(b)
}

func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func copyTextOf(p copyPayload) string {
	b, err := marshalNoEscape(p)
	if err != nil {
		return "{}"
	}
	return string(b)
}

func truncateText(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func resultLabel(code string) string {
	switch code {
	case "ok":
		return "成功"
	case "error":
		return "失败"
	case "denied":
		return "已拒绝"
	case "started":
		return "开始执行"
	case "important":
		return "重要告警"
	default:
		return code
	}
}

func approvalStateLabel(state string) string {
	switch state {
	case "pending":
		return "待审批"
	case "approved":
		return "已批准"
	case "executing":
		return "执行中"
	case "succeeded":
		return "执行成功"
	case "failed":
		return "执行失败"
	case "rejected":
		return "已拒绝"
	case "expired":
		return "已过期"
	case "abandoned":
		return "已放弃"
	default:
		return state
	}
}

func formatCopyTimes(t time.Time) (string, string) {
	if t.IsZero() {
		return "", ""
	}
	return t.In(time.Local).Format(time.RFC3339), t.UTC().Format(time.RFC3339)
}

func parseTimeString(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func copyTimesFromString(s string) (string, string) {
	if t, ok := parseTimeString(s); ok {
		return formatCopyTimes(t)
	}
	return s, ""
}
