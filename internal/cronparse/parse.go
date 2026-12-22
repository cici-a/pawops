// Package cronparse 解析 crontab 文本。
//
// 全是纯函数：不读文件、不碰全局状态。这样两份真实样本可以直接当回归用例，
// 数字一旦漂移立刻能看见。
//
// 解析的边界要说清楚：cron 行里嵌的是 shell，能静态恢复的只有"从哪个目录跑
// 哪个脚本、日志写到哪里"。条件语句、管道、变量展开都不做求值——遇到就标
// Note，不猜，更不静默丢弃。
package cronparse

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

// Source 说明文本来自哪里。字段含义随来源变化：
// /etc/crontab 与 /etc/cron.d/* 的 6 段格式里第 6 段是用户名。
type Source string

const (
	SourceUserCrontab Source = "user_crontab"
	SourceEtcCrontab  Source = "etc_crontab"
	SourceCronD       Source = "cron_d"
)

// Kind 是这一行的性质。
type Kind string

const (
	// KindActive 是生效的任务。
	KindActive Kind = "active"
	// KindDisabled 是被注释掉、但去掉 # 后是合法 cron 的任务。
	KindDisabled Kind = "disabled"
	// KindLabel 是注释，且去掉 # 后不是 cron——通常是中文标签。
	KindLabel Kind = "label"
	// KindEmpty 是空行。
	KindEmpty Kind = "empty"
	// KindInvalid 是非空、非注释、又解析不成 cron 的行。
	KindInvalid Kind = "invalid"
)

// Entry 是一行的解析结果。
type Entry struct {
	Kind   Kind
	Source Source
	LineNo int
	Raw    string

	// 以下字段只对 KindActive / KindDisabled 有意义。
	Schedule string
	RunAs    string
	Command  string
	// ScriptPath 是静态定位到的脚本绝对路径，定位不到时为空。
	ScriptPath string
	// LogPath 是重定向目标，已把 \% 还原成 %。可能是日期模板，不保证可静态定位。
	LogPath string
	// Args 是脚本后面的默认传参（原样，不展开变量与反引号）。
	Args string
	// Description 是紧邻在上的标签注释文本。
	Description string
	// Notes 记录无法完整恢复的语义，例如条件语句包裹、定位不到脚本。
	Notes []string

	// Label 只对 KindLabel 有意义。
	Label string
}

// 月份与星期的英文缩写，cron 字段里允许出现。
var (
	monthNames = map[string]bool{
		"jan": true, "feb": true, "mar": true, "apr": true, "may": true, "jun": true,
		"jul": true, "aug": true, "sep": true, "oct": true, "nov": true, "dec": true,
	}
	dayNames = map[string]bool{
		"sun": true, "mon": true, "tue": true, "wed": true, "thu": true, "fri": true, "sat": true,
	}
)

// 运行脚本的常见解释器。
var interpreters = map[string]bool{
	"bash": true, "sh": true, "ksh": true, "zsh": true, "dash": true,
	"python": true, "python3": true, "perl": true,
}

// controlFlow 匹配 shell 控制结构。命中就说明调度语义不能只靠静态解析恢复。
var controlFlow = regexp.MustCompile(`\b(if|then|else|elif|fi|for|while|do|done|case|esac)\b`)

// ParseLine 解析单行。空行与注释也返回 Entry，不返回错误。
//
// 只有"非空、非注释、又解析不成 cron"的行才返回错误——由 Parse 收成 KindInvalid。
func ParseLine(line string, source Source) (Entry, error) {
	e := Entry{Raw: line, Source: source}
	trimmed := strings.TrimSpace(line)

	if trimmed == "" {
		e.Kind = KindEmpty
		return e, nil
	}

	if strings.HasPrefix(trimmed, "#") {
		// 去掉**所有**前导 #：样本里有 `#####9 9 * * *` 这种多重注释。
		body := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
		if body == "" {
			e.Kind = KindLabel
			return e, nil
		}
		if sched, runAs, cmd, ok := splitCron(body, source); ok {
			e.Kind = KindDisabled
			e.Schedule, e.RunAs, e.Command = sched, runAs, cmd
			analyzeCommand(&e)
			return e, nil
		}
		e.Kind = KindLabel
		e.Label = body
		return e, nil
	}

	sched, runAs, cmd, ok := splitCron(trimmed, source)
	if !ok {
		return Entry{}, fmt.Errorf("不是合法的 cron 条目: %q", trimFirst(trimmed, 60))
	}

	e.Kind = KindActive
	e.Schedule, e.RunAs, e.Command = sched, runAs, cmd
	analyzeCommand(&e)
	return e, nil
}

// Parse 解析整段文本，顺带维护行号与"标签 → 下一条任务"的归属。
//
// 解析不了的行记成 KindInvalid 而不是中断：一份真实 crontab 里出现一行怪东西，
// 不该让整台机器的定时任务都读不出来。但也不静默丢弃——它们会出现在结果里。
func Parse(text string, source Source) ([]Entry, error) {
	lines := strings.Split(text, "\n")

	var (
		out     = make([]Entry, 0, len(lines))
		pending string
	)

	for i, line := range lines {
		line = strings.TrimRight(line, "\r")

		e, err := ParseLine(line, source)
		e.LineNo = i + 1

		if err != nil {
			e = Entry{
				Kind:   KindInvalid,
				Source: source,
				LineNo: i + 1,
				Raw:    line,
				Notes:  []string{err.Error()},
			}
			pending = ""
			out = append(out, e)
			continue
		}

		switch e.Kind {
		case KindEmpty:
			// 空行切断标签归属：标签只对它紧邻的下一条任务有效。
			pending = ""
		case KindLabel:
			pending = e.Label
			out = append(out, e)
		case KindActive, KindDisabled:
			e.Description = pending
			pending = ""
			out = append(out, e)
		}
	}

	return out, nil
}

// Counts 按 Kind 统计，供基准数字断言使用。
type Counts struct {
	Active   int
	Disabled int
	Label    int
	Invalid  int
}

// Count 统计各类行数。
func Count(entries []Entry) Counts {
	var c Counts
	for _, e := range entries {
		switch e.Kind {
		case KindActive:
			c.Active++
		case KindDisabled:
			c.Disabled++
		case KindLabel:
			c.Label++
		case KindInvalid:
			c.Invalid++
		}
	}
	return c
}

// ── cron 字段切分 ──────────────────────────

// splitCron 把一行切成 5 段调度、可选用户名、命令。
//
// 5 段还是 6 段由 source 决定，不靠猜：猜的话 `bash x.sh` 的 bash 会被当成
// 用户名，整条命令就错位了。
func splitCron(s string, source Source) (schedule, runAs, command string, ok bool) {
	f := strings.Fields(s)
	if len(f) < 6 {
		return "", "", "", false
	}

	for i := 0; i < 5; i++ {
		if !validField(f[i]) {
			return "", "", "", false
		}
	}

	idx := 5
	if source == SourceEtcCrontab || source == SourceCronD {
		if len(f) < 7 {
			return "", "", "", false
		}
		runAs = f[5]
		idx = 6
	}

	schedule = strings.Join(f[:5], " ")
	// 用单空格重排命令：cron 的命令列是 shell，多空格无意义，重排更省事。
	command = strings.Join(f[idx:], " ")
	return schedule, runAs, command, true
}

// validField 校验一个 cron 字段。
//
// 必须严格：注释里的普通英文句子（"this is a note about something"）前五个词
// 全是字母，宽松的校验会把标签注释误判成被禁用的任务。
func validField(s string) bool {
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ",") {
		if !validPart(part) {
			return false
		}
	}
	return true
}

func validPart(p string) bool {
	if p == "" {
		return false
	}
	// 步长：*/5、1-10/2
	if i := strings.IndexByte(p, '/'); i >= 0 {
		if !isNum(p[i+1:]) {
			return false
		}
		p = p[:i]
	}
	if p == "*" {
		return true
	}
	// 范围：1-5、MON-FRI
	if i := strings.IndexByte(p, '-'); i >= 0 {
		return validAtom(p[:i]) && validAtom(p[i+1:])
	}
	return validAtom(p)
}

func validAtom(a string) bool {
	if a == "" {
		return false
	}
	if isNum(a) {
		return true
	}
	lower := strings.ToLower(a)
	return monthNames[lower] || dayNames[lower]
}

func isNum(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ── 命令分析 ──────────────────────────────

// analyzeCommand 从命令里静态提取脚本路径与日志路径。
func analyzeCommand(e *Entry) {
	cwd, script, args := findScript(e.Command)
	e.ScriptPath = script
	e.Args = args

	if e.ScriptPath == "" {
		e.Notes = append(e.Notes, "无法静态定位脚本路径")
	}

	if lp := findLog(e.Command); lp != "" {
		if !strings.HasPrefix(lp, "/") && cwd != "" {
			lp = path.Join(cwd, lp)
		}
		e.LogPath = lp
	}

	if controlFlow.MatchString(e.Command) {
		e.Notes = append(e.Notes, "调度语义不可完整恢复（命令里含条件或循环语句）")
	}
}

// findScript 沿 `;` / `&&` / `|` 分段找第一个真正执行脚本的段。
//
// 同时返回最后生效的 cd 目录，供相对路径解析与日志路径解析使用。
func findScript(cmd string) (cwd, script, args string) {
	for _, seg := range splitSegments(cmd) {
		f, err := SplitArgs(seg)
		if err != nil {
			// 真实 crontab 里存在不闭合引号等脏数据：退回按空白切分，不让整行丢失。
			f = strings.Fields(seg)
		}
		if len(f) == 0 {
			continue
		}

		switch {
		case f[0] == "cd" && len(f) > 1:
			cwd = strings.Trim(f[1], `"'`)
			continue
		case f[0] == "." || f[0] == "source":
			// `. ~/.bash_profile` 是加载环境，不是脚本本体。
			continue
		}

		p, argStart := scriptOf(f)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") && cwd != "" {
			p = path.Join(cwd, p)
		}
		return cwd, p, joinArgs(f[argStart:])
	}
	return cwd, "", ""
}

// joinArgs 把脚本后面的参数拼回一行，遇到重定向就停。
//
// 参数按 shell 规则还原成可再次 SplitArgs 的形式：含空白/引号/反斜杠的参数
// 用单引号包起来，其余原样保留。反引号里的日期模板不展开，那是运行时的事。
func joinArgs(toks []string) string {
	out := make([]string, 0, len(toks))
	for _, t := range toks {
		if strings.ContainsAny(t, "><") {
			break
		}
		out = append(out, quoteArg(t))
	}
	return strings.Join(out, " ")
}

func quoteArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// SplitArgs 按 shell 规则拆分参数：支持单引号、双引号与反斜杠转义，
// 不执行变量展开、命令替换或通配符。空串返回 nil。
func SplitArgs(s string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped, started := false, false, false, false
	flush := func() {
		if started {
			out = append(out, cur.String())
			cur.Reset()
			started = false
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			started = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			started = true
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			started = true
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			flush()
		case '\'':
			inSingle = true
			started = true
		case '"':
			inDouble = true
			started = true
		case '\\':
			escaped = true
			started = true
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	if escaped {
		return nil, errors.New("参数末尾有未完成的转义")
	}
	if inSingle || inDouble {
		return nil, errors.New("参数引号未闭合")
	}
	flush()
	return out, nil
}

// scriptOf 返回脚本路径，以及参数从第几个 token 开始。
func scriptOf(f []string) (string, int) {
	head := f[0]

	if interpreters[head] {
		if len(f) > 1 {
			return strings.Trim(f[1], `"'`), 2
		}
		return "", 0
	}
	// ./x.sh 或 /abs/x.sh
	if strings.Contains(head, "/") {
		return strings.Trim(head, `"'`), 1
	}
	if strings.HasSuffix(head, ".sh") {
		return head, 1
	}
	return "", 0
}

// splitSegments 按 ; 、&& 、| 把命令切成段。
//
// 管道后面的段不可能是脚本入口，切掉反而更准；不切的话 `cmd | tee log` 里
// 的 tee 会被当成脚本。
func splitSegments(cmd string) []string {
	r := strings.NewReplacer("&&", ";", "||", ";", "|", ";")
	return strings.Split(r.Replace(cmd), ";")
}

// findLog 找出重定向的日志目标。
//
// 不能简单用正则 `>>?\s*(\S+)`：日志路径里常有 “ `date +\%Y\%m` “ 这种带
// 空格的日期模板，\S+ 会把它截断。所以逐字符扫，反引号内不因空格而停。
func findLog(cmd string) string {
	for i := 0; i < len(cmd); i++ {
		if cmd[i] != '>' {
			continue
		}

		j := i + 1
		if j < len(cmd) && cmd[j] == '>' {
			j++
		}
		for j < len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t') {
			j++
		}
		if j >= len(cmd) {
			return ""
		}
		// `2>&1` 的 &1 不是日志路径。
		if cmd[j] == '&' {
			continue
		}

		start := j
		inTick := false
		for j < len(cmd) {
			c := cmd[j]
			if c == '`' {
				inTick = !inTick
				j++
				continue
			}
			if !inTick && (c == ' ' || c == '\t') {
				break
			}
			j++
		}

		p := strings.Trim(cmd[start:j], `"'`)
		// crontab 里 % 要写成 \%，取出来时还原，否则调用方看到的是转义态。
		return strings.ReplaceAll(p, `\%`, "%")
	}
	return ""
}

func trimFirst(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// ErrNoEntries 在文本里一条 cron 都没解析出来时由调用方判断用。
var ErrNoEntries = errors.New("cronparse: 没有解析到任何 cron 条目")
