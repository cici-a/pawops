package masking

import (
	"regexp"
)

// Rule 是一条脱敏规则。Repl 支持 $1 这类分组引用。
type Rule struct {
	Name string
	Re   *regexp.Regexp
	Repl string
}

// Masker 按规则表脱敏。零值不可用，用 New 构造。
type Masker struct {
	rules []Rule
}

// DefaultRules 是 P1 的规则表。
//
// **刻意不脱敏主机 IP、machineId、文件路径、sha256。** 这是运维台，那些是核心
// 信息，打掉之后界面和排查都没法用。PLAN.md 早期写的"IP 打码"指的是业务数据
// 里的住户 IP，不是主机标识。
func DefaultRules() []Rule {
	return []Rule{
		{
			// 18 位身份证：17 位数字 + 校验位（数字或 X）
			Name: "证件号",
			Re:   regexp.MustCompile(`\b\d{17}[\dXx]\b`),
			Repl: "***",
		},
		{
			// 大陆手机号：保留前 3 后 4
			Name: "手机号",
			Re:   regexp.MustCompile(`\b(1[3-9]\d)\d{4}(\d{4})\b`),
			Repl: "${1}****${2}",
		},
		{
			// 命令行口令。三种写法都要覆盖：-pXXX、--password=XXX、PASSWORD=XXX。
			//
			// 前面必须紧跟行首或空白，并且**把分隔符捕获下来原样放回**：
			//   - 不捕获分隔符会把 " -p" 压成 "-p"，把两个参数粘在一起；
			//   - 不要求行首或空白，"--path" 里的 "-p" 会被当成口令开关，
			//     把路径改成 "--p***"，反而毁掉真正的信息。
			Name: "命令行口令",
			Re:   regexp.MustCompile(`(?i)(^|\s)(--password[= ]|-p\s*|password=)(\S+)`),
			Repl: "${1}${2}***",
		},
		{
			Name: "密钥开关",
			Re:   regexp.MustCompile(`(?i)(^|\s)(--?(?:token|secret|api[-_]?key)[= ]|(?:token|secret|api[-_]?key)=)(\S+)`),
			Repl: "${1}${2}***",
		},
		{
			Name: "Bearer",
			Re:   regexp.MustCompile(`(?i)(Bearer\s+)([A-Za-z0-9._~+/-]+=*)`),
			Repl: "${1}***",
		},
		{
			Name: "JSON 密钥",
			Re:   regexp.MustCompile(`(?i)("(?:password|passwd|pwd|token|secret|api[-_]?key)"\s*:\s*")([^"]*)(")`),
			Repl: "${1}***${3}",
		},
	}
}

// New 用默认规则表构造 Masker。
func New() *Masker { return &Masker{rules: DefaultRules()} }

// NewWithRules 用自定义规则表构造，主要给测试用。
func NewWithRules(rules []Rule) *Masker { return &Masker{rules: rules} }

// Mask 依次应用全部规则。
func (m *Masker) Mask(s string) string {
	if m == nil || s == "" {
		return s
	}
	for _, r := range m.rules {
		s = r.Re.ReplaceAllString(s, r.Repl)
	}
	return s
}

// Rules 返回规则名，供日志与自检使用。
func (m *Masker) Rules() []string {
	if m == nil {
		return nil
	}
	out := make([]string, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, r.Name)
	}
	return out
}

// Contains 判断文本里是否命中任何一条规则，用于自检与测试。
func (m *Masker) Contains(s string) bool {
	if m == nil {
		return false
	}
	for _, r := range m.rules {
		if r.Re.MatchString(s) {
			return true
		}
	}
	return false
}
