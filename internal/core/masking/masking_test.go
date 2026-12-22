package masking

import (
	"strings"
	"testing"
)

func TestDefaultRulesMaskSensitiveValues(t *testing.T) {
	m := New()

	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "身份证",
			in:   "用户 110101199001011234 已实名",
			want: "用户 *** 已实名",
		},
		{
			name: "手机号保留前三后四",
			in:   "联系电话 13812345678",
			want: "联系电话 138****5678",
		},
		{
			name: "-p 口令",
			in:   "mysql -uroot -pS3cr3t! -h db",
			want: "mysql -uroot -p*** -h db",
		},
		{
			name: "--password= 形式",
			in:   "conn --password=hunter2 host",
			want: "conn --password=*** host",
		},
		{
			name: "PASSWORD= 形式",
			in:   "PASSWORD=abc123 ./run.sh",
			want: "PASSWORD=*** ./run.sh",
		},
		{
			name: "--token= 形式",
			in:   "tool --token=abc123 --path /var/log/a",
			want: "tool --token=*** --path /var/log/a",
		},
		{
			name: "Bearer",
			in:   "Authorization: Bearer paw_abcdef123",
			want: "Authorization: Bearer ***",
		},
		{
			name: "JSON 口令",
			in:   `{"user":"a","password":"hunter2"}`,
			want: `{"user":"a","password":"***"}`,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := m.Mask(c.in); got != c.want {
				t.Errorf("Mask(%q)\n  得到 %q\n  期望 %q", c.in, got, c.want)
			}
		})
	}
}

// 这条是防回归：--path 里的 "-p" 不能被当成口令开关，否则路径会被改成
// "--p***"，把真正的信息毁掉。
func TestLongOptionsAreNotMangled(t *testing.T) {
	m := New()

	cases := []string{
		"tool --path /var/log/app.log",
		"tool --port 8443",
		"tool --pattern foo",
		`{"path":"/var/log/app.log","pattern":"x"}`,
	}

	for _, in := range cases {
		if got := m.Mask(in); got != in {
			t.Errorf("不该被改动\n  输入 %q\n  得到 %q", in, got)
		}
	}
}

// 运维台的核心信息不能被脱敏掉，否则界面和排查都没法用。
func TestOperationalIdentifiersAreNotMasked(t *testing.T) {
	m := New()

	cases := []string{
		"machineId=192.0.2.11",
		"主机 192.0.2.71 在线",
		"/var/log/SopWeb/app.log",
		"sha256 9f2cc81a3b7e5d1f",
	}

	for _, in := range cases {
		if got := m.Mask(in); got != in {
			t.Errorf("不该被改动\n  输入 %q\n  得到 %q", in, got)
		}
	}
}

func TestMaskEmptyAndNil(t *testing.T) {
	if got := New().Mask(""); got != "" {
		t.Errorf("空串应当原样返回，实际 %q", got)
	}

	var nilMasker *Masker
	if got := nilMasker.Mask("x"); got != "x" {
		t.Errorf("nil Masker 应当原样返回，实际 %q", got)
	}
}

func TestMaskMultipleInOneLine(t *testing.T) {
	m := New()

	in := "user 13812345678 pwd -pTopSecret id 110101199001011234"
	got := m.Mask(in)

	if strings.Contains(got, "13812345678") {
		t.Error("手机号没打码")
	}
	if strings.Contains(got, "TopSecret") {
		t.Error("口令没打码")
	}
	if strings.Contains(got, "110101199001011234") {
		t.Error("身份证没打码")
	}
}

func TestRulesAndContains(t *testing.T) {
	m := New()

	names := m.Rules()
	if len(names) < 6 {
		t.Errorf("默认应当至少有 6 条规则，实际 %d: %v", len(names), names)
	}

	if !m.Contains("13812345678") {
		t.Error("Contains 应当认出手机号")
	}
	if m.Contains("nothing sensitive here") {
		t.Error("Contains 不该误报")
	}
}

func TestNewWithRules(t *testing.T) {
	m := NewWithRules(nil)
	if got := m.Mask("13812345678"); got != "13812345678" {
		t.Errorf("空规则表不该改动文本，实际 %q", got)
	}
}
