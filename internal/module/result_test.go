package module

import (
	"encoding/json"
	"strings"
	"testing"
)

// 上线格式必须是**小驼峰**。写成 Text/Truncated 这种大写，客户端按协议里
// 其他字段的命名习惯取值会全部取空，而且不会报错——只是永远是零值。
//
// 这个用例是防回归：Go 侧的类型检查与所有结构化断言都看不出这个差异，
// 只有序列化一次才看得见。
func TestResultJSONShape(t *testing.T) {
	res := Result{
		Text:       "ok",
		Structured: map[string]any{"a": 1},
		Truncated:  true,
		NextCursor: "cur",
	}

	b, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	got := string(b)

	for _, want := range []string{`"text"`, `"structured"`, `"truncated"`, `"nextCursor"`} {
		if !strings.Contains(got, want) {
			t.Errorf("缺少字段 %s，实际 %s", want, got)
		}
	}
	for _, bad := range []string{`"Text"`, `"Structured"`, `"Truncated"`, `"NextCursor"`, `"Resource"`} {
		if strings.Contains(got, bad) {
			t.Errorf("出现了大写字段名 %s，实际 %s", bad, got)
		}
	}
}

// truncated 必须始终出现，连 false 也要写出来。截断是安全相关的信号，
// 不能靠"字段不存在"来表达"没截断"。
func TestResultTruncatedAlwaysPresent(t *testing.T) {
	b, err := json.Marshal(Result{Text: "ok"})
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	if !strings.Contains(string(b), `"truncated":false`) {
		t.Errorf("未截断时也要显式写出 truncated=false，实际 %s", b)
	}
}

func TestResourceLinkJSONShape(t *testing.T) {
	b, err := json.Marshal(ResourceLink{
		URI:      "paw://h/fs/x",
		MIMEType: "text/plain",
		Size:     3,
		SHA256:   "abc",
	})
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	for _, want := range []string{`"uri"`, `"mimeType"`, `"size"`, `"sha256"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("缺少字段 %s，实际 %s", want, b)
		}
	}
}

// Page 的上线格式同样是小驼峰，且 truncated 不加 omitempty。
func TestPageJSONShape(t *testing.T) {
	b, err := json.Marshal(Page[string]{Items: []string{"a"}})
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	got := string(b)
	if !strings.Contains(got, `"items"`) || !strings.Contains(got, `"truncated":false`) {
		t.Errorf("Page 的上线格式不对: %s", got)
	}
	if strings.Contains(got, `"Items"`) {
		t.Errorf("出现了大写字段名: %s", got)
	}
}
