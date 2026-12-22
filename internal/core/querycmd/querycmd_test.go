package querycmd

import "testing"

func TestDefaultsCoverCatalog(t *testing.T) {
	d := Defaults()
	if len(d) != Total() {
		t.Fatalf("默认应当是全部勾选: %d != %d", len(d), Total())
	}
	for _, c := range []string{"df", "ps", "ss", "ls", "grep", "man"} {
		if !IsQuery(c) {
			t.Errorf("%s 应当在目录里", c)
		}
	}
	if IsQuery("rm") || IsQuery("") {
		t.Error("rm 不是查询命令")
	}
	for _, c := range []string{"env", "find", "less", "man"} {
		if SafeToRun(c) {
			t.Errorf("%s 不应允许走查询权限通道", c)
		}
	}
	if !SafeToRun("df") || !SafeToRun("ps") {
		t.Error("df/ps 应是安全查询命令")
	}
}

// nil（从没配置）→ 默认全勾；空切片（显式全不勾）→ 空。
func TestEffectiveDistinguishesUnsetFromEmpty(t *testing.T) {
	if got := Effective(nil); len(got) != Total() {
		t.Errorf("nil 应当展开成默认全勾，实际 %d 条", len(got))
	}
	if got := Effective([]string{}); len(got) != 0 {
		t.Errorf("空切片应当就是空，实际 %d 条", len(got))
	}
}

func TestNormalize(t *testing.T) {
	got, err := Normalize([]string{"ps", "df", "df"})
	if err != nil {
		t.Fatal(err)
	}
	// 去重并按目录顺序（df 在 ps 前面）。
	if len(got) != 2 || got[0] != "df" || got[1] != "ps" {
		t.Errorf("规范化结果不对: %v", got)
	}
	if _, err := Normalize([]string{"df", "rm"}); err == nil {
		t.Error("目录外的命令必须报错")
	}
	if got, err := Normalize([]string{}); err != nil || len(got) != 0 {
		t.Errorf("空列表应当合法: %v %v", got, err)
	}
}
