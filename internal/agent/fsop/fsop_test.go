package fsop

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"paw/internal/module"
	"paw/internal/proto"
)

// fixture 建一个目录树，返回根与对应的 Ops。
func fixture(t *testing.T) (string, *Ops) {
	t.Helper()
	root := t.TempDir()

	files := map[string]string{
		"app.log":        "line1\nline2 ERROR x\nline3\nline4 ERROR y\nline5\n",
		"sub/a.txt":      "aaa\n",
		"sub/b.txt":      "bbb\n",
		"big.log":        strings.Repeat("0123456789abcdef\n", 1000),
		"unicode.txt":    "你好世界",
		"binary.bin":     "\x00\x01\x02\xff\xfe",
		"tail.log":       "a\nb\nc\nd\ne\n",
		"tail-nonl.log":  "x\ny\nz",
		"empty.txt":      "",
		"manylines.conf": "k1=v1\nk2=v2\nk3=v3\nk4=v4\nk5=v5\n",
	}
	for name, body := range files {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	return root, New(module.Whitelist{Read: []string{root}})
}

func TestStatFile(t *testing.T) {
	root, ops := fixture(t)

	got, err := ops.Stat(context.Background(), proto.StatIn{Path: filepath.Join(root, "app.log")})
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if got.Type != "file" {
		t.Errorf("Type = %q, 期望 file", got.Type)
	}
	if got.LineCount == nil || *got.LineCount != 5 {
		t.Errorf("app.log 应当有 5 行，实际 %v", got.LineCount)
	}
}

func TestStatDirectory(t *testing.T) {
	root, ops := fixture(t)

	got, err := ops.Stat(context.Background(), proto.StatIn{Path: filepath.Join(root, "sub")})
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if got.Type != "dir" {
		t.Errorf("Type = %q, 期望 dir", got.Type)
	}
	if got.LineCount != nil {
		t.Error("目录不该给行数")
	}
}

func TestStatOutsideWhitelistDenied(t *testing.T) {
	root, ops := fixture(t)

	_, err := ops.Stat(context.Background(), proto.StatIn{Path: filepath.Join(root, "..", "etc", "passwd")})
	if err == nil {
		t.Fatal("白名单外的路径必须拒")
	}
}

func TestListAndPagination(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.List(context.Background(), proto.ListIn{
		Path: filepath.Join(root, "sub"), MaxEntries: 1,
	})
	if err != nil {
		t.Fatalf("List 失败: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Name != "a.txt" {
		t.Fatalf("第一页应当是 a.txt，实际 %+v", page.Items)
	}
	if !page.Truncated || page.NextCursor == "" {
		t.Fatal("还有下一页时必须标 Truncated 并给 cursor")
	}

	page2, err := ops.List(context.Background(), proto.ListIn{
		Path: filepath.Join(root, "sub"), MaxEntries: 1, Cursor: page.NextCursor,
	})
	if err != nil {
		t.Fatalf("List 第二页失败: %v", err)
	}
	if len(page2.Items) != 1 || page2.Items[0].Name != "b.txt" {
		t.Fatalf("第二页应当是 b.txt，实际 %+v", page2.Items)
	}
	if page2.Truncated {
		t.Error("已经到底了，不该再标 Truncated")
	}
}

func TestListSortedByName(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.List(context.Background(), proto.ListIn{Path: filepath.Join(root, "sub")})
	if err != nil {
		t.Fatalf("List 失败: %v", err)
	}
	if len(page.Items) != 2 || page.Items[0].Name != "a.txt" || page.Items[1].Name != "b.txt" {
		t.Errorf("应当按名字排序，实际 %+v", page.Items)
	}
}

func TestListRejectsBadCursor(t *testing.T) {
	root, ops := fixture(t)

	_, err := ops.List(context.Background(), proto.ListIn{
		Path: filepath.Join(root, "sub"), Cursor: "!!!不是 base64",
	})
	if err == nil {
		t.Fatal("非法 cursor 应当报错")
	}
}

func TestReadPaginatesWholeFile(t *testing.T) {
	root, ops := fixture(t)

	want := "line1\nline2 ERROR x\nline3\nline4 ERROR y\nline5\n"
	var got strings.Builder
	var offset int64
	for i := 0; i < 20; i++ {
		page, err := ops.Read(context.Background(), proto.ReadIn{
			Path: filepath.Join(root, "app.log"), OffsetBytes: offset, MaxBytes: 8,
		})
		if err != nil {
			t.Fatalf("Read 失败: %v", err)
		}
		if len(page.Items) == 0 {
			break
		}
		got.WriteString(page.Items[0].Text)
		offset += int64(page.Items[0].Bytes)
		if !page.Truncated {
			break
		}
		offset, _ = parseIntCursor(page.NextCursor)
	}

	if got.String() != want {
		t.Errorf("分页续读拼起来应当等于原文\n得到 %q\n期望 %q", got.String(), want)
	}
}

// 切在汉字中间时必须回退到字符边界，不能返回半个字符。
func TestReadTrimsToRuneBoundary(t *testing.T) {
	root, ops := fixture(t)

	var got strings.Builder
	var offset int64
	for i := 0; i < 10; i++ {
		page, err := ops.Read(context.Background(), proto.ReadIn{
			Path: filepath.Join(root, "unicode.txt"), OffsetBytes: offset, MaxBytes: 4,
		})
		if err != nil {
			t.Fatalf("Read 失败: %v", err)
		}
		if len(page.Items) == 0 {
			break
		}
		text := page.Items[0].Text
		if strings.ContainsRune(text, '\uFFFD') {
			t.Fatalf("出现了替换字符，说明切断了 UTF-8 字符: %q", text)
		}
		got.WriteString(text)
		if !page.Truncated {
			break
		}
		offset, _ = parseIntCursor(page.NextCursor)
	}

	if got.String() != "你好世界" {
		t.Errorf("拼回来应当是 你好世界，实际 %q", got.String())
	}
}

func TestReadRejectsOversizeMaxBytes(t *testing.T) {
	root, ops := fixture(t)

	_, err := ops.Read(context.Background(), proto.ReadIn{
		Path: filepath.Join(root, "app.log"), MaxBytes: module.MaxTextBytes + 1,
	})
	if err == nil {
		t.Fatal("maxBytes 超过上限必须报错，不能静默裁剪")
	}
	if !strings.Contains(err.Error(), "上限") {
		t.Errorf("错误信息应当说明上限，实际: %v", err)
	}
}

func TestReadAtEndReturnsEmptyPage(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.Read(context.Background(), proto.ReadIn{
		Path: filepath.Join(root, "app.log"), OffsetBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("读到末尾不该报错: %v", err)
	}
	if len(page.Items) != 0 || page.Truncated {
		t.Errorf("末尾应当返回空页且不截断，实际 %+v", page)
	}
}

func TestRangeReturnsBase64ForBinary(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.Range(context.Background(), proto.RangeIn{
		Path: filepath.Join(root, "binary.bin"), StartByte: 0, MaxBytes: 16,
	})
	if err != nil {
		t.Fatalf("Range 失败: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("应当返回 1 块，实际 %d", len(page.Items))
	}
	if page.Items[0].Base64 == "" {
		t.Error("非 UTF-8 内容必须走 Base64，不能塞进 Text")
	}
	if page.Items[0].Text != "" {
		t.Error("非 UTF-8 内容不该同时填 Text")
	}
}

func TestRangeKeepsTextWhenValid(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.Range(context.Background(), proto.RangeIn{
		Path: filepath.Join(root, "app.log"), StartByte: 0, MaxBytes: 5,
	})
	if err != nil {
		t.Fatalf("Range 失败: %v", err)
	}
	if page.Items[0].Text != "line1" {
		t.Errorf("Text = %q, 期望 line1", page.Items[0].Text)
	}
}

func TestTailLastLines(t *testing.T) {
	root, ops := fixture(t)

	got, err := ops.Tail(context.Background(), proto.TailIn{
		Path: filepath.Join(root, "tail.log"), Lines: 2,
	})
	if err != nil {
		t.Fatalf("Tail 失败: %v", err)
	}
	if got.Text != "d\ne\n" {
		t.Errorf("Text = %q, 期望 d\\ne\\n", got.Text)
	}
	if got.ByteOffset != 6 {
		t.Errorf("ByteOffset = %d, 期望 6", got.ByteOffset)
	}
}

func TestTailFileWithoutTrailingNewline(t *testing.T) {
	root, ops := fixture(t)

	got, err := ops.Tail(context.Background(), proto.TailIn{
		Path: filepath.Join(root, "tail-nonl.log"), Lines: 2,
	})
	if err != nil {
		t.Fatalf("Tail 失败: %v", err)
	}
	if got.Text != "y\nz" {
		t.Errorf("Text = %q, 期望 y\\nz", got.Text)
	}
}

func TestTailMoreLinesThanFile(t *testing.T) {
	root, ops := fixture(t)

	got, err := ops.Tail(context.Background(), proto.TailIn{
		Path: filepath.Join(root, "tail.log"), Lines: 100,
	})
	if err != nil {
		t.Fatalf("Tail 失败: %v", err)
	}
	if got.Text != "a\nb\nc\nd\ne\n" {
		t.Errorf("要的行数比文件多时应当给全文，实际 %q", got.Text)
	}
	if got.ByteOffset != 0 {
		t.Errorf("从头开始读时 ByteOffset 应当是 0，实际 %d", got.ByteOffset)
	}
}

func TestTailEmptyFile(t *testing.T) {
	root, ops := fixture(t)

	got, err := ops.Tail(context.Background(), proto.TailIn{
		Path: filepath.Join(root, "empty.txt"),
	})
	if err != nil {
		t.Fatalf("空文件不该报错: %v", err)
	}
	if got.Text != "" {
		t.Errorf("空文件应当返回空文本，实际 %q", got.Text)
	}
}

func TestGrepFindsMatches(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.Grep(context.Background(), proto.GrepIn{
		Path: filepath.Join(root, "app.log"), Pattern: "ERROR",
	})
	if err != nil {
		t.Fatalf("Grep 失败: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("应当命中 2 行，实际 %d: %+v", len(page.Items), page.Items)
	}
	for _, m := range page.Items {
		if !m.Hit {
			t.Errorf("命中行的 Hit 应当是 true: %+v", m)
		}
		if !strings.Contains(m.Text, "ERROR") {
			t.Errorf("命中行内容不对: %q", m.Text)
		}
	}
	if page.Truncated {
		t.Error("没到上限不该标截断")
	}
}

func TestGrepWithContext(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.Grep(context.Background(), proto.GrepIn{
		Path: filepath.Join(root, "app.log"), Pattern: "line3", ContextLines: 1,
	})
	if err != nil {
		t.Fatalf("Grep 失败: %v", err)
	}

	// line3 前后各一行上下文：line2、line3、line4。
	if len(page.Items) != 3 {
		t.Fatalf("应当返回 3 行（1 命中 + 2 上下文），实际 %d: %+v", len(page.Items), page.Items)
	}
	if page.Items[0].Text != "line2 ERROR x" || page.Items[0].Hit {
		t.Errorf("第一行应当是前置上下文，实际 %+v", page.Items[0])
	}
	if page.Items[1].Text != "line3" || !page.Items[1].Hit {
		t.Errorf("第二行应当是命中，实际 %+v", page.Items[1])
	}
	if page.Items[2].Text != "line4 ERROR y" || page.Items[2].Hit {
		t.Errorf("第三行应当是后置上下文，实际 %+v", page.Items[2])
	}
}

func TestGrepMaxMatchesSetsCursor(t *testing.T) {
	root, ops := fixture(t)

	page, err := ops.Grep(context.Background(), proto.GrepIn{
		Path: filepath.Join(root, "app.log"), Pattern: "line", MaxMatches: 2,
	})
	if err != nil {
		t.Fatalf("Grep 失败: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("应当只返回 2 条，实际 %d", len(page.Items))
	}
	if !page.Truncated || page.NextCursor == "" {
		t.Fatal("到上限时必须标截断并给游标")
	}
}

func TestGrepRejectsBadPattern(t *testing.T) {
	root, ops := fixture(t)

	_, err := ops.Grep(context.Background(), proto.GrepIn{
		Path: filepath.Join(root, "app.log"), Pattern: "(?<=x)y",
	})
	if err == nil {
		t.Fatal("RE2 不支持环视，应当报错而不是静默不匹配")
	}
}

func TestGrepEmptyPatternRejected(t *testing.T) {
	root, ops := fixture(t)

	if _, err := ops.Grep(context.Background(), proto.GrepIn{
		Path: filepath.Join(root, "app.log"),
	}); err == nil {
		t.Fatal("空 pattern 应当报错")
	}
}

func TestDirReadRejected(t *testing.T) {
	root, ops := fixture(t)

	_, err := ops.Read(context.Background(), proto.ReadIn{Path: filepath.Join(root, "sub")})
	if err == nil {
		t.Fatal("对目录调用 read 应当报错并提示用 list")
	}
	if !strings.Contains(err.Error(), "fs.list") {
		t.Errorf("错误信息应当提示改用 fs.list，实际: %v", err)
	}
}

// parseIntCursor 是测试里解析 read/range 游标的辅助。
func parseIntCursor(s string) (int64, error) {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, os.ErrInvalid
		}
		n = n*10 + int64(c-'0')
	}
	return n, nil
}
