package fearchive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type zipItem struct {
	name    string
	content string
	isDir   bool
	mode    os.FileMode
	nonUTF8 bool
}

func makeZip(t *testing.T, items []zipItem) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pkg.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, it := range items {
		h := &zip.FileHeader{Name: it.name, Method: zip.Deflate}
		if it.nonUTF8 {
			h.NonUTF8 = true
		}
		if it.isDir || strings.HasSuffix(it.name, "/") {
			h.SetMode(os.ModeDir | 0o755)
		} else if it.mode != 0 {
			h.SetMode(it.mode)
		} else {
			h.SetMode(0o644)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if !it.isDir && !strings.HasSuffix(it.name, "/") {
			if _, err := w.Write([]byte(it.content)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckTarget(t *testing.T) {
	ok := []struct{ parent, dir string }{
		{"/data/web", "dist"},
		{"/data/web/", "my-app"},
		{"/data/web", "中文目录"},
	}
	for _, c := range ok {
		if _, _, err := CheckTarget(c.parent, c.dir); err != nil {
			t.Errorf("CheckTarget(%q,%q) 应当通过: %v", c.parent, c.dir, err)
		}
	}
	bad := []struct{ parent, dir string }{
		{"", "dist"},
		{"data/web", "dist"},
		{"/data/../etc", "dist"},
		{"/", "dist"},
		{"/data/web", ""},
		{"/data/web", "a/b"},
		{"/data/web", ".."},
		{"/data/web", ".paw-fe"},
		{"/data/web", "a\\b"},
	}
	for _, c := range bad {
		if _, _, err := CheckTarget(c.parent, c.dir); err == nil {
			t.Errorf("CheckTarget(%q,%q) 应当拒绝", c.parent, c.dir)
		}
	}
}

func TestBackupNameAndMatch(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	name := BackupName("dist", now)
	if name != "bak_dist_20261216.tar.gz" {
		t.Fatalf("副本名不对: %s", name)
	}
	if !IsBackupOf(name, "dist") {
		t.Error("应当识别为 dist 的副本")
	}
	if IsBackupOf(name, "web") {
		t.Error("不应识别为 web 的副本")
	}
	for _, n := range []string{"bak_dist_2026121.tar.gz", "bak_dist_20261216.zip", "bak_dist_20261216.tar.gz_bak"} {
		if IsBackupOf(n, "dist") {
			t.Errorf("%s 不应识别为副本", n)
		}
	}
}

func TestInspectZipStripsJunkAndExtracts(t *testing.T) {
	zp := makeZip(t, []zipItem{
		{name: "dist/", isDir: true},
		{name: "dist/index.html", content: "hello"},
		{name: "dist/assets/app.js", content: "js"},
		{name: "__MACOSX/._index.html", content: "junk"},
		{name: ".DS_Store", content: "junk"},
		{name: "dist/.DS_Store", content: "junk"},
	})
	plan, err := InspectZip(zp, "dist")
	if err != nil {
		t.Fatalf("InspectZip 失败: %v", err)
	}
	if plan.TopDir != "dist" || plan.Files != 2 || plan.Dirs != 1 {
		t.Errorf("解析结果不对: %+v", plan)
	}
	if len(plan.RemovedDirs) != 1 || plan.RemovedDirs[0] != "__MACOSX" {
		t.Errorf("应当剥离 __MACOSX: %+v", plan.RemovedDirs)
	}
	dest := t.TempDir()
	if err := ExtractZip(zp, dest, plan); err != nil {
		t.Fatalf("ExtractZip 失败: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "dist", "assets", "app.js"))
	if err != nil || string(got) != "js" {
		t.Errorf("解压内容不对: %q err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dest, "__MACOSX")); !os.IsNotExist(err) {
		t.Error("垃圾目录不应被解压")
	}
	if _, err := os.Stat(filepath.Join(dest, "dist", ".DS_Store")); !os.IsNotExist(err) {
		t.Error("垃圾文件不应被解压")
	}
}

func TestInspectZipRenamesTargetDir(t *testing.T) {
	zp := makeZip(t, []zipItem{
		{name: "build/index.html", content: "x"},
	})
	plan, err := InspectZip(zp, "dist")
	if err != nil {
		t.Fatalf("单个顶级目录应当允许并重命名: %v", err)
	}
	if plan.TopDir != "build" {
		t.Errorf("TopDir 应为 build: %+v", plan)
	}
}

func TestInspectZipRejectsRootFiles(t *testing.T) {
	zp := makeZip(t, []zipItem{
		{name: "index.html", content: "x"},
		{name: "dist/app.js", content: "y"},
	})
	if _, err := InspectZip(zp, "dist"); err == nil || !strings.Contains(err.Error(), "根目录") {
		t.Fatalf("根目录散落文件应当拒绝: %v", err)
	}
}

func TestInspectZipMultipleTopDirs(t *testing.T) {
	zp := makeZip(t, []zipItem{
		{name: "dist/a.js", content: "a"},
		{name: "src/b.js", content: "b"},
	})
	if _, err := InspectZip(zp, "web"); err == nil || !strings.Contains(err.Error(), "多个顶级目录") {
		t.Fatalf("多顶级目录且无同名目标应当拒绝: %v", err)
	}
	plan, err := InspectZip(zp, "dist")
	if err != nil {
		t.Fatalf("有同名目标时应当选中并剥离其他目录: %v", err)
	}
	if plan.TopDir != "dist" || len(plan.RemovedDirs) != 1 || plan.RemovedDirs[0] != "src" {
		t.Errorf("应当选 dist 并剥离 src: %+v", plan)
	}
}

func TestInspectZipRejectsUnsafeEntries(t *testing.T) {
	cases := [][]zipItem{
		{{name: "../evil.txt", content: "x"}},
		{{name: "/abs/evil.txt", content: "x"}},
		{{name: "C:/evil.txt", content: "x"}},
	}
	for _, items := range cases {
		zp := makeZip(t, items)
		if _, err := InspectZip(zp, "dist"); err == nil {
			t.Errorf("危险路径应当拒绝: %+v", items)
		}
	}
}

func TestInspectZipGBKName(t *testing.T) {
	// "中文.txt" 的 GBK 字节。
	gbk := string([]byte{0xD6, 0xD0, 0xCE, 0xC4, 0x2E, 0x74, 0x78, 0x74})
	zp := makeZip(t, []zipItem{
		{name: "dist/" + gbk, content: "ok", nonUTF8: true},
	})
	plan, err := InspectZip(zp, "dist")
	if err != nil {
		t.Fatalf("GBK 文件名应当兼容: %v", err)
	}
	dest := t.TempDir()
	if err := ExtractZip(zp, dest, plan); err != nil {
		t.Fatalf("解压 GBK 名失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "dist", "中文.txt")); err != nil {
		t.Errorf("应当解压为 UTF-8 文件名 中文.txt: %v", err)
	}
}

func TestTarGzRoundTripAndVerify(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "dist", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "dist", "index.html"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "dist", "assets", "app.js"), []byte("js"), 0o644); err != nil {
		t.Fatal(err)
	}
	treeCount, err := CountTree(filepath.Join(src, "dist"))
	if err != nil {
		t.Fatal(err)
	}
	bak := filepath.Join(src, "bak.tar.gz")
	n, err := TarGzDir(filepath.Join(src, "dist"), bak, "dist")
	if err != nil {
		t.Fatalf("TarGzDir 失败: %v", err)
	}
	if n != treeCount {
		t.Errorf("打包条目数 %d 与目录统计 %d 不一致", n, treeCount)
	}
	vn, err := VerifyTarGz(bak, "dist")
	if err != nil || vn != n {
		t.Fatalf("VerifyTarGz 失败: n=%d err=%v", vn, err)
	}
	dest := t.TempDir()
	if _, err := ExtractTarGz(bak, dest, "dist"); err != nil {
		t.Fatalf("ExtractTarGz 失败: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "dist", "assets", "app.js"))
	if err != nil || string(got) != "js" {
		t.Errorf("回退解压内容不对: %q err=%v", got, err)
	}
}

func TestVerifyTarGzRejectsCorrupt(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "dist/a.txt", Typeflag: tar.TypeReg, Mode: 0o644, Size: 5})
	_, _ = tw.Write([]byte("hello"))
	_ = tw.Close()
	_ = gz.Close()
	b := buf.Bytes()
	p := filepath.Join(t.TempDir(), "bad.tar.gz")
	if err := os.WriteFile(p, b[:len(b)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTarGz(p, "dist"); err == nil {
		t.Fatal("截断的历史副本应当校验失败")
	}
}

func TestInspectZipRejectsEmptyPackageDir(t *testing.T) {
	zp := makeZip(t, []zipItem{{name: "dist/", isDir: true}})
	if _, err := InspectZip(zp, "dist"); err == nil || !strings.Contains(err.Error(), "不能为空") {
		t.Fatalf("只有目录条目的空 zip 应当拒绝: %v", err)
	}
}
