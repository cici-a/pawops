package scriptop

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"paw/internal/module"
	"paw/internal/proto"
)

func ops(t *testing.T, dir string) *Ops {
	t.Helper()
	return New(module.Whitelist{
		Read:      []string{dir},
		Write:     []string{dir},
		ScriptDir: filepath.Join(dir, "managed"),
	})
}

func TestPutWritesScript(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()

	content := "#!/bin/sh\necho hi\n"
	out, err := o.Put(ctx, proto.ScriptPutIn{
		ScriptID: "scr_1", Content: content, SHA256: sha256Hex([]byte(content)),
	})
	if err != nil {
		t.Fatalf("Put 失败: %v", err)
	}
	if out.Bytes != len(content) {
		t.Errorf("字节数不对: %d", out.Bytes)
	}

	got, err := os.ReadFile(out.Path)
	if err != nil {
		t.Fatalf("读回脚本失败: %v", err)
	}
	if string(got) != content {
		t.Errorf("内容不对: %q", got)
	}
}

func TestPutRejectsWrongSHA(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)

	if _, err := o.Put(context.Background(), proto.ScriptPutIn{
		ScriptID: "scr_1", Content: "echo hi", SHA256: "deadbeef",
	}); err == nil {
		t.Fatal("sha256 不一致必须被拒")
	}
}

func TestPutRequiresScriptDir(t *testing.T) {
	o := New(module.Whitelist{Write: []string{t.TempDir()}})

	if _, err := o.Put(context.Background(), proto.ScriptPutIn{
		ScriptID: "scr_1", Content: "echo hi",
	}); err == nil {
		t.Fatal("没配 managedScriptDir 时应当报错")
	}
}

func TestScriptIDIsSanitized(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)

	if _, err := o.Put(context.Background(), proto.ScriptPutIn{
		ScriptID: "../../evil", Content: "echo hi",
	}); err == nil {
		t.Fatal("含路径穿越字符的 scriptId 必须被拒")
	}
}

func TestExecuteChecksSHA(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("脚本执行用 /bin/sh，Windows 上不验")
	}

	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()

	content := "echo hello-from-script\n"
	if _, err := o.Put(ctx, proto.ScriptPutIn{
		ScriptID: "scr_1", Content: content, SHA256: sha256Hex([]byte(content)),
	}); err != nil {
		t.Fatal(err)
	}

	// sha256 对不上必须拒绝执行。
	if _, err := o.Execute(ctx, proto.ScriptExecuteIn{
		ScriptID: "scr_1", SHA256: "deadbeef",
	}); err == nil {
		t.Fatal("节点上的脚本与 CP 不一致时必须拒绝执行")
	}

	out, err := o.Execute(ctx, proto.ScriptExecuteIn{
		ScriptID: "scr_1", SHA256: sha256Hex([]byte(content)),
	})
	if err != nil {
		t.Fatalf("Execute 失败: %v", err)
	}
	if !strings.Contains(out.Stdout, "hello-from-script") {
		t.Errorf("stdout 不对: %q", out.Stdout)
	}
	if out.LogPath == "" {
		t.Error("执行后应当落日志")
	}
}

func TestReadOutsideReadRootsRejected(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)

	if _, err := o.Read(context.Background(), proto.ScriptReadIn{Path: "/etc/passwd"}); err == nil {
		t.Fatal("paths.read 外的路径必须被拒")
	}
}

func TestReadReturnsContentAndSHA(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)

	path := filepath.Join(dir, "a.sh")
	content := "echo hi\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := o.Read(context.Background(), proto.ScriptReadIn{Path: path})
	if err != nil {
		t.Fatalf("Read 失败: %v", err)
	}
	if out.Content != content {
		t.Errorf("内容不对: %q", out.Content)
	}
	if out.SHA256 != sha256Hex([]byte(content)) {
		t.Errorf("sha256 不对: %s", out.SHA256)
	}
}
