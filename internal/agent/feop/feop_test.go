package feop

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/agent/poll"
	"paw/internal/core/fearchive"
	"paw/internal/module"
	"paw/internal/proto"
)

type testZipItem struct {
	name    string
	content string
}

func zipBytes(t *testing.T, items []testZipItem) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, it := range items {
		w, err := zw.Create(it.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(it.content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func shaOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type rig struct {
	t       *testing.T
	ops     *Ops
	parent  string
	dir     string
	state   string
	session int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	root := t.TempDir()
	parent := filepath.Join(root, "web")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	statePath := filepath.Join(root, "agent.json")
	// 预置 secret，验证写配置不会把它冲掉。
	if err := poll.SaveState(statePath, poll.State{CP: "https://x", Secret: "sec-keep-me"}); err != nil {
		t.Fatal(err)
	}
	return &rig{
		t:      t,
		ops:    New(module.Whitelist{Write: []string{parent}}, statePath),
		parent: parent,
		dir:    "dist",
		state:  statePath,
	}
}

func (r *rig) deploy(zb []byte, keep int, zipName string) (proto.FeDeployOut, error) {
	r.t.Helper()
	r.session++
	sess := "sess" + string(rune('a'+r.session))
	ctx := context.Background()
	if _, err := r.ops.UploadOpen(ctx, proto.FeUploadOpenIn{Session: sess, Path: r.parent, Dir: r.dir}); err != nil {
		r.t.Fatalf("UploadOpen 失败: %v", err)
	}
	for off := 0; off < len(zb); off += 512 * 1024 {
		end := off + 512*1024
		if end > len(zb) {
			end = len(zb)
		}
		if _, err := r.ops.UploadChunk(ctx, proto.FeUploadChunkIn{
			Session: sess, Path: r.parent, Dir: r.dir, Offset: int64(off),
			Data: base64.StdEncoding.EncodeToString(zb[off:end]),
		}); err != nil {
			r.t.Fatalf("UploadChunk 失败: %v", err)
		}
	}
	return r.ops.Deploy(ctx, proto.FeDeployIn{
		Session: sess, Path: r.parent, Dir: r.dir,
		SHA256: shaOf(zb), ZipName: zipName, ZipSize: int64(len(zb)),
		Keep: keep, Operator: "tester",
	})
}

func (r *rig) targetFile(name string) string {
	return filepath.Join(r.parent, r.dir, name)
}

func TestDeployFirstThenOverwriteBackupOncePerDay(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	out, err := r.deploy(v1, 5, "v1.zip")
	if err != nil {
		t.Fatalf("首次上线失败: %v", err)
	}
	if out.Backup != "" || out.BackupCreated || out.Renamed || out.TopDir != "dist" {
		t.Errorf("首次上线不该备份/重命名: %+v", out)
	}
	got, err := os.ReadFile(r.targetFile("index.html"))
	if err != nil || string(got) != "v1" {
		t.Fatalf("目标内容不对: %q err=%v", got, err)
	}
	if len(out.Backups) != 0 {
		t.Errorf("首次上线不该有历史副本: %+v", out.Backups)
	}
	// 自动加入配置清单。
	cfg, err := r.ops.ConfigList(context.Background(), proto.FeConfigListIn{})
	realParent, _ := filepath.EvalSymlinks(r.parent)
	if err != nil || len(cfg.Items) != 1 || cfg.Items[0].Path != realParent || cfg.Items[0].Dir != r.dir {
		t.Fatalf("上线后应自动加入配置清单: %+v err=%v", cfg, err)
	}

	// v2：zip 里顶层目录名是 build，需要重命名；并生成当天历史副本。
	v2 := zipBytes(t, []testZipItem{{name: "build/index.html", content: "v2"}})
	out2, err := r.deploy(v2, 5, "v2.zip")
	if err != nil {
		t.Fatalf("第二次上线失败: %v", err)
	}
	if !out2.Renamed || out2.TopDir != "build" {
		t.Errorf("应当标记重命名: %+v", out2)
	}
	if !out2.BackupCreated || !strings.HasPrefix(out2.Backup, "bak_dist_") || !strings.HasSuffix(out2.Backup, ".tar.gz") {
		t.Errorf("第二次上线应新建当天副本: %+v", out2)
	}
	got, _ = os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v2" {
		t.Errorf("v2 内容不对: %q", got)
	}
	// _bak 里应保留旧版本 v1（双重保障）。
	bakFile := filepath.Join(r.parent, ".paw-fe", "backups", "dist_bak", "index.html")
	got, err = os.ReadFile(bakFile)
	if err != nil || string(got) != "v1" {
		t.Errorf("_bak 应保存 v1: %q err=%v", got, err)
	}
	// 历史副本应能解压出 v1。
	dest := t.TempDir()
	if _, err := fearchive.ExtractTarGz(filepath.Join(r.parent, ".paw-fe", "backups", out2.Backup), dest, "dist"); err != nil {
		t.Fatalf("解压历史副本失败: %v", err)
	}
	got, _ = os.ReadFile(filepath.Join(dest, "dist", "index.html"))
	if string(got) != "v1" {
		t.Errorf("历史副本应包含 v1: %q", got)
	}

	// v3 同一天：跳过备份，不新建副本，_bak 更新为 v2。
	v3 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v3"}})
	out3, err := r.deploy(v3, 5, "v3.zip")
	if err != nil {
		t.Fatalf("第三次上线失败: %v", err)
	}
	if out3.BackupCreated {
		t.Errorf("同一天后续上线应跳过备份: %+v", out3)
	}
	if out3.Backup != out2.Backup {
		t.Errorf("当天副本名应保持不变: %q vs %q", out3.Backup, out2.Backup)
	}
	if len(out3.Backups) != 1 {
		t.Errorf("同一天应只有一份历史副本: %+v", out3.Backups)
	}
	got, _ = os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v3" {
		t.Errorf("v3 内容不对: %q", got)
	}
	got, _ = os.ReadFile(bakFile)
	if string(got) != "v2" {
		t.Errorf("_bak 应更新为 v2: %q", got)
	}
}

func TestDeployRemovesExtraDirs(t *testing.T) {
	r := newRig(t)
	zb := zipBytes(t, []testZipItem{
		{name: "dist/index.html", content: "ok"},
		{name: "__MACOSX/._index.html", content: "junk"},
		{name: ".DS_Store", content: "junk"},
	})
	out, err := r.deploy(zb, 5, "a.zip")
	if err != nil {
		t.Fatalf("上线失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.parent, r.dir, "index.html")); err != nil {
		t.Fatalf("目标文件缺失: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.parent, r.dir, "__MACOSX")); !os.IsNotExist(err) {
		t.Error("__MACOSX 不应被解压")
	}
	if _, err := os.Stat(filepath.Join(r.parent, r.dir, ".DS_Store")); !os.IsNotExist(err) {
		t.Error(".DS_Store 不应被解压")
	}
	if len(out.Removed) == 0 {
		t.Errorf("应当报告已删除的多余项: %+v", out.Removed)
	}
}

func TestDeployRejectsInvalidZipKeepsTarget(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	bad := zipBytes(t, []testZipItem{{name: "index.html", content: "root-file"}})
	if _, err := r.deploy(bad, 5, "bad.zip"); err == nil {
		t.Fatal("根目录散落文件应当拒绝")
	}
	got, _ := os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v1" {
		t.Errorf("拒绝后目标不应变化: %q", got)
	}
	if _, err := os.Stat(filepath.Join(r.parent, ".paw-fe", "backups", "dist_bak")); !os.IsNotExist(err) {
		t.Error("校验失败不应移动目标目录")
	}
}

func TestDeployCorruptTodayBackupAbortsBeforeSwap(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	backupsDir := filepath.Join(r.parent, ".paw-fe", "backups")
	badName := fearchive.BackupName(r.dir, time.Now())
	if err := os.WriteFile(filepath.Join(backupsDir, badName), []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 上传入口先强校验备份：当天副本损坏/不可信时在 UploadOpen 就拒绝上传。
	if _, err := r.ops.UploadOpen(context.Background(), proto.FeUploadOpenIn{Session: "badbackup", Path: r.parent, Dir: r.dir}); err == nil {
		t.Fatal("当天副本损坏时应当拒绝上传")
	}
	got, _ := os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v1" {
		t.Errorf("拒绝后目标不应变化: %q", got)
	}
}

func TestKeepPrunesOldBackups(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	backupsDir := filepath.Join(r.parent, ".paw-fe", "backups")
	old := []string{"bak_dist_20260101.tar.gz", "bak_dist_20260102.tar.gz", "bak_dist_20260103.tar.gz"}
	for _, n := range old {
		if err := os.WriteFile(filepath.Join(backupsDir, n), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := markBackupGenerated(backupsDir, n); err != nil {
			t.Fatal(err)
		}
	}
	v2 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v2"}})
	out, err := r.deploy(v2, 2, "v2.zip")
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Backups) != 2 {
		t.Fatalf("keep=2 应只保留 2 份: %+v", out.Backups)
	}
	if out.Backups[0].Name != out.Backup || out.Backups[1].Name != "bak_dist_20260103.tar.gz" {
		t.Errorf("应保留最新副本与最新的旧副本: %+v", out.Backups)
	}
	if _, err := os.Stat(filepath.Join(backupsDir, "bak_dist_20260101.tar.gz")); !os.IsNotExist(err) {
		t.Error("最旧的副本应被清理")
	}
}

func TestRollbackOnlyLatestAndRestores(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	v2 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v2"}})
	out2, err := r.deploy(v2, 5, "v2.zip")
	if err != nil {
		t.Fatal(err)
	}
	// 造一份更旧的历史副本，验证只能回退最新一份。
	backupsDir := filepath.Join(r.parent, ".paw-fe", "backups")
	older := "bak_dist_20200101.tar.gz"
	if err := os.WriteFile(filepath.Join(backupsDir, older), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := r.ops.Rollback(ctx, proto.FeRollbackIn{Path: r.parent, Dir: r.dir, Backup: older, Operator: "tester"}); err == nil {
		t.Fatal("非最新历史副本应当拒绝回退")
	}
	rb, err := r.ops.Rollback(ctx, proto.FeRollbackIn{Path: r.parent, Dir: r.dir, Backup: out2.Backup, Operator: "tester"})
	if err != nil {
		t.Fatalf("回退失败: %v", err)
	}
	if rb.Backup != out2.Backup {
		t.Errorf("回退返回副本名不对: %+v", rb)
	}
	got, _ := os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v1" {
		t.Errorf("回退后应为 v1: %q", got)
	}
	// _rbak 应保留回退前的 v2（双重保障）。
	got, err = os.ReadFile(filepath.Join(backupsDir, "dist_rbak", "index.html"))
	if err != nil || string(got) != "v2" {
		t.Errorf("_rbak 应保存 v2: %q err=%v", got, err)
	}
	st, err := r.ops.State(ctx, proto.FeStateIn{Path: r.parent, Dir: r.dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Records) < 3 || st.Records[0].Action != "rollback" {
		t.Errorf("应记录回退操作: %+v", st.Records)
	}
	if st.Current.ZipSHA256 != "" {
		t.Errorf("回退后应清空当前 zip 摘要: %+v", st.Current)
	}
}

func TestSettingsAndConfigCRUD(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	s, err := r.ops.SettingsGet(ctx, proto.FeSettingsIn{})
	if err != nil || s.Keep != 5 {
		t.Fatalf("默认保留数量应为 5: %+v err=%v", s, err)
	}
	if _, err := r.ops.SettingsSet(ctx, proto.FeSettingsSetIn{Keep: 0}); err == nil {
		t.Error("keep=0 应当拒绝")
	}
	if _, err := r.ops.SettingsSet(ctx, proto.FeSettingsSetIn{Keep: 51}); err == nil {
		t.Error("keep=51 应当拒绝")
	}
	if s, err := r.ops.SettingsSet(ctx, proto.FeSettingsSetIn{Keep: 7}); err != nil || s.Keep != 7 {
		t.Fatalf("设置保留数量失败: %+v err=%v", s, err)
	}
	if s, _ := r.ops.SettingsGet(ctx, proto.FeSettingsIn{}); s.Keep != 7 {
		t.Errorf("读回保留数量应为 7: %+v", s)
	}

	a, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "site", Path: r.parent, Dir: "dist", Note: "主站"})
	if err != nil || a.Item.ID == "" {
		t.Fatalf("新增配置失败: %+v err=%v", a, err)
	}
	dup, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "site", Path: r.parent, Dir: "dist"})
	if err != nil || dup.Item.ID != a.Item.ID {
		t.Errorf("重复 path+dir 应返回已有配置: %+v err=%v", dup, err)
	}
	edited, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{ID: a.Item.ID, Mark: "site", Path: r.parent, Dir: "web", Note: "改名"})
	if err != nil || edited.Item.Dir != "web" || edited.Item.Note != "改名" {
		t.Errorf("修改配置失败: %+v err=%v", edited, err)
	}
	list, _ := r.ops.ConfigList(ctx, proto.FeConfigListIn{})
	if len(list.Items) != 1 || list.Items[0].Dir != "web" {
		t.Errorf("配置列表不对: %+v", list.Items)
	}
	if _, err := r.ops.ConfigDelete(ctx, proto.FeConfigDeleteIn{ID: a.Item.ID}); err != nil {
		t.Fatalf("删除配置失败: %v", err)
	}
	list, _ = r.ops.ConfigList(ctx, proto.FeConfigListIn{})
	if len(list.Items) != 0 {
		t.Errorf("删除后列表应为空: %+v", list.Items)
	}
	if _, err := r.ops.ConfigDelete(ctx, proto.FeConfigDeleteIn{ID: a.Item.ID}); err == nil {
		t.Error("删除不存在的配置应当报错")
	}

	st, err := poll.LoadState(r.state)
	if err != nil {
		t.Fatal(err)
	}
	if st.Secret != "sec-keep-me" {
		t.Errorf("写配置不应破坏 agent.json 的 secret: %+v", st)
	}
	if st.FeBackupKeep != 7 {
		t.Errorf("agent.json 应保存 feBackupKeep=7: %+v", st)
	}
}

func TestStateRejectsOutsideWhitelist(t *testing.T) {
	r := newRig(t)
	other := t.TempDir()
	if _, err := r.ops.State(context.Background(), proto.FeStateIn{Path: other, Dir: "dist"}); err == nil {
		t.Fatal("白名单外的路径应当拒绝")
	}
	if _, err := r.ops.State(context.Background(), proto.FeStateIn{Path: r.parent, Dir: "a/b"}); err == nil {
		t.Fatal("非法目录名应当拒绝")
	}
}

func TestDeployRejectsNonMCPBackupFile(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	backupsDir := filepath.Join(r.parent, ".paw-fe", "backups")
	if err := os.WriteFile(filepath.Join(backupsDir, "bak_dist_29991231.tar.gz"), []byte("fake"), 0o600); err != nil {
		t.Fatal(err)
	}
	// 上传入口强校验：非 MCP 备份文件在上传打开阶段就拒绝。
	_, err := r.ops.UploadOpen(context.Background(), proto.FeUploadOpenIn{Session: "nonmcp", Path: r.parent, Dir: r.dir})
	if err == nil || !strings.Contains(err.Error(), "备份文件已存在（非mcp生成）") {
		t.Fatalf("非 MCP 备份文件应当中断上传: %v", err)
	}
	got, _ := os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v1" {
		t.Errorf("中断后目标不应变化: %q", got)
	}
}

func TestDeployRejectsEmptyZipKeepsTarget(t *testing.T) {
	r := newRig(t)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	empty := zipBytes(t, []testZipItem{{name: "dist/", content: ""}})
	if _, err := r.deploy(empty, 5, "empty.zip"); err == nil {
		t.Fatal("空包应当被拒绝")
	}
	got, _ := os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v1" {
		t.Errorf("拒绝后目标不应变化: %q", got)
	}
}

func TestStateDoesNotCreateMetaDir(t *testing.T) {
	r := newRig(t)
	out, err := r.ops.State(context.Background(), proto.FeStateIn{Path: r.parent, Dir: r.dir})
	if err != nil {
		t.Fatal(err)
	}
	if out.LatestBackup != "" || len(out.Backups) != 0 {
		t.Errorf("未上线过的目标应返回空状态: %+v", out)
	}
	if _, err := os.Stat(filepath.Join(r.parent, ".paw-fe")); !os.IsNotExist(err) {
		t.Errorf("只读 State 不应创建 .paw-fe: %v", err)
	}
}

func TestConfigPutCanClearNoteByPath(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	realParent, _ := filepath.EvalSymlinks(r.parent)
	first, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "site", Path: r.parent, Dir: r.dir, Note: "初始备注"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Item.Note != "初始备注" {
		t.Fatalf("初始备注不对: %+v", first.Item)
	}
	cleared, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "site", Path: realParent, Dir: r.dir, Note: ""})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Item.Note != "" {
		t.Errorf("按 path+dir 更新应能清空备注: %+v", cleared.Item)
	}
}

func TestBeDirConfigIsolationAndUploadCreatesBackupBeforeChunks(t *testing.T) {
	r := newRig(t)
	r.ops = NewBeDir(module.Whitelist{Write: []string{r.parent}}, r.state)
	v1 := zipBytes(t, []testZipItem{{name: "dist/index.html", content: "v1"}})
	if _, err := r.deploy(v1, 5, "v1.zip"); err != nil {
		t.Fatal(err)
	}
	cfg, err := r.ops.ConfigList(context.Background(), proto.FeConfigListIn{})
	if err != nil || len(cfg.Items) != 1 {
		t.Fatalf("后端目录上线应写入 beDirConfigs: %+v err=%v", cfg, err)
	}
	feOps := New(module.Whitelist{Write: []string{r.parent}}, r.state)
	feCfg, err := feOps.ConfigList(context.Background(), proto.FeConfigListIn{})
	if err != nil || len(feCfg.Items) != 0 {
		t.Fatalf("后端目录配置不应写入 feConfigs: %+v err=%v", feCfg, err)
	}
	// 上传入口先强校验并创建当天备份；尚未写入任何分片时备份已存在。
	sess := "beupload1"
	if _, err := r.ops.UploadOpen(context.Background(), proto.FeUploadOpenIn{Session: sess, Path: r.parent, Dir: r.dir}); err != nil {
		t.Fatalf("UploadOpen 失败: %v", err)
	}
	backupName := fearchive.BackupName(r.dir, time.Now())
	if _, err := os.Stat(filepath.Join(r.parent, ".paw-fe", "backups", backupName)); err != nil {
		t.Fatalf("上传打开阶段应已创建备份: %v", err)
	}
	if _, err := r.ops.UploadAbort(context.Background(), proto.FeUploadAbortIn{Session: sess, Path: r.parent, Dir: r.dir}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(r.targetFile("index.html"))
	if string(got) != "v1" {
		t.Errorf("取消上传后目标不应变化: %q", got)
	}
}

func TestMarkValidationUniqueAndLegacyAutoAdd(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()

	// 新增必须带标识。
	if _, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Path: r.parent, Dir: "dist"}); err == nil {
		t.Fatal("缺标识应拒绝")
	}
	if _, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: strings.Repeat("x", 65), Path: r.parent, Dir: "dist"}); err == nil {
		t.Fatal("标识超过 64 字应拒绝")
	}
	a, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "Order-A", Path: r.parent, Dir: "dist"})
	if err != nil || a.Item.Mark != "Order-A" {
		t.Fatalf("新增标识配置失败: %+v err=%v", a, err)
	}
	// 同主机忽略大小写唯一。
	if _, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "order-a", Path: r.parent, Dir: "web2"}); err == nil {
		t.Fatal("同主机重复标识应拒绝")
	}
	// 不同标识可新增。
	b, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{Mark: "Order-B", Path: r.parent, Dir: "web2"})
	if err != nil || b.Item.Mark != "Order-B" {
		t.Fatalf("第二配置失败: %+v err=%v", b, err)
	}
	// 编辑改标识也要唯一。
	if _, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{ID: a.Item.ID, Mark: "order-b", Path: r.parent, Dir: "dist"}); err == nil {
		t.Fatal("编辑为冲突标识应拒绝")
	}
	// 编辑空标识应拒绝。
	if _, err := r.ops.ConfigPut(ctx, proto.FeConfigPutIn{ID: a.Item.ID, Mark: "", Path: r.parent, Dir: "dist"}); err == nil {
		t.Fatal("编辑空标识应拒绝")
	}
	// 旧配置无标识：自动入清单空标识保留，非空标识更新。
	st, err := poll.LoadState(r.state)
	if err != nil {
		t.Fatal(err)
	}
	st.FeConfigs = append(st.FeConfigs, proto.FeConfigItem{ID: "legacy1", Path: r.parent, Dir: "legacy"})
	if err := poll.SaveState(r.state, st); err != nil {
		t.Fatal(err)
	}
	if err := r.ops.ensureConfig(r.state, r.parent, "legacy", ""); err != nil {
		t.Fatalf("旧配置空标识自动入清单失败: %v", err)
	}
	list, _ := r.ops.ConfigList(ctx, proto.FeConfigListIn{})
	for _, it := range list.Items {
		if it.ID == "legacy1" && it.Mark != "" {
			t.Fatalf("空标识不应覆盖旧配置: %+v", it)
		}
	}
	if err := r.ops.ensureConfig(r.state, r.parent, "legacy", "legacy-mark"); err != nil {
		t.Fatalf("自动入清单补标识失败: %v", err)
	}
	list, _ = r.ops.ConfigList(ctx, proto.FeConfigListIn{})
	for _, it := range list.Items {
		if it.ID == "legacy1" && it.Mark != "legacy-mark" {
			t.Fatalf("非空标识应更新旧配置: %+v", it)
		}
	}
}
