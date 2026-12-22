package fileop

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"paw/internal/module"
	"paw/internal/proto"
)

func ops(t *testing.T, dir string) *Ops {
	t.Helper()
	return New(module.Whitelist{Read: []string{dir}, Write: []string{dir}})
}

func sha(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// upload 走完整的三步：open → chunk → commit。
func upload(t *testing.T, o *Ops, sess, target string, data []byte, keep int) proto.FileUploadCommitOut {
	t.Helper()
	ctx := context.Background()
	if _, err := o.Open(ctx, proto.FileUploadOpenIn{Session: sess, Path: target}); err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	if _, err := o.Chunk(ctx, proto.FileUploadChunkIn{
		Session: sess, Path: target, Offset: 0, Data: base64.StdEncoding.EncodeToString(data),
	}); err != nil {
		t.Fatalf("Chunk 失败: %v", err)
	}
	out, err := o.Commit(ctx, proto.FileUploadCommitIn{Session: sess, Path: target, SHA256: sha(data), Keep: keep})
	if err != nil {
		t.Fatalf("Commit 失败: %v", err)
	}
	return out
}

func TestProbeAndUploadNewFile(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	target := filepath.Join(dir, "app.conf")

	p, err := o.Probe(ctx, proto.FileProbeIn{Path: target})
	if err != nil {
		t.Fatalf("Probe 失败: %v", err)
	}
	if p.Exists {
		t.Error("目标还不存在，Exists 应为 false")
	}

	out := upload(t, o, "sess1", target, []byte("v1"), 5)
	if out.Skipped || out.Replaced || out.Backup != "" {
		t.Errorf("首次上传不该跳过/覆盖/备份: %+v", out)
	}
	if out.Size != 2 || out.SHA256 != sha([]byte("v1")) {
		t.Errorf("返回的大小或摘要不对: %+v", out)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "v1" {
		t.Errorf("目标内容不对: %q", got)
	}

	p, err = o.Probe(ctx, proto.FileProbeIn{Path: target})
	if err != nil || !p.Exists || p.SHA256 != sha([]byte("v1")) {
		t.Errorf("Probe 应看到刚传的文件: %+v err=%v", p, err)
	}
}

// 幂等：同样内容再传一次，直接跳过，不产生副本。
func TestUploadSameContentIsSkipped(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	target := filepath.Join(dir, "app.conf")
	upload(t, o, "s1", target, []byte("v1"), 5)

	out := upload(t, o, "s2", target, []byte("v1"), 5)
	if !out.Skipped {
		t.Fatalf("同内容再传应当跳过: %+v", out)
	}
	if out.Message == "" {
		t.Error("跳过时必须给提示信息")
	}
	list, err := listBackups(dir, "app.conf")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Errorf("跳过的上传不该产生副本: %+v", list)
	}
}

// 覆盖：第一次覆盖建当天副本，同一天再覆盖不建新副本。
func TestOverwriteBacksUpOncePerDay(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	target := filepath.Join(dir, "app.conf")
	upload(t, o, "s1", target, []byte("v1"), 5)

	out := upload(t, o, "s2", target, []byte("v2"), 5)
	if out.Skipped || !out.Replaced {
		t.Fatalf("第二次上传应覆盖: %+v", out)
	}
	wantName := "bak_app.conf_" + time.Now().Format(dateLayout)
	if out.Backup != wantName {
		t.Errorf("当天副本名应为 %s，实际 %q", wantName, out.Backup)
	}
	bak, err := os.ReadFile(filepath.Join(dir, wantName))
	if err != nil {
		t.Fatalf("读副本失败: %v", err)
	}
	if string(bak) != "v1" {
		t.Errorf("副本内容应为覆盖前的 v1，实际 %q", bak)
	}

	// 同一天再覆盖：不再新建副本，副本内容保持 v1。
	out2 := upload(t, o, "s3", target, []byte("v3"), 5)
	if out2.Backup != "" {
		t.Errorf("当天已有副本时不该再建副本: %+v", out2)
	}
	bak, _ = os.ReadFile(filepath.Join(dir, wantName))
	if string(bak) != "v1" {
		t.Errorf("当天副本不该被改写，实际 %q", bak)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "v3" {
		t.Errorf("目标应为 v3，实际 %q", got)
	}
}

// 保留数量：建新副本后把最旧的裁掉。
func TestBackupRetentionPrunesOldest(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	target := filepath.Join(dir, "app.conf")
	upload(t, o, "s1", target, []byte("v1"), 2)

	// 预置两个更旧的副本。
	for _, name := range []string{"bak_app.conf_20260101", "bak_app.conf_20260102"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	out := upload(t, o, "s2", target, []byte("v2"), 2)
	names := []string{}
	for _, b := range out.Backups {
		names = append(names, b.Name)
	}
	if len(names) != 2 {
		t.Fatalf("保留 2 个副本，实际 %v", names)
	}
	if names[0] != "bak_app.conf_"+time.Now().Format(dateLayout) || names[1] != "bak_app.conf_20260102" {
		t.Errorf("应保留最新两个，实际 %v", names)
	}
	if _, err := os.Stat(filepath.Join(dir, "bak_app.conf_20260101")); !os.IsNotExist(err) {
		t.Error("最旧的副本应被删掉")
	}
}

// 回退：列出副本、选一个回退，目标内容回到该副本；当前版本按同规则留副本。
func TestBackupsAndRestore(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	target := filepath.Join(dir, "app.conf")

	// 预置两份历史副本（不同日期）。
	if err := os.WriteFile(filepath.Join(dir, "bak_app.conf_20260101"), []byte("old-1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bak_app.conf_20260102"), []byte("old-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("current"), 0o600); err != nil {
		t.Fatal(err)
	}

	bs, err := o.Backups(ctx, proto.FileBackupsIn{Path: target})
	if err != nil {
		t.Fatalf("列副本失败: %v", err)
	}
	if len(bs.Backups) != 2 || bs.Backups[0].Name != "bak_app.conf_20260102" {
		t.Fatalf("副本列表不对（应新的在前）: %+v", bs.Backups)
	}

	out, err := o.Restore(ctx, proto.FileRestoreIn{Path: target, Backup: "bak_app.conf_20260101", Keep: 5})
	if err != nil {
		t.Fatalf("回退失败: %v", err)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old-1" {
		t.Errorf("回退后内容应为 old-1，实际 %q", got)
	}
	if out.BackupCreated != "bak_app.conf_"+time.Now().Format(dateLayout) {
		t.Errorf("回退前应先把当前版本留成当天副本: %+v", out)
	}
	cur, _ := os.ReadFile(filepath.Join(dir, out.BackupCreated))
	if string(cur) != "current" {
		t.Errorf("当天副本应保存回退前的 current，实际 %q", cur)
	}
	if len(out.Backups) != 3 {
		t.Errorf("回退后应能看到 3 份副本，实际 %d", len(out.Backups))
	}

	// 不属于这个目标的副本名要拒。
	if _, err := o.Restore(ctx, proto.FileRestoreIn{Path: target, Backup: "bak_other_20260101"}); err == nil {
		t.Error("别的文件的副本名应当被拒")
	}
	if _, err := o.Restore(ctx, proto.FileRestoreIn{Path: target, Backup: "../bak_app.conf_20260101"}); err == nil {
		t.Error("带目录的副本名应当被拒")
	}
}

// commit 时 sha256 对不上：目标文件保持原样。
func TestCommitRejectsBadSHA(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	target := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := o.Open(ctx, proto.FileUploadOpenIn{Session: "s1", Path: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Chunk(ctx, proto.FileUploadChunkIn{
		Session: "s1", Path: target, Offset: 0, Data: base64.StdEncoding.EncodeToString([]byte("new")),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Commit(ctx, proto.FileUploadCommitIn{Session: "s1", Path: target, SHA256: sha([]byte("别的"))}); err == nil {
		t.Error("sha256 不一致时 commit 应当报错")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old" {
		t.Errorf("commit 失败后目标不该被改: %q", got)
	}
}

// 写白名单外的路径：probe/open 直接拒。
func TestWriteOutsideWhitelistDenied(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "up")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	o := New(module.Whitelist{Write: []string{dir}})
	ctx := context.Background()
	outside := filepath.Join(root, "elsewhere.conf")

	if _, err := o.Probe(ctx, proto.FileProbeIn{Path: outside}); err == nil {
		t.Error("白名单外的路径 probe 应当被拒")
	}
	if _, err := o.Open(ctx, proto.FileUploadOpenIn{Session: "s1", Path: outside}); err == nil {
		t.Error("白名单外的路径 open 应当被拒")
	}
	if _, err := o.Probe(ctx, proto.FileProbeIn{Path: dir + string(filepath.Separator) + ".." + string(filepath.Separator) + "up" + string(filepath.Separator) + "x"}); err == nil {
		t.Error(`带 ".." 的路径应当被拒`)
	}
}

// 读白名单外的路径：stat/read 直接拒。
func TestReadOutsideWhitelistDenied(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "rd")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	o := New(module.Whitelist{Read: []string{dir}})
	ctx := context.Background()

	if _, err := o.Stat(ctx, proto.FileStatIn{Path: secret}); err == nil {
		t.Error("白名单外的文件 stat 应当被拒")
	}
	if _, err := o.Read(ctx, proto.FileReadIn{Path: secret}); err == nil {
		t.Error("白名单外的文件 read 应当被拒")
	}
}

// 下载读：按偏移分块读，最后一块 EOF=true。
func TestStatAndReadChunks(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	path := filepath.Join(dir, "data.bin")
	data := []byte("0123456789")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := o.Stat(ctx, proto.FileStatIn{Path: path})
	if err != nil {
		t.Fatalf("Stat 失败: %v", err)
	}
	if st.Size != int64(len(data)) || st.SHA256 != sha(data) {
		t.Errorf("Stat 结果不对: %+v", st)
	}

	var got []byte
	offset := int64(0)
	for {
		out, err := o.Read(ctx, proto.FileReadIn{Path: path, Offset: offset, Length: 4})
		if err != nil {
			t.Fatalf("Read 失败: %v", err)
		}
		b, err := base64.StdEncoding.DecodeString(out.Data)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, b...)
		offset += int64(len(b))
		if out.EOF {
			break
		}
	}
	if string(got) != string(data) {
		t.Errorf("分块读出来的内容不对: %q", got)
	}
}

// abort 后临时文件被删，目标文件不受影响。
func TestAbortRemovesTemp(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	target := filepath.Join(dir, "app.conf")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Open(ctx, proto.FileUploadOpenIn{Session: "s9", Path: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Abort(ctx, proto.FileUploadAbortIn{Session: "s9", Path: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".paw-file-s9.part")); !os.IsNotExist(err) {
		t.Error("abort 后临时文件应被删掉")
	}
	got, _ := os.ReadFile(target)
	if string(got) != "old" {
		t.Errorf("abort 后目标文件不该变: %q", got)
	}
}

// 本地攻击者预置/替换临时文件为符号链接时，Open/Chunk 不能跟随链接写目标文件。
func TestUploadTempSymlinkIsRejected(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	victim := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "app.conf")
	tmp := filepath.Join(dir, ".paw-file-sym.part")
	if err := os.Symlink(victim, tmp); err != nil {
		t.Skipf("这个平台建不了符号链接，跳过: %v", err)
	}

	if _, err := o.Open(ctx, proto.FileUploadOpenIn{Session: "sym", Path: target}); err != nil {
		t.Fatalf("Open 应当删掉旧符号链接并新建普通临时文件: %v", err)
	}
	// Open 后把临时文件再次换成指向 victim 的符号链接，Chunk 必须拒绝。
	if err := os.Remove(tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, tmp); err != nil {
		t.Skipf("这个平台建不了符号链接，跳过: %v", err)
	}
	if _, err := o.Chunk(ctx, proto.FileUploadChunkIn{
		Session: "sym", Path: target, Offset: 0,
		Data: base64.StdEncoding.EncodeToString([]byte("evil")),
	}); err == nil {
		t.Fatal("Chunk 不能跟随符号链接写入")
	}
	got, _ := os.ReadFile(victim)
	if string(got) != "keep" {
		t.Errorf("victim 被改写了: %q", got)
	}
}

func TestUploadAndRestorePreserveTargetMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 权限位语义不同")
	}
	dir := t.TempDir()
	o := ops(t, dir)
	ctx := context.Background()
	target := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(target, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	out := upload(t, o, "s1", target, []byte("v2"), 5)
	if out.Backup == "" {
		t.Fatalf("覆盖前应有备份: %+v", out)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("上传后权限应保持 0755，实际 %o", info.Mode().Perm())
	}
	if _, err := o.Restore(ctx, proto.FileRestoreIn{Path: target, Backup: out.Backup, Keep: 5}); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o755 {
		t.Errorf("回退后权限应保持 0755，实际 %o", info.Mode().Perm())
	}
}

func TestOpenCleansStalePartsOnly(t *testing.T) {
	dir := t.TempDir()
	o := ops(t, dir)
	target := filepath.Join(dir, "app.conf")
	old := filepath.Join(dir, ".paw-file-old.part")
	fresh := filepath.Join(dir, ".paw-file-fresh.part")
	other := filepath.Join(dir, ".paw-file-old.keep")
	for _, p := range []string{old, fresh, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := time.Now().Add(-48 * time.Hour)
	for _, p := range []string{old, other} {
		if err := os.Chtimes(p, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := o.Open(context.Background(), proto.FileUploadOpenIn{Session: "new", Path: target}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Errorf("超过 24h 的 .part 应被清理: %v", err)
	}
	for _, p := range []string{fresh, other} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s 不应被清理: %v", p, err)
		}
	}
}
