package beop

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"paw/internal/agent/poll"
	"paw/internal/module"
	"paw/internal/proto"
)

type testRig struct {
	t        *testing.T
	ops      *Ops
	parent   string
	dir      string
	state    string
	calls    []string
	stopErr  error
	stopOut  string
	startErr func(call int) error
	startOut string
	startN   int
	sessN    int
}

func newTestRig(t *testing.T) *testRig {
	t.Helper()
	root := t.TempDir()
	parent := filepath.Join(root, "app")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"stop.sh", "start.sh"} {
		if err := os.WriteFile(filepath.Join(parent, s), []byte("#!/bin/bash\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	statePath := filepath.Join(root, "agent.json")
	if err := poll.SaveState(statePath, poll.State{CP: "https://x", Secret: "sec"}); err != nil {
		t.Fatal(err)
	}
	r := &testRig{t: t, parent: parent, dir: "app.jar", state: statePath}
	r.ops = New(module.Whitelist{Write: []string{parent}}, statePath)
	r.ops.runner = func(ctx context.Context, dir, script string) (string, error) {
		r.calls = append(r.calls, script)
		switch script {
		case "stop.sh":
			return r.stopOut, r.stopErr
		case "start.sh":
			r.startN++
			if r.startErr != nil {
				if err := r.startErr(r.startN); err != nil {
					return r.startOut, err
				}
			}
			return r.startOut, nil
		}
		return "", errors.New("unexpected script " + script)
	}
	return r
}

func (r *testRig) target() string { return filepath.Join(r.parent, r.dir) }

func (r *testRig) upload(content string) (proto.BeFileDeployOut, error) {
	r.t.Helper()
	ctx := context.Background()
	sz := int64(len(content))
	sum := sha256.Sum256([]byte(content))
	hexSum := hex.EncodeToString(sum[:])
	r.sessN++
	sess := "sess" + strconv.Itoa(r.sessN)
	if _, err := r.ops.UploadOpen(ctx, proto.BeFileUploadOpenIn{
		Session: sess, Path: r.parent, FileName: r.dir,
		StopScript: "stop.sh", StartScript: "start.sh", Size: sz,
	}); err != nil {
		return proto.BeFileDeployOut{}, err
	}
	if _, err := r.ops.UploadChunk(ctx, proto.BeFileUploadChunkIn{
		Session: sess, Path: r.parent, FileName: r.dir, Offset: 0,
		Data: base64.StdEncoding.EncodeToString([]byte(content)),
	}); err != nil {
		return proto.BeFileDeployOut{}, err
	}
	return r.ops.Deploy(ctx, proto.BeFileDeployIn{
		Session: sess, Path: r.parent, FileName: r.dir,
		Size: sz, SHA256: hexSum, Operator: "tester",
	})
}

func TestFileDeployBackupSizeAndRollback(t *testing.T) {
	r := newTestRig(t)
	// 首次上线：无旧文件，无需备份；成功后 upsert 配置。
	out, err := r.upload("v1-content")
	if err != nil {
		t.Fatalf("首次上线失败: %v", err)
	}
	if out.Backup != "" || out.BackupCreated {
		t.Errorf("首次上线不应有备份: %+v", out)
	}
	if out.Config.ID == "" || out.Config.StopScript != "stop.sh" {
		t.Errorf("上线成功后应 upsert 配置: %+v", out.Config)
	}
	got, _ := os.ReadFile(r.target())
	if string(got) != "v1-content" {
		t.Fatalf("目标内容不对: %q", got)
	}
	// 第二次上线：创建当天备份，旧内容进入备份。
	out2, err := r.upload("v2-content")
	if err != nil {
		t.Fatalf("第二次上线失败: %v", err)
	}
	if !out2.BackupCreated || !strings.HasPrefix(out2.Backup, "app.jar_") {
		t.Errorf("第二次应新建当天备份: %+v", out2)
	}
	bak, err := os.ReadFile(filepath.Join(r.parent, out2.Backup))
	if err != nil || string(bak) != "v1-content" {
		t.Errorf("备份内容应为 v1: %q err=%v", bak, err)
	}
	// 第三次同一天：不新建备份，当前文件移入 _bak。
	out3, err := r.upload("v3-content")
	if err != nil {
		t.Fatalf("第三次上线失败: %v", err)
	}
	if out3.BackupCreated || out3.Backup != out2.Backup {
		t.Errorf("同一天不应重复备份: %+v", out3)
	}
	if b, _ := os.ReadFile(filepath.Join(r.parent, "app.jar_bak")); string(b) != "v2-content" {
		t.Errorf("_bak 应为 v2: %q", b)
	}
	// 回退：只能最新一份，恢复 v1，当前 v3 移入 _bak。
	rb, err := r.ops.Rollback(context.Background(), proto.BeFileRollbackIn{
		Path: r.parent, FileName: r.dir, Backup: out2.Backup, Operator: "tester",
	})
	if err != nil {
		t.Fatalf("回退失败: %v", err)
	}
	if len(rb.Backups) != 0 {
		t.Errorf("回退消费备份后列表应为空: %+v", rb.Backups)
	}
	got, _ = os.ReadFile(r.target())
	if string(got) != "v1-content" {
		t.Errorf("回退后内容应为 v1: %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(r.parent, "app.jar_bak")); string(b) != "v3-content" {
		t.Errorf("回退后 _bak 应为 v3: %q", b)
	}
	// 备份不存在：告警并中断，不调用脚本。
	before := len(r.calls)
	_, err = r.ops.Rollback(context.Background(), proto.BeFileRollbackIn{
		Path: r.parent, FileName: r.dir, Backup: out2.Backup,
	})
	if err == nil || !strings.Contains(err.Error(), "告警") {
		t.Fatalf("备份不存在应返回告警: %v", err)
	}
	if len(r.calls) != before {
		t.Errorf("备份不存在不应执行脚本: %v", r.calls[before:])
	}
}

func TestFileUploadSizeDeltaRejectedBeforeStop(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.upload("0123456789"); err != nil { // 10 bytes
		t.Fatal(err)
	}
	before := len(r.calls)
	_, err := r.upload("012345678901234") // 15 bytes: +50%
	if err == nil || !strings.Contains(err.Error(), "30%") {
		t.Fatalf("超过 30%% 应拒绝: %v", err)
	}
	if len(r.calls) != before {
		t.Errorf("大小校验失败不应执行停进程脚本: %v", r.calls[before:])
	}
	got, _ := os.ReadFile(r.target())
	if string(got) != "0123456789" {
		t.Errorf("拒绝后目标不应变化: %q", got)
	}
}

func TestFileNonGeneratedBackupRejected(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.upload("v1"); err != nil {
		t.Fatal(err)
	}
	// 当天同名备份已存在但不是本功能生成。
	backupName := backupNameFor(r.dir, time.Now())
	if err := os.WriteFile(filepath.Join(r.parent, backupName), []byte("manual"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := r.upload("v2")
	if err == nil || !strings.Contains(err.Error(), "非本功能生成") {
		t.Fatalf("非本功能生成备份应拒绝: %v", err)
	}
	got, _ := os.ReadFile(r.target())
	if string(got) != "v1" {
		t.Errorf("拒绝后目标不应变化: %q", got)
	}
}

func TestFileStopBenignAndRealFailure(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.upload("v1"); err != nil {
		t.Fatal(err)
	}
	// 进程不存在：停脚本失败视为成功。
	r.stopErr = errors.New("exit status 1")
	r.stopOut = "No such process"
	if _, err := r.upload("v2"); err != nil {
		t.Fatalf("进程不存在应视为停脚本成功: %v", err)
	}
	got, _ := os.ReadFile(r.target())
	if string(got) != "v2" {
		t.Errorf("目标应为 v2: %q", got)
	}
	// 其他异常：失败并尝试启动脚本恢复，目标不变。
	r.stopErr = errors.New("exit status 2")
	r.stopOut = "permission denied"
	r.calls = nil
	if _, err := r.upload("v3"); err == nil {
		t.Fatal("停脚本真实失败应中断")
	}
	got, _ = os.ReadFile(r.target())
	if string(got) != "v2" {
		t.Errorf("停脚本失败后目标不应变化: %q", got)
	}
	foundStart := false
	for _, c := range r.calls {
		if c == "start.sh" {
			foundStart = true
		}
	}
	if !foundStart {
		t.Errorf("停脚本真实失败应尝试启动脚本恢复: %v", r.calls)
	}
}

func TestFileStartFailureRollsBackAndAlerts(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.upload("v1"); err != nil {
		t.Fatal(err)
	}
	// 第一次启动失败，回滚旧文件并二次启动成功。
	r.startN = 0
	r.startErr = func(n int) error {
		if n == 1 {
			return errors.New("start failed")
		}
		return nil
	}
	_, err := r.upload("v2")
	if err == nil || strings.Contains(err.Error(), AlertMarker) {
		t.Fatalf("二次启动成功应返回普通错误而非重要告警: %v", err)
	}
	got, _ := os.ReadFile(r.target())
	if string(got) != "v1" {
		t.Errorf("启动失败应回滚到 v1: %q", got)
	}
	// 两次启动都失败：返回重要告警，目标仍回滚到 v1。
	r.startN = 0
	r.startErr = func(n int) error { return errors.New("start failed") }
	_, err = r.upload("v2")
	if err == nil || !strings.Contains(err.Error(), AlertMarker) {
		t.Fatalf("二次启动仍失败应返回重要告警: %v", err)
	}
	got, _ = os.ReadFile(r.target())
	if string(got) != "v1" {
		t.Errorf("重要告警后目标仍应为 v1: %q", got)
	}
}

func TestFileUploadAbortRestoresOldFile(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.upload("v1"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sess := "abort1"
	if _, err := r.ops.UploadOpen(ctx, proto.BeFileUploadOpenIn{
		Session: sess, Path: r.parent, FileName: r.dir,
		StopScript: "stop.sh", StartScript: "start.sh", Size: 2,
	}); err != nil {
		t.Fatal(err)
	}
	// 打开会话后目标已移入备份，取消应恢复并启动旧进程。
	if _, err := os.Stat(r.target()); !os.IsNotExist(err) {
		t.Errorf("上传中目标应暂时不存在: %v", err)
	}
	if _, err := r.ops.UploadAbort(ctx, proto.BeFileUploadAbortIn{Session: sess, Path: r.parent, FileName: r.dir}); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(r.target())
	if string(got) != "v1" {
		t.Errorf("取消上传应恢复 v1: %q", got)
	}
	backup := backupNameFor(r.dir, time.Now())
	if _, err := os.Stat(filepath.Join(r.parent, backup)); err != nil {
		t.Errorf("取消上传不应删除当天备份: %v", err)
	}
}

func TestBeFileConfigMarkValidation(t *testing.T) {
	r := newTestRig(t)
	ctx := context.Background()
	put := func(in proto.BeFileConfigPutIn) (proto.BeFileConfigPutOut, error) {
		return r.ops.ConfigPut(ctx, in)
	}
	base := proto.BeFileConfigPutIn{Path: r.parent, FileName: r.dir, StopScript: "stop.sh", StartScript: "start.sh"}
	if _, err := put(base); err == nil {
		t.Fatal("缺标识应拒绝")
	}
	base.Mark = "app-a"
	a, err := put(base)
	if err != nil || a.Item.Mark != "app-a" {
		t.Fatalf("新增单文件配置失败: %+v err=%v", a, err)
	}
	other := proto.BeFileConfigPutIn{Mark: "APP-A", Path: r.parent, FileName: "other.jar", StopScript: "stop.sh", StartScript: "start.sh"}
	if _, err := put(other); err == nil {
		t.Fatal("重复标识应拒绝")
	}
	other.Mark = "app-b"
	if _, err := put(other); err != nil {
		t.Fatalf("第二配置失败: %v", err)
	}
	edit := base
	edit.ID = a.Item.ID
	edit.Mark = "APP-B"
	if _, err := put(edit); err == nil {
		t.Fatal("编辑冲突标识应拒绝")
	}
	edit.Mark = ""
	if _, err := put(edit); err == nil {
		t.Fatal("编辑空标识应拒绝")
	}
	st, err := poll.LoadState(r.state)
	if err != nil {
		t.Fatal(err)
	}
	item, err := upsertConfig(&st, a.Item.ID, r.parent, r.dir, "stop.sh", "start.sh", "note", "")
	if err != nil {
		t.Fatal(err)
	}
	if item.Mark != "app-a" {
		t.Fatalf("空标识应保留已有标识: %+v", item)
	}
	st.BeFileConfigs = append(st.BeFileConfigs, proto.BeFileConfig{
		ID: "legacy", Path: r.parent, FileName: "legacy.jar", StopScript: "stop.sh", StartScript: "start.sh",
	})
	item, err = upsertConfig(&st, "legacy", r.parent, "legacy.jar", "stop.sh", "start.sh", "", "")
	if err != nil || item.Mark != "" {
		t.Fatalf("旧配置空标识应保留: %+v err=%v", item, err)
	}
	item, err = upsertConfig(&st, "legacy", r.parent, "legacy.jar", "stop.sh", "start.sh", "", "legacy-mark")
	if err != nil || item.Mark != "legacy-mark" {
		t.Fatalf("旧配置应可补标识: %+v err=%v", item, err)
	}
}
