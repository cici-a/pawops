package processop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"paw/internal/agent/poll"
	"paw/internal/module"
	"paw/internal/proto"
)

type testRig struct {
	t        *testing.T
	ops      *Ops
	parent   string
	state    string
	calls    []string
	out      string
	trunc    bool
	runErr   error
	stopErr  error
	stopOut  string
	startOut string
}

func newTestRig(t *testing.T) *testRig {
	t.Helper()
	root := t.TempDir()
	parent := filepath.Join(root, "proc")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"start.sh", "stop.sh", "other.sh"} {
		if err := os.WriteFile(filepath.Join(parent, s), []byte("#!/bin/bash\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	statePath := filepath.Join(root, "agent.json")
	if err := poll.SaveState(statePath, poll.State{CP: "https://x", Secret: "sec"}); err != nil {
		t.Fatal(err)
	}
	r := &testRig{t: t, parent: parent, state: statePath}
	r.ops = New(module.Whitelist{Write: []string{parent}}, statePath)
	r.ops.runner = func(ctx context.Context, dir, script string) (string, bool, error) {
		r.calls = append(r.calls, script)
		if script == "stop.sh" {
			if r.stopErr != nil {
				return r.stopOut, r.trunc, r.stopErr
			}
			return r.stopOut, r.trunc, nil
		}
		if r.runErr != nil {
			return r.out, r.trunc, r.runErr
		}
		return r.startOut, r.trunc, nil
	}
	return r
}

func (r *testRig) put(id, mark, start, stop, note string) (proto.ProcessConfig, error) {
	out, err := r.ops.ConfigPut(context.Background(), proto.ProcessConfigPutIn{
		ID: id, Mark: mark, Path: r.parent, StartScript: start, StopScript: stop, Note: note,
	})
	return out.Item, err
}

func (r *testRig) list() []proto.ProcessConfig {
	r.t.Helper()
	out, err := r.ops.ConfigList(context.Background(), proto.ProcessConfigListIn{})
	if err != nil {
		r.t.Fatalf("列配置失败: %v", err)
	}
	return out.Items
}

func (r *testRig) seed(items ...proto.ProcessConfig) {
	r.t.Helper()
	if err := poll.SaveState(r.state, poll.State{CP: "https://x", Secret: "sec", ProcessConfigs: items}); err != nil {
		r.t.Fatal(err)
	}
}

func TestConfigCRUDAndDuplicate(t *testing.T) {
	r := newTestRig(t)
	item, err := r.put("", "svc-a", "start.sh", "stop.sh", "应用一")
	if err != nil {
		t.Fatalf("新增配置失败: %v", err)
	}
	if !strings.HasPrefix(item.ID, "pcfg_") || item.Note != "应用一" || item.Path == "" || item.Mark != "svc-a" {
		t.Fatalf("新增配置结果不对: %+v", item)
	}
	if got := r.list(); len(got) != 1 || got[0].ID != item.ID {
		t.Fatalf("配置清单不对: %+v", got)
	}
	// 同键、ID 为空：合并更新备注，不重复新增。
	item2, err := r.put("", "svc-a", "start.sh", "stop.sh", "应用二")
	if err != nil || item2.ID != item.ID || item2.Note != "应用二" {
		t.Fatalf("同键合并应更新备注: %+v err=%v", item2, err)
	}
	if got := r.list(); len(got) != 1 {
		t.Fatalf("同键不应重复: %+v", got)
	}
	// 指定 ID 修改。
	item3, err := r.put(item.ID, "svc-a", "start.sh", "stop.sh", "应用三")
	if err != nil || item3.Note != "应用三" {
		t.Fatalf("编辑配置失败: %+v err=%v", item3, err)
	}
	// 新增另一条后，编辑成相同键应拒绝。
	other, err := r.put("", "svc-b", "start.sh", "other.sh", "另一条")
	if err != nil {
		t.Fatalf("新增另一条失败: %v", err)
	}
	if _, err := r.put(other.ID, "svc-b", "start.sh", "stop.sh", "冲突"); err == nil || !strings.Contains(err.Error(), "已存在") {
		t.Fatalf("重复键应拒绝，实际 %v", err)
	}
	if _, err := r.ops.ConfigDelete(context.Background(), proto.ProcessConfigDeleteIn{ID: item.ID}); err != nil {
		t.Fatalf("删除配置失败: %v", err)
	}
	if got := r.list(); len(got) != 1 || got[0].ID != other.ID {
		t.Fatalf("删除后清单不对: %+v", got)
	}
	if _, err := r.ops.ConfigDelete(context.Background(), proto.ProcessConfigDeleteIn{ID: "missing"}); err == nil {
		t.Fatal("删除不存在的配置应报错")
	}
}

func TestMarkRequiredUniqueAndEditable(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.put("", "", "start.sh", "stop.sh", "无标识"); err == nil || !strings.Contains(err.Error(), "标识不能为空") {
		t.Fatalf("空标识应拒绝，实际 %v", err)
	}
	if _, err := r.put("", strings.Repeat("标", 65), "start.sh", "stop.sh", "过长"); err == nil || !strings.Contains(err.Error(), "64") {
		t.Fatalf("超长标识应拒绝，实际 %v", err)
	}
	first, err := r.put("", "Web", "start.sh", "stop.sh", "一")
	if err != nil {
		t.Fatalf("新增失败: %v", err)
	}
	if _, err := r.put("", "web", "start.sh", "other.sh", "二"); err == nil || !strings.Contains(err.Error(), "标识已存在") {
		t.Fatalf("同主机标识忽略大小写应唯一，实际 %v", err)
	}
	// 编辑自身允许改大小写，不和自己冲突。
	edited, err := r.put(first.ID, "WEB", "start.sh", "stop.sh", "一改")
	if err != nil || edited.Mark != "WEB" || edited.Note != "一改" {
		t.Fatalf("编辑自身标识失败: %+v err=%v", edited, err)
	}
	other, err := r.put("", "svc-b", "start.sh", "other.sh", "二")
	if err != nil {
		t.Fatalf("新增第二条失败: %v", err)
	}
	if _, err := r.put(other.ID, "web", "start.sh", "other.sh", "抢标识"); err == nil || !strings.Contains(err.Error(), "标识已存在") {
		t.Fatalf("改成他人标识应拒绝，实际 %v", err)
	}
}

func TestStartAndStopAutoAddConfig(t *testing.T) {
	r := newTestRig(t)
	r.startOut = "started\n"
	out, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Note: "服务A", Mark: "svc-a",
	})
	if err != nil {
		t.Fatalf("启动失败: %v", err)
	}
	if out.Action != "start" || out.Output != "started\n" || out.Truncated {
		t.Fatalf("启动结果不对: %+v", out)
	}
	if out.Config.ID == "" || out.Config.Note != "服务A" || out.Config.Mark != "svc-a" {
		t.Fatalf("启动成功应自动入清单: %+v", out.Config)
	}
	if got := r.list(); len(got) != 1 {
		t.Fatalf("配置清单应有 1 条: %+v", got)
	}
	// 再启动一次，空备注和空标识不覆盖已有值。
	out2, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh",
	})
	if err != nil || out2.Config.ID != out.Config.ID || out2.Config.Note != "服务A" || out2.Config.Mark != "svc-a" {
		t.Fatalf("再次启动应复用配置并保留备注/标识: %+v err=%v", out2.Config, err)
	}
	if got := r.list(); len(got) != 1 {
		t.Fatalf("再次启动不应重复新增: %+v", got)
	}
	// 非空标识会更新已有配置。
	out4, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Mark: "svc-a2",
	})
	if err != nil || out4.Config.ID != out.Config.ID || out4.Config.Mark != "svc-a2" {
		t.Fatalf("非空标识应更新: %+v err=%v", out4.Config, err)
	}
	// 停止脚本报进程不存在，按成功处理并自动入清单。
	r.stopOut = "No such process"
	r.stopErr = errors.New("exit status 1")
	out3, err := r.ops.Stop(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Note: "服务A",
	})
	if err != nil {
		t.Fatalf("停止进程不存在应视为成功: %v", err)
	}
	if out3.Action != "stop" || out3.Config.ID != out.Config.ID || out3.Config.Mark != "svc-a2" {
		t.Fatalf("停止结果不对: %+v", out3)
	}
	if r.calls[len(r.calls)-1] != "stop.sh" {
		t.Fatalf("停止应执行 stop.sh，实际 %v", r.calls)
	}
}

func TestLegacyConfigWithoutMarkRemainsRunnable(t *testing.T) {
	r := newTestRig(t)
	realDir, err := r.ops.resolveDir(r.parent)
	if err != nil {
		t.Fatal(err)
	}
	r.seed(proto.ProcessConfig{
		ID: "pcfg_old", Path: realDir, StartScript: "start.sh", StopScript: "stop.sh", Note: "旧配置",
	})
	if got := r.list(); len(got) != 1 || got[0].Mark != "" {
		t.Fatalf("旧配置应可读且标识为空: %+v", got)
	}
	out, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh",
	})
	if err != nil {
		t.Fatalf("旧配置无标识应可启动: %v", err)
	}
	if out.Config.ID != "pcfg_old" || out.Config.Mark != "" || out.Config.Note != "旧配置" {
		t.Fatalf("旧配置启动后应保留原值: %+v", out.Config)
	}
	// 编辑旧配置时必须补标识。
	if _, err := r.put("pcfg_old", "", "start.sh", "stop.sh", "旧配置"); err == nil || !strings.Contains(err.Error(), "标识不能为空") {
		t.Fatalf("编辑旧配置应要求补标识，实际 %v", err)
	}
	edited, err := r.put("pcfg_old", "legacy-new", "start.sh", "stop.sh", "旧配置")
	if err != nil || edited.Mark != "legacy-new" {
		t.Fatalf("补标识失败: %+v err=%v", edited, err)
	}
}

func TestDirectRunMarkConflictRejectedBeforeScript(t *testing.T) {
	r := newTestRig(t)
	if _, err := r.put("", "svc-a", "start.sh", "stop.sh", "A"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.put("", "svc-b", "start.sh", "other.sh", "B"); err != nil {
		t.Fatal(err)
	}
	// 三元组是 A，但标识被 B 占用：必须在执行脚本前拒绝。
	if _, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Mark: "SVC-B",
	}); err == nil || !strings.Contains(err.Error(), "标识已存在") {
		t.Fatalf("标识冲突应拒绝，实际 %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("标识冲突不应执行脚本: %v", r.calls)
	}
	// 同一三元组自己的标识允许执行。
	if _, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Mark: "svc-a",
	}); err != nil {
		t.Fatalf("同配置标识应允许执行: %v", err)
	}
	if len(r.calls) != 1 {
		t.Fatalf("应执行一次启动脚本: %v", r.calls)
	}
}

func TestRunFailureDoesNotAddConfig(t *testing.T) {
	r := newTestRig(t)
	r.out = "boom"
	r.runErr = errors.New("exit status 2")
	_, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Note: "失败", Mark: "svc-fail",
	})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("启动失败应返回输出错误，实际 %v", err)
	}
	if got := r.list(); len(got) != 0 {
		t.Fatalf("失败不应写入配置清单: %+v", got)
	}
	// 停止脚本普通失败也应报错且不写配置。
	r.stopOut = "permission denied"
	r.stopErr = errors.New("exit status 1")
	if _, err := r.ops.Stop(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Mark: "svc-fail",
	}); err == nil {
		t.Fatal("停止脚本普通失败应报错")
	}
	if got := r.list(); len(got) != 0 {
		t.Fatalf("停止失败不应写入配置清单: %+v", got)
	}
}

func TestValidationRejectsOutsideWhitelistAndUnsafeScripts(t *testing.T) {
	r := newTestRig(t)
	outside := t.TempDir()
	if _, err := r.ops.ConfigPut(context.Background(), proto.ProcessConfigPutIn{
		Mark: "x", Path: outside, StartScript: "start.sh", StopScript: "stop.sh",
	}); err == nil {
		t.Fatal("白名单外目录应拒绝")
	}
	for _, bad := range []string{"/bin/sh", "../start.sh", `..\start.sh`, ""} {
		if _, err := r.ops.ConfigPut(context.Background(), proto.ProcessConfigPutIn{
			Mark: "x", Path: r.parent, StartScript: bad, StopScript: "stop.sh",
		}); err == nil {
			t.Errorf("非法启动脚本 %q 应拒绝", bad)
		}
	}
	// 脚本不存在：配置可保存，执行时必须拒绝。
	if _, err := r.put("", "x", "missing.sh", "stop.sh", ""); err != nil {
		t.Fatalf("配置保存不应要求脚本存在: %v", err)
	}
	if _, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "missing.sh", StopScript: "stop.sh", Mark: "x",
	}); err == nil {
		t.Fatal("脚本不存在应拒绝执行")
	}
	if len(r.calls) != 0 {
		t.Fatalf("校验失败不应执行脚本: %v", r.calls)
	}
}

func TestOutputTruncatedFlag(t *testing.T) {
	r := newTestRig(t)
	r.startOut = "partial"
	r.trunc = true
	out, err := r.ops.Start(context.Background(), proto.ProcessRunIn{
		Path: r.parent, StartScript: "start.sh", StopScript: "stop.sh", Mark: "svc-trunc",
	})
	if err != nil {
		t.Fatalf("启动失败: %v", err)
	}
	if !out.Truncated || out.Output != "partial" {
		t.Fatalf("截断标记应显式返回: %+v", out)
	}
}
