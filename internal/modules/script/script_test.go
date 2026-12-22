package script

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"paw/internal/module"
	"paw/internal/module/modtest"
	"paw/internal/proto"
)

func TestContract(t *testing.T) { modtest.RunContract(t, "script") }

type fakeStore struct {
	cron map[string]CronScript
	meta map[string]string
}

func (f *fakeStore) ListCronScripts(ctx context.Context, name, host string) ([]CronScript, error) {
	out := []CronScript{}
	for _, c := range f.cron {
		if name != "" && !strings.Contains(strings.ToLower(c.Name), strings.ToLower(name)) {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(c.HostIP+" "+c.MachineID), strings.ToLower(host)) {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeStore) CronScriptExists(ctx context.Context, machineID, scriptPath string) (bool, error) {
	_, ok := f.cron[machineID+"|"+scriptPath]
	return ok, nil
}

func (f *fakeStore) SetCronScriptMeta(ctx context.Context, machineID, scriptPath, description string) error {
	if f.meta == nil {
		f.meta = map[string]string{}
	}
	f.meta[machineID+"|"+scriptPath] = description
	return nil
}

type fakeNode struct {
	calls   []string
	payload []byte
	err     error
	out     any
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.calls = append(f.calls, machineID+":"+kind)
	f.payload = payload
	if f.err != nil {
		return nil, f.err
	}
	return f.out, nil
}

func withDeps(t *testing.T, s Store, n Node) {
	t.Helper()
	prevS, prevN := store, node
	Configure(s, n)
	t.Cleanup(func() { Configure(prevS, prevN) })
}

func TestModuleShape(t *testing.T) {
	m, ok := module.Get("script")
	if !ok {
		t.Fatal("script 模块没注册")
	}
	if m.Plane != module.PlaneLocal {
		t.Errorf("script 必须是 PlaneLocal：脚本存在 CP 的库里")
	}

	names := map[string]bool{}
	for _, t2 := range m.Tools {
		names[t2.Name] = true
	}
	for _, want := range []string{
		"script.cron.list", "script.cron.set_meta", "script.cron.run",
	} {
		if !names[want] {
			t.Errorf("缺少工具 %s", want)
		}
	}
	for _, gone := range []string{
		"script.list", "script.get",
		"script.put", "script.adopt", "script.delete", "script.execute",
	} {
		if names[gone] {
			t.Errorf("工具 %s 已按用户要求删除，不该还在工具清单里", gone)
		}
	}
}

func TestWithoutDepsFailsLoudly(t *testing.T) {
	prevS, prevN := store, node
	Configure(nil, nil)
	t.Cleanup(func() { Configure(prevS, prevN) })

	call := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	if _, err := cronList(context.Background(), call, CronListIn{}); err == nil {
		t.Error("没注入 store 时 cronList 应当报错")
	}
	if _, err := cronSetMeta(context.Background(), call, CronSetMetaIn{MachineID: "h", ScriptPath: "/a.sh"}); err == nil {
		t.Error("没注入 store 时 cronSetMeta 应当报错")
	}
	if _, err := cronRun(context.Background(), call, CronRunIn{MachineID: "h", ScriptPath: "/a.sh"}); err == nil {
		t.Error("没注入依赖时 cronRun 应当报错")
	}
}

func TestCronListFilters(t *testing.T) {
	fs := &fakeStore{cron: map[string]CronScript{
		"demo-host|/srv/a.sh": {MachineID: "demo-host", HostIP: "192.0.2.10", Name: "a.sh", ScriptPath: "/srv/a.sh", Schedule: "0 4 * * *"},
		"other|/srv/b.sh":     {MachineID: "other", HostIP: "10.0.0.9", Name: "b.sh", ScriptPath: "/srv/b.sh", Schedule: "5 4 * * *"},
	}}
	withDeps(t, fs, nil)

	got, err := cronList(context.Background(), nil, CronListIn{Name: "A", Host: "192.0.2"})
	if err != nil {
		t.Fatalf("script.cron.list 失败: %v", err)
	}
	if len(got.Items) != 1 || got.Items[0].Name != "a.sh" {
		t.Errorf("组合过滤应当只剩 a.sh，实际 %+v", got.Items)
	}

	all, err := cronList(context.Background(), nil, CronListIn{})
	if err != nil || len(all.Items) != 2 {
		t.Errorf("不带条件应当返回 2 条，实际 %d 条, err=%v", len(all.Items), err)
	}
}

func TestCronSetMetaNeedsApprovalAndWrites(t *testing.T) {
	m, _ := module.Get("script")
	for i := range m.Tools {
		tool := &m.Tools[i]
		if tool.Name != "script.cron.set_meta" {
			continue
		}
		if tool.ReadOnly || !tool.Destructive || tool.Approval != module.ApprovalAlways {
			t.Errorf("改描述应当非只读、Destructive、恒需审批，实际 %+v", tool)
		}
	}

	fs := &fakeStore{cron: map[string]CronScript{
		"demo-host|/srv/a.sh": {MachineID: "demo-host", Name: "a.sh", ScriptPath: "/srv/a.sh"},
	}}
	withDeps(t, fs, nil)

	out, err := cronSetMeta(context.Background(), nil, CronSetMetaIn{
		MachineID: "demo-host", ScriptPath: "/srv/a.sh", Description: "人工描述",
	})
	if err != nil {
		t.Fatalf("script.cron.set_meta 失败: %v", err)
	}
	if out.Description != "人工描述" || fs.meta["demo-host|/srv/a.sh"] != "人工描述" {
		t.Errorf("描述没写进去: %+v / %v", out, fs.meta)
	}

	if _, err := cronSetMeta(context.Background(), nil, CronSetMetaIn{
		MachineID: "demo-host", ScriptPath: "/srv/ghost.sh", Description: "x",
	}); err == nil {
		t.Error("crontab 里没有的脚本路径应当被拒")
	}
}

func TestCronRunSendsRerunPayload(t *testing.T) {
	fs := &fakeStore{cron: map[string]CronScript{
		"demo-host|/srv/a.sh": {MachineID: "demo-host", Name: "a.sh", ScriptPath: "/srv/a.sh"},
	}}
	n := &fakeNode{out: proto.ScriptRerunOut{Command: "cd /srv && bash a.sh x", LogPath: "/srv/log/a.sh_20261215.log", PID: 42}}
	withDeps(t, fs, n)

	out, err := cronRun(context.Background(), nil, CronRunIn{
		MachineID: "demo-host", ScriptPath: "/srv/a.sh", Args: "x y",
	})
	if err != nil {
		t.Fatalf("script.cron.run 失败: %v", err)
	}
	if out.PID != 42 || out.LogPath == "" {
		t.Errorf("返回的启动信息不对: %+v", out)
	}
	if len(n.calls) != 1 || n.calls[0] != "demo-host:script.rerun" {
		t.Errorf("应当下发 script.rerun，实际 %v", n.calls)
	}
	var in proto.ScriptRerunIn
	if err := json.Unmarshal(n.payload, &in); err != nil {
		t.Fatalf("载荷不是合法 JSON: %v", err)
	}
	if in.Dir != "/srv" || in.Script != "a.sh" || len(in.Args) != 2 || in.Args[1] != "y" {
		t.Errorf("重跑载荷不对: %+v", in)
	}

	if _, err := cronRun(context.Background(), nil, CronRunIn{
		MachineID: "demo-host", ScriptPath: "/srv/ghost.sh",
	}); err == nil {
		t.Error("crontab 里没有的脚本路径应当被拒")
	}
}
