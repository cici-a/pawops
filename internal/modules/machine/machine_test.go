package machine

import (
	"context"
	"errors"
	"testing"
	"time"

	"paw/internal/core/metricstore"
	"paw/internal/module"
	"paw/internal/module/modtest"
)

type fakeStore struct {
	recs      []Record
	det       map[string]Detail
	perms     map[string][]string
	latest    map[string][]metricstore.MachinePoint
	latestErr error
	err       error
}

func (f *fakeStore) LatestMetric(ctx context.Context, metric string) ([]metricstore.MachinePoint, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.latestErr != nil {
		return nil, f.latestErr
	}
	return f.latest[metric], nil
}

func (f *fakeStore) QueryPerms(ctx context.Context, id string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.perms[id], nil
}

func (f *fakeStore) SetQueryPerms(ctx context.Context, id string, cmds []string) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	if _, ok := f.det[id]; !ok {
		return false, nil
	}
	if f.perms == nil {
		f.perms = map[string][]string{}
	}
	f.perms[id] = cmds
	return true, nil
}

type fakeNode struct {
	out  any
	outs map[string]any // 按机器返回不同结果；有值时优先于 out
	err  error
	got  string
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.got = machineID + ":" + kind
	if f.outs != nil {
		if v, ok := f.outs[machineID]; ok {
			return v, nil
		}
	}
	return f.out, f.err
}

func (f *fakeStore) ListMachines(ctx context.Context) ([]Record, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.recs, nil
}

func (f *fakeStore) GetMachine(ctx context.Context, id string) (Detail, error) {
	if f.err != nil {
		return Detail{}, f.err
	}
	d, ok := f.det[id]
	if !ok {
		return Detail{}, errors.New("机器 " + id + " 不存在")
	}
	return d, nil
}

// useStore 注入假存储，并在测试结束时清掉，避免测试之间互相影响。
func useStore(t *testing.T, s Store) {
	t.Helper()
	Configure(s)
	t.Cleanup(func() { Configure(nil) })
}

func TestContract(t *testing.T) {
	modtest.RunContract(t, Name)
}

func TestListReturnsEmptySliceNotNull(t *testing.T) {
	useStore(t, &fakeStore{})

	got, err := list(context.Background(), nil, ListInput{})
	if err != nil {
		t.Fatalf("list 失败: %v", err)
	}
	if got.Items == nil {
		t.Fatal("空机队应当返回空切片而不是 nil——前端与模型都少一个分支")
	}
	if len(got.Items) != 0 {
		t.Errorf("应当是 0 台，实际 %d", len(got.Items))
	}
}

func TestListReturnsRecords(t *testing.T) {
	useStore(t, &fakeStore{recs: []Record{
		{MachineID: "10.0.0.1", Platform: "linux/amd64"},
		{MachineID: "10.0.0.2", Platform: "linux/arm64"},
	}})

	got, err := list(context.Background(), nil, ListInput{})
	if err != nil {
		t.Fatalf("list 失败: %v", err)
	}
	if len(got.Items) != 2 {
		t.Fatalf("应当是 2 台，实际 %d", len(got.Items))
	}
	if got.Items[1].MachineID != "10.0.0.2" {
		t.Errorf("顺序或内容不对: %+v", got.Items)
	}
	if got.Truncated || got.NextCursor != "" {
		t.Error("50 台以内不该分页")
	}
}

func TestListWithoutStore(t *testing.T) {
	useStore(t, nil)

	if _, err := list(context.Background(), nil, ListInput{}); err == nil {
		t.Fatal("没有注入存储时应当报错，不能返回空机队假装正常")
	}
}

func TestDescribeReturnsWhitelistAndAppliedFlag(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{
		"10.0.0.1": {
			Record:    Record{MachineID: "10.0.0.1"},
			Whitelist: module.Whitelist{Read: []string{"/var/log"}},
			Applied:   false,
		},
	}})

	got, err := describe(context.Background(), nil, DescribeInput{MachineID: "10.0.0.1"})
	if err != nil {
		t.Fatalf("describe 失败: %v", err)
	}
	if len(got.Whitelist.Read) != 1 || got.Whitelist.Read[0] != "/var/log" {
		t.Errorf("白名单不对: %+v", got.Whitelist)
	}
	if got.Applied {
		t.Error("Applied 应当是 false——节点没确认就不能显示已生效")
	}
}

func TestDescribeMissingMachine(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{}})

	if _, err := describe(context.Background(), nil, DescribeInput{MachineID: "10.9.9.9"}); err == nil {
		t.Fatal("不存在的机器应当报错")
	}
}

func TestDescribeRejectsEmptyID(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{}})

	if _, err := describe(context.Background(), nil, DescribeInput{MachineID: "   "}); err == nil {
		t.Fatal("空 machineId 应当报错")
	}
}

func TestDescribeWithoutStore(t *testing.T) {
	useStore(t, nil)

	if _, err := describe(context.Background(), nil, DescribeInput{MachineID: "10.0.0.1"}); err == nil {
		t.Fatal("没有注入存储时应当报错")
	}
}

func TestNoEnrollTool(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("machine 模块没注册")
	}
	for _, tool := range m.Tools {
		if tool.Name == "machine.enroll" {
			t.Fatal("machine.enroll 不该是 MCP 工具——签发凭据等于扩大系统边界，只走管理端")
		}
	}
}

func TestDiskReturnsRows(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{"demo-host": {Record: Record{MachineID: "demo-host"}}}})
	n := &fakeNode{out: map[string]any{"rows": []any{
		map[string]any{"filesystem": "/dev/sda1", "type": "xfs", "size": 100, "used": 40, "avail": 60, "usePct": 40, "mountPoint": "/"},
	}}}
	ConfigureNode(n)
	t.Cleanup(func() { ConfigureNode(nil) })

	got, err := disk(context.Background(), nil, DiskInput{MachineID: "demo-host"})
	if err != nil {
		t.Fatalf("disk 失败: %v", err)
	}
	if n.got != "demo-host:fs.df" {
		t.Errorf("应当向节点要 fs.df，实际 %q", n.got)
	}
	if len(got.Rows) != 1 || got.Rows[0].MountPoint != "/" || got.Rows[0].UsePct != 40 {
		t.Errorf("磁盘行不对: %+v", got.Rows)
	}
	if got.CollectedAt == "" {
		t.Error("应当带采集时间")
	}
}

func TestDiskWithoutNode(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{"demo-host": {}}})
	ConfigureNode(nil)

	if _, err := disk(context.Background(), nil, DiskInput{MachineID: "demo-host"}); err == nil {
		t.Fatal("没有注入节点通道时应当报错，不能返回空列表假装正常")
	}
}

func TestQueryPermsGetDefaultsAllChecked(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{"demo-host": {}}})

	got, err := queryPermsGet(context.Background(), nil, QueryPermsGetInput{MachineID: "demo-host"})
	if err != nil {
		t.Fatalf("query_perms.get 失败: %v", err)
	}
	if got.Allowed != got.Total || got.Total == 0 {
		t.Errorf("没配置过应当默认全勾，实际 %d/%d", got.Allowed, got.Total)
	}
}

func TestQueryPermsSetStoresNormalized(t *testing.T) {
	fs := &fakeStore{det: map[string]Detail{"demo-host": {}}}
	useStore(t, fs)

	got, err := queryPermsSet(context.Background(), nil, QueryPermsSetInput{
		MachineID: "demo-host", Allowed: []string{"ps", "df", "df"},
	})
	if err != nil {
		t.Fatalf("query_perms.set 失败: %v", err)
	}
	if got.Allowed != 2 {
		t.Errorf("去重后应当 2 条，实际 %d", got.Allowed)
	}
	if len(fs.perms["demo-host"]) != 2 || fs.perms["demo-host"][0] != "df" {
		t.Errorf("应当按目录序归一化后落库，实际 %v", fs.perms["demo-host"])
	}

	// 空数组是显式全不勾，不能当成"没传"退回默认全勾。
	got, err = queryPermsSet(context.Background(), nil, QueryPermsSetInput{MachineID: "demo-host", Allowed: []string{}})
	if err != nil {
		t.Fatalf("query_perms.set 空数组失败: %v", err)
	}
	if got.Allowed != 0 {
		t.Errorf("空数组应当 0 条，实际 %d", got.Allowed)
	}
}

func TestQueryPermsSetRejectsUnknownAndMissing(t *testing.T) {
	useStore(t, &fakeStore{det: map[string]Detail{"demo-host": {}}})

	if _, err := queryPermsSet(context.Background(), nil, QueryPermsSetInput{MachineID: "demo-host", Allowed: []string{"rm"}}); err == nil {
		t.Fatal("不在目录里的命令应当被拒")
	}
	if _, err := queryPermsSet(context.Background(), nil, QueryPermsSetInput{MachineID: "demo-host"}); err == nil {
		t.Fatal("缺 allowed 字段应当被拒，不能当成空数组")
	}
	if _, err := queryPermsSet(context.Background(), nil, QueryPermsSetInput{MachineID: "10.9.9.9", Allowed: []string{"df"}}); err == nil {
		t.Fatal("不存在的机器应当报错")
	}
}

func TestQueryPermsSetRequiresApproval(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("machine 模块没注册")
	}
	for i := range m.Tools {
		tool := &m.Tools[i]
		switch tool.Name {
		case "machine.query_perms.set":
			if tool.ReadOnly || !tool.Destructive || tool.Approval != module.ApprovalAlways {
				t.Errorf("改默认权限应当是非只读、Destructive、恒需审批，实际 %+v", tool)
			}
		case "machine.disk", "machine.fleet_summary", "machine.query_perms.get", "machine.list", "machine.describe":
			if !tool.ReadOnly || tool.Approval != module.ApprovalNone {
				t.Errorf("%s 是只读工具，不该要审批，实际 %+v", tool.Name, tool)
			}
		}
	}
}

func TestFleetSummaryRanksThreeDimensions(t *testing.T) {
	now := time.Now().Unix()
	fs := &fakeStore{
		recs: []Record{
			{MachineID: "host-a", HostIP: "10.0.0.1"},
			{MachineID: "host-b", HostIP: "10.0.0.2"},
			{MachineID: "host-c", HostIP: "10.0.0.3"},
		},
		latest: map[string][]metricstore.MachinePoint{
			"cpu.usage": {
				{MachineID: "host-a", Ts: now - 3600, Value: 99}, // 旧桶，不采用
				{MachineID: "host-a", Ts: now, Value: 10},
				{MachineID: "host-b", Ts: now, Value: 80},
			},
			"mem.used_pct": {
				{MachineID: "host-a", Ts: now, Value: 70},
				{MachineID: "host-b", Ts: now, Value: 30},
			},
			// metrics 里的磁盘指标不该被采用（公式与 df 不同）。
			"disk.used_pct": {{MachineID: "host-b", Dim: "/", Ts: now, Value: 99}},
		},
	}
	useStore(t, fs)

	n := &fakeNode{outs: map[string]any{
		"host-a": map[string]any{"rows": []any{
			map[string]any{"usePct": 20, "mountPoint": "/"},
			map[string]any{"usePct": 91, "mountPoint": "/data"},
		}},
		"host-b": map[string]any{"rows": []any{
			map[string]any{"usePct": 40, "mountPoint": "/"},
		}},
	}}
	ConfigureNode(n)
	t.Cleanup(func() { ConfigureNode(nil) })

	got, err := fleetSummary(context.Background(), nil, FleetSummaryInput{})
	if err != nil {
		t.Fatalf("fleet_summary 失败: %v", err)
	}

	// CPU：host-b(80) > host-a(10 最新桶) > host-c(无值，名次 0)
	if len(got.CPU) != 3 || got.CPU[0].MachineID != "host-b" || got.CPU[0].Rank != 1 ||
		got.CPU[0].HostIP != "10.0.0.2" || got.CPU[0].Value == nil || *got.CPU[0].Value != 80 {
		t.Errorf("CPU 排名不对: %+v", got.CPU)
	}
	if got.CPU[1].MachineID != "host-a" || got.CPU[1].Value == nil || *got.CPU[1].Value != 10 {
		t.Errorf("CPU 第 2 名应当取最新桶 10: %+v", got.CPU[1])
	}
	if got.CPU[2].MachineID != "host-c" || got.CPU[2].Rank != 0 || got.CPU[2].Value != nil {
		t.Errorf("无采样机器应当排末尾且无值: %+v", got.CPU[2])
	}

	// 内存：host-a(70) > host-b(30) > host-c
	if len(got.Mem) != 3 || got.Mem[0].MachineID != "host-a" || got.Mem[0].Rank != 1 ||
		got.Mem[0].Value == nil || *got.Mem[0].Value != 70 {
		t.Errorf("内存排名不对: %+v", got.Mem)
	}

	// 磁盘：host-a 取最高挂载点 /data=91；host-b=40；host-c 节点无返回 → 无值
	if len(got.Disk) != 3 || got.Disk[0].MachineID != "host-a" || got.Disk[0].Rank != 1 ||
		got.Disk[0].Value == nil || *got.Disk[0].Value != 91 || got.Disk[0].Dim != "/data" {
		t.Errorf("磁盘第 1 名应当取最高挂载点 /data=91: %+v", got.Disk)
	}
	if got.Disk[1].MachineID != "host-b" || got.Disk[1].Value == nil || *got.Disk[1].Value != 40 {
		t.Errorf("磁盘第 2 名不对: %+v", got.Disk[1])
	}
	if got.Disk[2].MachineID != "host-c" || got.Disk[2].Rank != 0 || got.Disk[2].Value != nil {
		t.Errorf("磁盘无数据机器应当排末尾: %+v", got.Disk[2])
	}
}

func TestFleetSummaryWithoutDeps(t *testing.T) {
	useStore(t, &fakeStore{})
	ConfigureNode(nil)
	t.Cleanup(func() { ConfigureNode(nil) })
	if _, err := fleetSummary(context.Background(), nil, FleetSummaryInput{}); err == nil {
		t.Fatal("没有注入节点通道时应当报错")
	}

	useStore(t, nil)
	ConfigureNode(&fakeNode{})
	if _, err := fleetSummary(context.Background(), nil, FleetSummaryInput{}); err == nil {
		t.Fatal("没有注入存储时应当报错")
	}
}
