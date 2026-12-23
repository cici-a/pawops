package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

// seedFleetMachineWithIP 登记一台机并把通信 IP 写上，机队汇总里要显示它。
func seedFleetMachineWithIP(t *testing.T, c *Console, id, hostIP string) {
	t.Helper()
	enrollTestMachine(t, c.st, id)
	if _, err := c.st.DB().Exec(`UPDATE machines SET host_ip = ? WHERE machine_id = ?`, hostIP, id); err != nil {
		t.Fatalf("写 host_ip 失败: %v", err)
	}
}

func insertFleetMetric(t *testing.T, c *Console, machineID, metric, dim string, ts int64, value float64) {
	t.Helper()
	if _, err := c.st.DB().Exec(`
		INSERT INTO metrics (machine_id, bucket_ts, step, metric, dim, min, max, avg, samples)
		VALUES (?, ?, 60, ?, ?, ?, ?, ?, 1)`,
		machineID, ts, metric, dim, value, value, value); err != nil {
		t.Fatalf("插指标失败: %v", err)
	}
}

// fleetNode 按机器返回各自的 df 行，用来验证机队磁盘排名取自实时 df。
type fleetNode struct {
	rows map[string][]diskRow
	errs map[string]error
}

func (f *fleetNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	if kind != "fs.df" {
		return nil, errors.New("unexpected kind " + kind)
	}
	if err := f.errs[machineID]; err != nil {
		return nil, err
	}
	return diskResult{Rows: f.rows[machineID]}, nil
}

func getFleetSummaryURL(t *testing.T, h http.Handler, url string) fleetSummary {
	t.Helper()
	w := doConsole(t, h, http.MethodGet, url, "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("机队汇总应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var s fleetSummary
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil {
		t.Fatalf("响应不是机队汇总: %v (%s)", err, w.Body.String())
	}
	return s
}

func getFleetSummary(t *testing.T, h http.Handler) fleetSummary {
	t.Helper()
	return getFleetSummaryURL(t, h, "/console/api/fleet/summary")
}

func TestConsoleFleetSummaryRanking(t *testing.T) {
	c, _, h := consoleRig(t)
	seedFleetMachineWithIP(t, c, "host-a", "10.0.0.1")
	seedFleetMachineWithIP(t, c, "host-b", "10.0.0.2")
	seedFleetMachineWithIP(t, c, "host-c", "10.0.0.3") // 没有任何指标

	now := time.Now().Unix()
	// host-a 的 CPU 有一个更旧的高值桶和一个较新的低值桶：应当取最新桶。
	insertFleetMetric(t, c, "host-a", "cpu.usage", "", now-3600, 99)
	insertFleetMetric(t, c, "host-a", "cpu.usage", "", now, 10)
	insertFleetMetric(t, c, "host-b", "cpu.usage", "", now, 80)
	// host-c 只有一条过期指标：不应参与排名。
	insertFleetMetric(t, c, "host-c", "cpu.usage", "", now-3600, 66)

	insertFleetMetric(t, c, "host-a", "mem.used_pct", "", now, 70)
	insertFleetMetric(t, c, "host-b", "mem.used_pct", "", now, 30)

	// 磁盘走实时 df：host-a 两个挂载点取最高的 /data=91，host-b=40；
	// 同时塞一条旧的 disk.used_pct 指标（host-b=99），确认不会被采用。
	insertFleetMetric(t, c, "host-b", "disk.used_pct", "/", now, 99)
	c.node = &fleetNode{rows: map[string][]diskRow{
		"host-a": {
			{MountPoint: "/", UsePct: 20},
			{MountPoint: "/data", UsePct: 91},
		},
		"host-b": {{MountPoint: "/", UsePct: 40}},
		// host-c 节点没返回行 → 无磁盘值
	}}

	s := getFleetSummary(t, h)

	// CPU：host-b(80) > host-a(10) > host-c(无数据)
	if len(s.CPU) != 3 {
		t.Fatalf("CPU 应当 3 行，实际 %+v", s.CPU)
	}
	if s.CPU[0].MachineID != "host-b" || s.CPU[0].Rank != 1 || s.CPU[0].HostIP != "10.0.0.2" ||
		s.CPU[0].Value == nil || *s.CPU[0].Value != 80 {
		t.Errorf("CPU 第 1 名不对: %+v", s.CPU[0])
	}
	if s.CPU[1].MachineID != "host-a" || s.CPU[1].Rank != 2 ||
		s.CPU[1].Value == nil || *s.CPU[1].Value != 10 {
		t.Errorf("CPU 第 2 名应当取最新桶 10: %+v", s.CPU[1])
	}
	if s.CPU[2].MachineID != "host-c" || s.CPU[2].Rank != 0 || s.CPU[2].Value != nil {
		t.Errorf("没有采样的机器应当排在末尾且无值: %+v", s.CPU[2])
	}

	// 内存：host-a(70) > host-b(30) > host-c
	if len(s.Mem) != 3 || s.Mem[0].MachineID != "host-a" || s.Mem[0].Rank != 1 ||
		s.Mem[0].Value == nil || *s.Mem[0].Value != 70 {
		t.Errorf("内存排名不对: %+v", s.Mem)
	}
	if s.Mem[1].MachineID != "host-b" || s.Mem[2].MachineID != "host-c" {
		t.Errorf("内存后两名不对: %+v", s.Mem)
	}

	// 磁盘：host-a 取最高的 /data 91，排第 1，Dim 标出该目录；host-b 40 第 2。
	if len(s.Disk) != 3 || s.Disk[0].MachineID != "host-a" || s.Disk[0].Rank != 1 ||
		s.Disk[0].Value == nil || *s.Disk[0].Value != 91 || s.Disk[0].Dim != "/data" {
		t.Errorf("磁盘第 1 名应当取最高目录 /data=91: %+v", s.Disk)
	}
	if s.Disk[1].MachineID != "host-b" || s.Disk[1].Value == nil || *s.Disk[1].Value != 40 {
		t.Errorf("磁盘第 2 名不对: %+v", s.Disk[1])
	}
	if s.Disk[2].MachineID != "host-c" || s.Disk[2].Rank != 0 || s.Disk[2].Value != nil {
		t.Errorf("磁盘无数据的机器应当排在末尾: %+v", s.Disk[2])
	}
}

func TestConsoleFleetSummaryEmpty(t *testing.T) {
	_, _, h := consoleRig(t)

	s := getFleetSummary(t, h)
	for name, list := range map[string][]fleetRankEntry{"cpu": s.CPU, "mem": s.Mem, "disk": s.Disk} {
		if list == nil || len(list) != 0 {
			t.Errorf("%s 应当是空数组而不是 null: %#v", name, list)
		}
	}
}

func TestConsoleFleetSummaryMethodNotAllowed(t *testing.T) {
	_, _, h := consoleRig(t)

	w := doConsole(t, h, http.MethodPost, "/console/api/fleet/summary", "boss", "secret")
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST 应当 405，实际 %d", w.Code)
	}
	w = doConsole(t, h, http.MethodGet, "/console/api/fleet/summary", "", "")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("未认证应当 401，实际 %d", w.Code)
	}
}

func TestConsoleFleetSummaryDiskNodeFailure(t *testing.T) {
	c, _, h := consoleRig(t)
	seedFleetMachineWithIP(t, c, "host-a", "10.0.0.1")
	seedFleetMachineWithIP(t, c, "host-b", "10.0.0.2")
	insertFleetMetric(t, c, "host-a", "disk.used_pct", "/", time.Now().Unix(), 88)
	c.node = &fleetNode{
		rows: map[string][]diskRow{"host-b": {{MountPoint: "/", UsePct: 12}}},
		errs: map[string]error{"host-a": errors.New("节点离线")},
	}

	s := getFleetSummary(t, h)
	if len(s.Disk) != 2 {
		t.Fatalf("磁盘应当 2 行，实际 %+v", s.Disk)
	}
	if s.Disk[0].MachineID != "host-b" || s.Disk[0].Value == nil || *s.Disk[0].Value != 12 || s.Disk[0].Rank != 1 {
		t.Errorf("取得到 df 的机器应当排第 1: %+v", s.Disk[0])
	}
	if s.Disk[1].MachineID != "host-a" || s.Disk[1].Value != nil || s.Disk[1].Rank != 0 {
		t.Errorf("节点取不到 df 的机器不应当用 metrics 兜底: %+v", s.Disk[1])
	}
}

func TestConsoleFleetSummaryDiskExcludeSystem(t *testing.T) {
	c, _, h := consoleRig(t)
	seedFleetMachineWithIP(t, c, "host-a", "10.0.0.1")
	seedFleetMachineWithIP(t, c, "host-b", "10.0.0.2")
	c.node = &fleetNode{rows: map[string][]diskRow{
		"host-a": {
			{MountPoint: "/boot", Type: "ext4", UsePct: 70},
			{MountPoint: "/", Type: "xfs", UsePct: 49},
			{MountPoint: "/var/log", Type: "xfs", UsePct: 80},
			{MountPoint: "/data", Type: "xfs", UsePct: 4},
		},
		"host-b": {{MountPoint: "/", Type: "xfs", UsePct: 60}},
	}}

	s := getFleetSummary(t, h)
	if len(s.Disk) != 2 || s.Disk[0].MachineID != "host-a" || s.Disk[0].Value == nil ||
		*s.Disk[0].Value != 80 || s.Disk[0].Dim != "/var/log" {
		t.Fatalf("默认模式应取全部挂载点最高值 /var/log=80: %+v", s.Disk)
	}
	if s.Disk[1].MachineID != "host-b" || s.Disk[1].Value == nil || *s.Disk[1].Value != 60 {
		t.Fatalf("默认模式 host-b 应取 /=60: %+v", s.Disk[1])
	}

	s = getFleetSummaryURL(t, h, "/console/api/fleet/summary?diskExcludeSystem=1")
	if len(s.Disk) != 2 || s.Disk[0].MachineID != "host-a" || s.Disk[0].Value == nil ||
		*s.Disk[0].Value != 4 || s.Disk[0].Dim != "/data" {
		t.Fatalf("排除系统挂载后 host-a 应取 /data=4: %+v", s.Disk)
	}
	if s.Disk[1].MachineID != "host-b" || s.Disk[1].Value != nil || s.Disk[1].Rank != 0 {
		t.Fatalf("排除系统挂载后 host-b 应当无值且不占名次: %+v", s.Disk[1])
	}

	s = getFleetSummaryURL(t, h, "/console/api/fleet/summary?diskExcludeSystem=true")
	if len(s.Disk) != 2 || s.Disk[0].Dim != "/data" {
		t.Fatalf("diskExcludeSystem=true 应同样生效: %+v", s.Disk)
	}
	s = getFleetSummaryURL(t, h, "/console/api/fleet/summary?diskExcludeSystem=0")
	if len(s.Disk) != 2 || s.Disk[0].Dim != "/var/log" {
		t.Fatalf("diskExcludeSystem=0 应保持默认行为: %+v", s.Disk)
	}
}
