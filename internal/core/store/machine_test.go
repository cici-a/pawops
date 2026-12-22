package store

import (
	"context"
	"testing"
	"time"

	"paw/internal/module"
)

// 心跳带上 host_ip 就记下来；老版本 agent 不带这个字段时不能把已有值冲掉。
func TestTouchMachineRecordsHostIP(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	if err := s.EnrollMachine(ctx, MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "hash"); err != nil {
		t.Fatalf("登记失败: %v", err)
	}

	m, ok, err := s.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "10.0.0.5", time.Now())
	if err != nil || !ok {
		t.Fatalf("心跳失败: %v ok=%v", err, ok)
	}
	if m.HostIP != "10.0.0.5" {
		t.Errorf("host_ip 应当记下来，实际 %q", m.HostIP)
	}

	// 第二次心跳不带 hostIp（老版本 agent）：不能清空。
	m2, _, err := s.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if m2.HostIP != "10.0.0.5" {
		t.Errorf("空值不该覆盖已有地址，实际 %q", m2.HostIP)
	}

	// 换了地址就更新。
	m3, _, _ := s.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "10.0.0.9", time.Now())
	if m3.HostIP != "10.0.0.9" {
		t.Errorf("新地址应当覆盖旧地址，实际 %q", m3.HostIP)
	}

	// 列表查询也要带上。
	rows, err := s.ListMachineRows(ctx)
	if err != nil || len(rows) != 1 {
		t.Fatalf("列机器失败: %v len=%d", err, len(rows))
	}
	if rows[0].HostIP != "10.0.0.9" {
		t.Errorf("列表里的 host_ip 不对: %q", rows[0].HostIP)
	}
}

// 查询命令权限：没配置是 nil（默认全勾），配置了空数组就是空，两者不能混。
func TestSetQueryPerms(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	if err := s.EnrollMachine(ctx, MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "hash"); err != nil {
		t.Fatal(err)
	}

	m, _, _ := s.MachineByID(ctx, "host-a")
	if m.QueryPerms != nil {
		t.Errorf("没配置过应当是 nil，实际 %v", m.QueryPerms)
	}

	if ok, err := s.SetQueryPerms(ctx, "host-a", []string{"df", "ps"}); err != nil || !ok {
		t.Fatalf("保存失败: %v ok=%v", err, ok)
	}
	m, _, _ = s.MachineByID(ctx, "host-a")
	if len(m.QueryPerms) != 2 || m.QueryPerms[0] != "df" || m.QueryPerms[1] != "ps" {
		t.Errorf("读回来不对: %v", m.QueryPerms)
	}

	// 空数组要读回成空切片而不是 nil。
	if _, err := s.SetQueryPerms(ctx, "host-a", []string{}); err != nil {
		t.Fatal(err)
	}
	m, _, _ = s.MachineByID(ctx, "host-a")
	if m.QueryPerms == nil || len(m.QueryPerms) != 0 {
		t.Errorf("空勾选应当读回空切片，实际 %#v", m.QueryPerms)
	}

	if ok, _ := s.SetQueryPerms(ctx, "nope", []string{"df"}); ok {
		t.Error("不存在的机器应当返回 false")
	}
}

// 保存路径白名单：版本号 +1，其余白名单字段原样保留，不存在的机器返回 ok=false。
func TestSetWhitelistBumpsVersion(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	if err := s.EnrollMachine(ctx, MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "hash"); err != nil {
		t.Fatalf("登记失败: %v", err)
	}
	// 登记时不带白名单，先整份写入一次（exec / deny / scriptDir 也要有值才能验证保留）。
	if _, _, err := s.SetWhitelist(ctx, "host-a", module.Whitelist{
		Read: []string{"/old/read"}, Write: []string{"/old/write"},
		Exec: []string{"/bin/echo"}, Deny: []string{"*.pem"}, ScriptDir: "/srv/scripts",
	}); err != nil {
		t.Fatalf("写初始白名单失败: %v", err)
	}
	m, _, _ := s.MachineByID(ctx, "host-a")
	before := m.WhitelistVersion

	wl := m.Whitelist
	wl.Read = []string{"/new/read"}
	wl.Write = []string{"/new/write", "/new/write2"}
	got, ok, err := s.SetWhitelist(ctx, "host-a", wl)
	if err != nil || !ok {
		t.Fatalf("保存白名单失败: err=%v ok=%v", err, ok)
	}
	if got.WhitelistVersion != before+1 {
		t.Errorf("版本号应当 +1：%d → %d", before, got.WhitelistVersion)
	}
	if len(got.Whitelist.Read) != 1 || got.Whitelist.Read[0] != "/new/read" {
		t.Errorf("read 没保存对: %+v", got.Whitelist.Read)
	}
	if len(got.Whitelist.Write) != 2 {
		t.Errorf("write 没保存对: %+v", got.Whitelist.Write)
	}
	if len(got.Whitelist.Exec) != 1 || got.Whitelist.Exec[0] != "/bin/echo" ||
		len(got.Whitelist.Deny) != 1 || got.Whitelist.ScriptDir != "/srv/scripts" {
		t.Errorf("其它白名单字段不该被改: %+v", got.Whitelist)
	}
	if got.AppliedVersion != 0 {
		t.Errorf("appliedVersion 不该被保存动作改掉: %d", got.AppliedVersion)
	}

	if _, ok, err := s.SetWhitelist(ctx, "ghost", wl); err != nil || ok {
		t.Errorf("不存在的机器应当 ok=false, err=nil: ok=%v err=%v", ok, err)
	}
}
