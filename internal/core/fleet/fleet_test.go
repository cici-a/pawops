package fleet

import (
	"context"
	"sync"
	"testing"
	"time"

	"paw/internal/core/metricstore"
)

type fakeNode struct {
	mu        sync.Mutex
	calls     int
	active    int
	maxActive int
	delay     time.Duration
	rows      []map[string]any
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.mu.Lock()
	f.calls++
	f.active++
	if f.active > f.maxActive {
		f.maxActive = f.active
	}
	f.mu.Unlock()
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	f.active--
	f.mu.Unlock()
	rows := f.rows
	if rows == nil {
		rows = []map[string]any{{"usePct": 42, "mountPoint": "/data"}}
	}
	return map[string]any{"rows": rows}, nil
}

func (f *fakeNode) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeNode) peak() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxActive
}

func emptyLatest(context.Context, string) ([]metricstore.MachinePoint, error) { return nil, nil }

func TestDiskSamplesSkipsOfflineAndCaches(t *testing.T) {
	now := time.Now()
	node := &fakeNode{}
	cache := NewDiskCache(time.Minute)
	machines := []Machine{
		{ID: "a", HostIP: "10.0.0.1", LastSeenAt: now.Format(time.RFC3339)},
		{ID: "b", HostIP: "10.0.0.2", LastSeenAt: now.Add(-10 * time.Minute).Format(time.RFC3339)},
	}
	opt := Options{Node: node, Latest: emptyLatest, Cache: cache, DiskConcurrency: 2}
	s1, err := Build(context.Background(), machines, opt)
	if err != nil {
		t.Fatal(err)
	}
	if node.callCount() != 1 {
		t.Fatalf("离线机不应请求 fs.df，调用次数 %d", node.callCount())
	}
	if len(s1.Disk) != 2 || s1.Disk[0].MachineID != "a" || s1.Disk[0].Value == nil || *s1.Disk[0].Value != 42 || s1.Disk[0].Dim != "/data" {
		t.Errorf("在线机磁盘排名不对: %+v", s1.Disk)
	}
	if s1.Disk[1].MachineID != "b" || s1.Disk[1].Value != nil {
		t.Errorf("离线机不应有磁盘值: %+v", s1.Disk)
	}
	// 第二次应命中缓存，不再调用节点。
	if _, err := Build(context.Background(), machines, opt); err != nil {
		t.Fatal(err)
	}
	if node.callCount() != 1 {
		t.Errorf("缓存期内不应重复请求节点，实际 %d", node.callCount())
	}
}

func TestDiskSamplesConcurrencyLimit(t *testing.T) {
	now := time.Now()
	node := &fakeNode{delay: 30 * time.Millisecond}
	var machines []Machine
	for i := 0; i < 8; i++ {
		machines = append(machines, Machine{
			ID:         string(rune('a' + i)),
			HostIP:     "10.0.0." + string(rune('1'+i)),
			LastSeenAt: now.Format(time.RFC3339),
		})
	}
	_, err := Build(context.Background(), machines, Options{
		Node: node, Latest: emptyLatest, DiskConcurrency: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if node.callCount() != 8 {
		t.Fatalf("应调用 8 次，实际 %d", node.callCount())
	}
	if node.peak() > 2 {
		t.Errorf("并发峰值应 <= 2，实际 %d", node.peak())
	}
}

func TestDiskSamplesExcludeSystemMounts(t *testing.T) {
	now := time.Now()
	node := &fakeNode{rows: []map[string]any{
		{"usePct": 49, "mountPoint": "/", "type": "xfs"},
		{"usePct": 70, "mountPoint": "/boot", "type": "ext4"},
		{"usePct": 80, "mountPoint": "/boot/efi", "type": "vfat"},
		{"usePct": 90, "mountPoint": "/var/lib/mysql", "type": "xfs"},
		{"usePct": 88, "mountPoint": "/usr/local", "type": "xfs"},
		{"usePct": 85, "mountPoint": "/opt/app", "type": "xfs"},
		{"usePct": 86, "mountPoint": "/home/u", "type": "xfs"},
		{"usePct": 77, "mountPoint": "/tmp", "type": "xfs"},
		{"usePct": 99, "mountPoint": "/mnt/tmpfs", "type": "tmpfs"},
		{"usePct": 4, "mountPoint": "/data", "type": "xfs"},
		{"usePct": 12, "mountPoint": "/application", "type": "xfs"},
		{"usePct": 20, "mountPoint": "/mnt/data", "type": "xfs"},
		{"usePct": 25, "mountPoint": "/srv/app", "type": "xfs"},
		{"usePct": 30, "mountPoint": "/bootloader", "type": "xfs"},
	}}
	machines := []Machine{{ID: "a", HostIP: "10.0.0.1", LastSeenAt: now.Format(time.RFC3339)}}
	cache := NewDiskCache(time.Minute)
	base := Options{Node: node, Latest: emptyLatest, Cache: cache}

	s, err := Build(context.Background(), machines, base)
	if err != nil {
		t.Fatal(err)
	}
	if s.Disk[0].Value == nil || *s.Disk[0].Value != 99 || s.Disk[0].Dim != "/mnt/tmpfs" {
		t.Fatalf("默认模式应取全部挂载点最高值: %+v", s.Disk[0])
	}

	opt := base
	opt.DiskExcludeSystem = true
	s, err = Build(context.Background(), machines, opt)
	if err != nil {
		t.Fatal(err)
	}
	if s.Disk[0].Value == nil || *s.Disk[0].Value != 30 || s.Disk[0].Dim != "/bootloader" {
		t.Fatalf("排除系统挂载后应保留 /bootloader 并取 /bootloader=30: %+v", s.Disk[0])
	}
	if node.callCount() != 1 {
		t.Fatalf("切换过滤应复用原始 df 缓存，节点调用次数 %d", node.callCount())
	}
}

func TestDiskSamplesExcludeSystemKeepsDataMounts(t *testing.T) {
	now := time.Now()
	node := &fakeNode{rows: []map[string]any{
		{"usePct": 70, "mountPoint": "/boot", "type": "ext4"},
		{"usePct": 49, "mountPoint": "/", "type": "xfs"},
		{"usePct": 4, "mountPoint": "/data", "type": "xfs"},
		{"usePct": 12, "mountPoint": "/application", "type": "xfs"},
		{"usePct": 20, "mountPoint": "/mnt/data", "type": "xfs"},
		{"usePct": 25, "mountPoint": "/srv/app", "type": "xfs"},
	}}
	machines := []Machine{{ID: "a", HostIP: "10.0.0.1", LastSeenAt: now.Format(time.RFC3339)}}
	opt := Options{Node: node, Latest: emptyLatest, DiskExcludeSystem: true}
	s, err := Build(context.Background(), machines, opt)
	if err != nil {
		t.Fatal(err)
	}
	if s.Disk[0].Value == nil || *s.Disk[0].Value != 25 || s.Disk[0].Dim != "/srv/app" {
		t.Fatalf("排除系统挂载后应取数据挂载点 /srv/app=25: %+v", s.Disk[0])
	}
}

func TestDiskSamplesExcludeSystemNoDataMount(t *testing.T) {
	now := time.Now()
	node := &fakeNode{rows: []map[string]any{
		{"usePct": 70, "mountPoint": "/boot", "type": "ext4"},
		{"usePct": 49, "mountPoint": "/", "type": "xfs"},
		{"usePct": 90, "mountPoint": "/var", "type": "xfs"},
		{"usePct": 99, "mountPoint": "/dev/shm", "type": "tmpfs"},
	}}
	machines := []Machine{{ID: "a", HostIP: "10.0.0.1", LastSeenAt: now.Format(time.RFC3339)}}
	opt := Options{Node: node, Latest: emptyLatest, DiskExcludeSystem: true}
	s, err := Build(context.Background(), machines, opt)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Disk) != 1 || s.Disk[0].Value != nil || s.Disk[0].Rank != 0 || s.Disk[0].Dim != "" {
		t.Fatalf("全部为系统挂载时应当无值且不占名次: %+v", s.Disk)
	}
}

func TestIsSystemMount(t *testing.T) {
	cases := []struct {
		mp, fs string
		want   bool
	}{
		{"/", "xfs", true},
		{"//", "xfs", true},
		{"/boot", "ext4", true},
		{"/boot/efi", "vfat", true},
		{"/dev/shm", "tmpfs", true},
		{"/var/lib/mysql", "xfs", true},
		{"/usr/local", "xfs", true},
		{"/opt/app", "xfs", true},
		{"/home/user", "xfs", true},
		{"/tmp", "xfs", true},
		{"/mnt/tmpfs", "tmpfs", true},
		{"/data", "xfs", false},
		{"/application", "xfs", false},
		{"/mnt/data", "xfs", false},
		{"/srv/app", "xfs", false},
		{"/bootloader", "xfs", false},
	}
	for _, c := range cases {
		if got := isSystemMount(c.mp, c.fs); got != c.want {
			t.Errorf("isSystemMount(%q, %q)=%v, want %v", c.mp, c.fs, got, c.want)
		}
	}
}
