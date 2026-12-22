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
	return map[string]any{"rows": []map[string]any{
		{"usePct": 42, "mountPoint": "/data"},
	}}, nil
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
