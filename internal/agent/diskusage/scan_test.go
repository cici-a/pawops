package diskusage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"path"
	"runtime"
	"sort"
	"strings"
	"testing"

	"paw/internal/proto"
)

type fakeNode struct {
	path  string
	entry walkEntry
	err   error
}

// fakeWalk 用内存节点模拟 filepath.WalkDir 的回调与 SkipDir/SkipAll 语义。
func fakeWalk(nodes []fakeNode) walkFunc {
	return func(root string, fn func(path string, entry walkEntry, err error) error) error {
		byPath := make(map[string]fakeNode, len(nodes))
		children := make(map[string][]string)
		for _, n := range nodes {
			byPath[n.path] = n
			parent := path.Dir(n.path)
			if parent != n.path {
				children[parent] = append(children[parent], n.path)
			}
		}
		for p := range children {
			sort.Strings(children[p])
		}

		stop := errors.New("fake walk stop")
		var walk func(string) error
		walk = func(path string) error {
			n, ok := byPath[path]
			if !ok {
				return nil
			}
			if n.err != nil {
				callErr := fn(path, walkEntry{}, n.err)
				if callErr != nil {
					if errors.Is(callErr, fs.SkipAll) {
						return stop
					}
					return callErr
				}
				return nil
			}
			callErr := fn(path, n.entry, nil)
			if callErr != nil {
				if errors.Is(callErr, fs.SkipAll) {
					return stop
				}
				if errors.Is(callErr, fs.SkipDir) {
					return nil
				}
				return callErr
			}
			if n.entry.IsDir {
				for _, child := range children[path] {
					if err := walk(child); err != nil {
						return err
					}
				}
			}
			return nil
		}

		err := walk(root)
		if errors.Is(err, stop) {
			return nil
		}
		return err
	}
}

func testDir(dev, ino uint64) walkEntry {
	return walkEntry{IsDir: true, Dev: dev, Ino: ino}
}

func testFile(dev, ino uint64, blocks int64) walkEntry {
	return walkEntry{IsRegular: true, Dev: dev, Ino: ino, Blocks: blocks}
}

func TestShouldSkipFS(t *testing.T) {
	cases := map[string]bool{
		"tmpfs":      true,
		"proc":       true,
		"sysfs":      true,
		"devtmpfs":   true,
		"nfs":        true,
		"nfs4":       true,
		"cifs":       true,
		"smb3":       true,
		"fuse":       true,
		"fuse.sshfs": true,
		"ceph":       true,
		"9p":         true,
		"TMPFS":      true,
		"ext4":       false,
		"xfs":        false,
		"overlay":    false,
		"vfat":       false,
		"btrfs":      false,
	}
	for fstype, want := range cases {
		if got := shouldSkipFS(fstype); got != want {
			t.Errorf("shouldSkipFS(%q)=%v，期望 %v", fstype, got, want)
		}
	}
}

func TestParseMountsAndUnescape(t *testing.T) {
	input := "/dev/sda1 / ext4 rw,relatime 0 0\n" +
		"/dev/sdb1 /mnt/disk\\0401 xfs rw 0 0\n" +
		"\n" +
		"# comment\n"
	entries, err := parseMounts(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parseMounts 失败: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("应解析出 2 行，实际 %d", len(entries))
	}
	if entries[0].Device != "/dev/sda1" || entries[0].MountPoint != "/" || entries[0].FSType != "ext4" {
		t.Errorf("首行解析错误: %+v", entries[0])
	}
	if entries[1].MountPoint != "/mnt/disk 1" {
		t.Errorf("八进制转义未还原: %+v", entries[1])
	}

	if got := unescape(`/mnt/disk\0401`); got != "/mnt/disk 1" {
		t.Errorf("unescape 错误: %q", got)
	}
	if got := unescape("/plain/path"); got != "/plain/path" {
		t.Errorf("无转义时不该改变: %q", got)
	}
}

func TestCleanMountPointAndSelectMount(t *testing.T) {
	cleanCases := []struct {
		in      string
		want    string
		wantErr string
	}{
		{in: "/", want: "/"},
		{in: "/data/", want: "/data"},
		{in: "/data//x", want: "/data/x"},
		{in: "", wantErr: "diskusage: 挂载点不能为空"},
		{in: "   ", wantErr: "diskusage: 挂载点不能为空"},
		{in: "data", wantErr: "diskusage: 挂载点必须是绝对路径"},
		{in: "/data/../etc", wantErr: "diskusage: 挂载点不能包含 .."},
	}
	for _, c := range cleanCases {
		got, err := cleanMountPoint(c.in)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("cleanMountPoint(%q) err=%v，期望包含 %q", c.in, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("cleanMountPoint(%q) 失败: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("cleanMountPoint(%q)=%q，期望 %q", c.in, got, c.want)
		}
	}

	entries := []mountEntry{
		{Device: "rootfs", MountPoint: "/", FSType: "rootfs"},
		{Device: "/dev/sda1", MountPoint: "/", FSType: "ext4"},
		{Device: "/dev/sdb1", MountPoint: "/data", FSType: "xfs"},
		{Device: "tmpfs", MountPoint: "/dev/shm", FSType: "tmpfs"},
		{Device: "server:/exp", MountPoint: "/mnt/nfs", FSType: "nfs4"},
		{Device: "/dev/sdc1", MountPoint: "/mnt/disk 1", FSType: "ext4"},
	}
	selCases := []struct {
		name       string
		mountPoint string
		wantDevice string
		wantFS     string
		wantErr    string
	}{
		{name: "lastWins", mountPoint: "/", wantDevice: "/dev/sda1", wantFS: "ext4"},
		{name: "cleanTrailingSlash", mountPoint: "/data/", wantDevice: "/dev/sdb1", wantFS: "xfs"},
		{name: "escapedSpace", mountPoint: "/mnt/disk 1", wantDevice: "/dev/sdc1", wantFS: "ext4"},
		{name: "missing", mountPoint: "/missing", wantErr: "diskusage: 挂载点不存在: /missing"},
		{name: "tmpfs", mountPoint: "/dev/shm", wantErr: "diskusage: 挂载点不是本地文件系统: /dev/shm"},
		{name: "nfs", mountPoint: "/mnt/nfs", wantErr: "diskusage: 挂载点不是本地文件系统: /mnt/nfs"},
		{name: "empty", mountPoint: "", wantErr: "diskusage: 挂载点不能为空"},
	}
	for _, c := range selCases {
		t.Run(c.name, func(t *testing.T) {
			got, err := selectMount(entries, c.mountPoint)
			if c.wantErr != "" {
				if err == nil || err.Error() != c.wantErr {
					t.Errorf("selectMount(%q) err=%v，期望 %q", c.mountPoint, err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("selectMount(%q) 失败: %v", c.mountPoint, err)
			}
			if got.Device != c.wantDevice || got.FSType != c.wantFS {
				t.Errorf("selectMount(%q)=%+v，期望 device=%s fstype=%s", c.mountPoint, got, c.wantDevice, c.wantFS)
			}
		})
	}
}

func TestCalcUsePct(t *testing.T) {
	cases := []struct {
		used, avail int64
		want        int
	}{
		{0, 100, 0},
		{50, 50, 50},
		{1, 2, 34},
		{0, 0, 0},
		{99, 1, 99},
		{100, 0, 100},
	}
	for _, c := range cases {
		if got := calcUsePct(c.used, c.avail); got != c.want {
			t.Errorf("calcUsePct(%d,%d)=%d，期望 %d", c.used, c.avail, got, c.want)
		}
	}
}

func TestUsagePctRound2(t *testing.T) {
	cases := []struct {
		size, total int64
		want        float64
	}{
		{1, 3, 33.33},
		{2, 3, 66.67},
		{100, 100, 100},
		{0, 100, 0},
		{100, 0, 0},
		{-1, 100, 0},
	}
	for _, c := range cases {
		got := usagePct(c.size, c.total)
		if math.Abs(got-c.want) > 1e-9 {
			t.Errorf("usagePct(%d,%d)=%v，期望 %v", c.size, c.total, got, c.want)
		}
	}
}

func TestDominates(t *testing.T) {
	cases := []struct {
		parent, child int64
		want          bool
	}{
		{100, 90, true},
		{100, 89, false},
		{110, 99, true},
		{110, 98, false},
		{1, 1, true},
		{9, 9, true},
		{10, 9, true},
		{10, 8, false},
		{0, 0, false},
	}
	for _, c := range cases {
		if got := dominates(c.parent, c.child); got != c.want {
			t.Errorf("dominates(%d,%d)=%v，期望 %v", c.parent, c.child, got, c.want)
		}
	}
}

func TestSortAndDedupeMounts(t *testing.T) {
	in := []scanFS{
		{DiskUsageFS: proto.DiskUsageFS{MountPoint: "/data/long"}, Dev: 1, Ino: 5},
		{DiskUsageFS: proto.DiskUsageFS{MountPoint: "/"}, Dev: 1, Ino: 1},
		{DiskUsageFS: proto.DiskUsageFS{MountPoint: "/data"}, Dev: 1, Ino: 5},
		{DiskUsageFS: proto.DiskUsageFS{MountPoint: "/boot"}, Dev: 1, Ino: 2},
		{DiskUsageFS: proto.DiskUsageFS{MountPoint: "/"}, Dev: 1, Ino: 1},
	}
	out := sortAndDedupeMounts(in)
	if len(in) != 5 {
		t.Fatalf("不应修改输入切片长度，实际 %d", len(in))
	}
	want := []string{"/", "/boot", "/data"}
	if len(out) != len(want) {
		t.Fatalf("去重后应有 %d 个挂载点，实际 %+v", len(want), out)
	}
	for i, w := range want {
		if out[i].MountPoint != w {
			t.Errorf("第 %d 个挂载点=%q，期望 %q", i, out[i].MountPoint, w)
		}
	}
	if out[2].Dev != 1 || out[2].Ino != 5 {
		t.Errorf("去重应保留较短路径的挂载: %+v", out[2])
	}
}

func TestScanCoreEmptyResult(t *testing.T) {
	res := scanCore(context.Background(), nil, nil, nil, scanOptions{})
	if res.Filesystems == nil || res.TopDirs == nil || res.TopFiles == nil {
		t.Errorf("空结果切片不应为 nil: %+v", res)
	}
	if res.Truncated {
		t.Errorf("空扫描不应标记截断")
	}
}

func TestScanCoreTopDirsTop10(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       1000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{{path: "/", entry: testDir(1, 1)}}
	for i := 1; i <= 12; i++ {
		name := fmt.Sprintf("/d%02d", i)
		nodes = append(nodes,
			fakeNode{path: name, entry: testDir(1, uint64(100+i))},
			fakeNode{path: name + "/f", entry: testFile(1, uint64(200+i), int64(i))},
		)
	}

	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{})
	if res.Truncated {
		t.Fatalf("不应截断: %s", res.TruncatedReason)
	}
	if len(res.Filesystems) != 1 || res.Filesystems[0] != sf.DiskUsageFS {
		t.Errorf("文件系统信息错误: %+v", res.Filesystems)
	}
	if res.ScannedEntries != 25 || res.ScannedDirs != 13 || res.ScannedFiles != 12 || res.Skipped != 0 {
		t.Errorf("计数错误: entries=%d dirs=%d files=%d skipped=%d",
			res.ScannedEntries, res.ScannedDirs, res.ScannedFiles, res.Skipped)
	}

	if len(res.TopDirs) != 10 {
		t.Fatalf("目录 TOP10 应有 10 项，实际 %d: %+v", len(res.TopDirs), res.TopDirs)
	}
	for i := 0; i < 10; i++ {
		wantBlocks := int64(12 - i)
		wantPath := fmt.Sprintf("/d%02d", 12-i)
		d := res.TopDirs[i]
		if d.Rank != i+1 || d.Path != wantPath || d.Size != wantBlocks*512 {
			t.Errorf("第 %d 个目录错误: %+v", i, d)
		}
		if d.MountPoint != "/" || d.Filesystem != "/dev/sda1" {
			t.Errorf("目录缺少挂载信息: %+v", d)
		}
	}
	if math.Abs(res.TopDirs[0].UsagePct-1.2) > 1e-9 {
		t.Errorf("目录使用率错误: %v", res.TopDirs[0].UsagePct)
	}

	if len(res.TopFiles) != 10 {
		t.Fatalf("文件 TOP10 应有 10 项，实际 %d: %+v", len(res.TopFiles), res.TopFiles)
	}
	for i := 0; i < 10; i++ {
		wantBlocks := int64(12 - i)
		wantPath := fmt.Sprintf("/d%02d/f", 12-i)
		f := res.TopFiles[i]
		if f.Rank != i+1 || f.Path != wantPath || f.Size != wantBlocks*512 {
			t.Errorf("第 %d 个文件错误: %+v", i, f)
		}
	}
	if math.Abs(res.TopFiles[0].UsagePct-1.2) > 1e-9 {
		t.Errorf("文件使用率错误: %v", res.TopFiles[0].UsagePct)
	}
}

func TestScanCoreDownDrill(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       12000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/p", entry: testDir(1, 2)},
		{path: "/p/direct", entry: testFile(1, 102, 10)},
		{path: "/p/c", entry: testDir(1, 3)},
		{path: "/p/c/f", entry: testFile(1, 103, 100)},
		{path: "/q", entry: testDir(1, 4)},
		{path: "/q/direct", entry: testFile(1, 104, 20)},
		{path: "/q/c", entry: testDir(1, 5)},
		{path: "/q/c/f", entry: testFile(1, 105, 100)},
		{path: "/a", entry: testDir(1, 6)},
		{path: "/a/big", entry: testDir(1, 7)},
		{path: "/a/big/f", entry: testFile(1, 106, 50)},
		{path: "/multi", entry: testDir(1, 8)},
		{path: "/multi/a", entry: testDir(1, 9)},
		{path: "/multi/a/f", entry: testFile(1, 107, 60)},
		{path: "/multi/b", entry: testDir(1, 10)},
		{path: "/multi/b/f", entry: testFile(1, 108, 40)},
	}

	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{})
	if res.Truncated {
		t.Fatalf("不应截断: %s", res.TruncatedReason)
	}

	wantPaths := []string{"/q", "/p/c", "/q/c", "/multi/a", "/a/big", "/multi/b"}
	wantBlocks := []int64{120, 100, 100, 60, 50, 40}
	if len(res.TopDirs) != len(wantPaths) {
		t.Fatalf("目录结果数量=%d，期望 %d: %+v", len(res.TopDirs), len(wantPaths), res.TopDirs)
	}
	for i := range wantPaths {
		d := res.TopDirs[i]
		if d.Rank != i+1 || d.Path != wantPaths[i] || d.Size != wantBlocks[i]*512 {
			t.Errorf("第 %d 个目录错误: %+v，期望 path=%s size=%d", i, d, wantPaths[i], wantBlocks[i]*512)
		}
	}
	if math.Abs(res.TopDirs[0].UsagePct-1.0) > 1e-9 {
		t.Errorf("/q 使用率错误: %v", res.TopDirs[0].UsagePct)
	}
	if math.Abs(res.TopDirs[1].UsagePct-0.83) > 1e-9 {
		t.Errorf("/p/c 使用率错误: %v", res.TopDirs[1].UsagePct)
	}

	for _, d := range res.TopDirs {
		switch d.Path {
		case "/p", "/", "/a", "/multi":
			t.Errorf("不应出现在 TOP 目录中: %s", d.Path)
		}
	}
}

func TestScanCoreHardlinkAndSymlink(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       1000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/d", entry: testDir(1, 2)},
		{path: "/d/a", entry: testFile(1, 10, 10)},
		{path: "/d/b", entry: testFile(1, 10, 10)}, // 与 a 是同一硬链接 inode
		{path: "/d/sym", entry: walkEntry{Dev: 1, Ino: 11}},
		{path: "/d/sock", entry: walkEntry{Dev: 1, Ino: 12}},
	}

	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{})
	if res.ScannedEntries != 6 || res.ScannedDirs != 2 || res.ScannedFiles != 2 || res.Skipped != 0 {
		t.Errorf("计数错误: entries=%d dirs=%d files=%d skipped=%d",
			res.ScannedEntries, res.ScannedDirs, res.ScannedFiles, res.Skipped)
	}
	if len(res.TopFiles) != 1 {
		t.Fatalf("硬链接应只计一次，实际 %+v", res.TopFiles)
	}
	if res.TopFiles[0].Path != "/d/a" || res.TopFiles[0].Size != 10*512 || res.TopFiles[0].Rank != 1 {
		t.Errorf("TOP 文件错误: %+v", res.TopFiles[0])
	}
	if len(res.TopDirs) != 1 {
		t.Fatalf("目录结果错误: %+v", res.TopDirs)
	}
	if res.TopDirs[0].Path != "/d" || res.TopDirs[0].Size != 10*512 {
		t.Errorf("目录大小应按去重后的硬链接计算: %+v", res.TopDirs[0])
	}
}

func TestScanCoreMountPruneAndDevSkip(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       10000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/data", entry: testDir(1, 2)},
		{path: "/data/file", entry: testFile(1, 10, 10)},
		{path: "/mnt", entry: testDir(1, 3)},
		{path: "/mnt/file", entry: testFile(1, 11, 100)},
		{path: "/other", entry: testDir(2, 4)},
		{path: "/other/file", entry: testFile(2, 12, 200)},
		{path: "/rootfile", entry: testFile(1, 13, 5)},
		{path: "/mntfile", entry: testFile(1, 14, 50)},
	}
	mounts := map[string]bool{"/": true, "/mnt": true, "/mntfile": true}

	res := scanCore(context.Background(), []scanFS{sf}, mounts, fakeWalk(nodes), scanOptions{})
	if res.ScannedEntries != 7 || res.ScannedDirs != 2 || res.ScannedFiles != 2 || res.Skipped != 0 {
		t.Errorf("剪枝计数错误: entries=%d dirs=%d files=%d skipped=%d",
			res.ScannedEntries, res.ScannedDirs, res.ScannedFiles, res.Skipped)
	}
	if len(res.TopFiles) != 2 {
		t.Fatalf("跨挂载点/跨设备文件不应入选: %+v", res.TopFiles)
	}
	if res.TopFiles[0].Path != "/data/file" || res.TopFiles[0].Size != 10*512 ||
		res.TopFiles[1].Path != "/rootfile" || res.TopFiles[1].Size != 5*512 {
		t.Errorf("TOP 文件错误: %+v", res.TopFiles)
	}
	if len(res.TopDirs) != 2 || res.TopDirs[0].Path != "/" || res.TopDirs[1].Path != "/data" {
		t.Fatalf("TOP 目录错误: %+v", res.TopDirs)
	}
	if res.TopDirs[0].Size != 15*512 || res.TopDirs[1].Size != 10*512 {
		t.Errorf("目录大小错误: %+v", res.TopDirs)
	}
	for _, f := range res.TopFiles {
		if f.Path == "/mnt/file" || f.Path == "/other/file" || f.Path == "/mntfile" {
			t.Errorf("被剪枝路径不应出现: %+v", f)
		}
	}
}

func TestScanCoreTruncation(t *testing.T) {
	t.Run("maxEntries", func(t *testing.T) {
		sf := scanFS{
			DiskUsageFS: proto.DiskUsageFS{
				Filesystem: "/dev/sda1",
				MountPoint: "/",
				Type:       "ext4",
				Size:       1000 * 512,
			},
			Dev: 1,
			Ino: 1,
		}
		nodes := []fakeNode{{path: "/", entry: testDir(1, 1)}}
		for i := 1; i <= 5; i++ {
			nodes = append(nodes, fakeNode{
				path:  fmt.Sprintf("/f%d", i),
				entry: testFile(1, uint64(10+i), int64(i)),
			})
		}

		res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{MaxEntries: 3})
		if !res.Truncated || !strings.Contains(res.TruncatedReason, "条目") {
			t.Errorf("应标记条目数截断: %+v", res)
		}
		if res.ScannedEntries != 3 || res.ScannedFiles != 2 || res.ScannedDirs != 1 {
			t.Errorf("截断后计数错误: entries=%d files=%d dirs=%d",
				res.ScannedEntries, res.ScannedFiles, res.ScannedDirs)
		}
		if len(res.TopFiles) != 2 || res.TopFiles[0].Path != "/f2" || res.TopFiles[1].Path != "/f1" {
			t.Errorf("部分结果 TOP 文件错误: %+v", res.TopFiles)
		}
		if len(res.TopDirs) != 1 || res.TopDirs[0].Path != "/" || res.TopDirs[0].Size != 3*512 {
			t.Errorf("部分结果目录大小错误: %+v", res.TopDirs)
		}
	})

	t.Run("maxDirs", func(t *testing.T) {
		sf := scanFS{
			DiskUsageFS: proto.DiskUsageFS{
				Filesystem: "/dev/sda1",
				MountPoint: "/",
				Type:       "ext4",
				Size:       1000 * 512,
			},
			Dev: 1,
			Ino: 1,
		}
		nodes := []fakeNode{
			{path: "/", entry: testDir(1, 1)},
			{path: "/a", entry: testDir(1, 2)},
			{path: "/a/f", entry: testFile(1, 10, 10)},
			{path: "/b", entry: testDir(1, 3)},
			{path: "/b/f", entry: testFile(1, 11, 20)},
			{path: "/c", entry: testDir(1, 4)},
		}

		res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{MaxDirs: 2})
		if !res.Truncated || !strings.Contains(res.TruncatedReason, "目录") {
			t.Errorf("应标记目录数截断: %+v", res)
		}
		if res.ScannedEntries != 4 || res.ScannedDirs != 2 || res.ScannedFiles != 1 {
			t.Errorf("截断后计数错误: entries=%d dirs=%d files=%d",
				res.ScannedEntries, res.ScannedDirs, res.ScannedFiles)
		}
		if len(res.TopDirs) != 1 || res.TopDirs[0].Path != "/a" || res.TopDirs[0].Size != 10*512 {
			t.Errorf("部分结果 TOP 目录错误: %+v", res.TopDirs)
		}
	})
}

func TestScanCoreContextTimeoutPartial(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       10000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/a", entry: testFile(1, 10, 10)},
		{path: "/b", entry: testFile(1, 11, 20)},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base := fakeWalk(nodes)
	walk := func(root string, fn func(path string, entry walkEntry, err error) error) error {
		return base(root, func(path string, entry walkEntry, err error) error {
			callErr := fn(path, entry, err)
			if path == "/a" {
				cancel()
			}
			return callErr
		})
	}

	res := scanCore(ctx, []scanFS{sf}, map[string]bool{"/": true}, walk, scanOptions{})
	if !res.Truncated || !strings.Contains(res.TruncatedReason, "扫描超时") {
		t.Errorf("应标记扫描超时截断: %+v", res)
	}
	if res.ScannedEntries != 2 || res.ScannedFiles != 1 || res.ScannedDirs != 1 {
		t.Errorf("超时部分结果计数错误: entries=%d files=%d dirs=%d",
			res.ScannedEntries, res.ScannedFiles, res.ScannedDirs)
	}
	if len(res.Filesystems) != 1 {
		t.Errorf("超时部分结果应保留已扫描文件系统: %+v", res.Filesystems)
	}
	if len(res.TopFiles) != 1 || res.TopFiles[0].Path != "/a" {
		t.Errorf("超时部分结果 TOP 文件错误: %+v", res.TopFiles)
	}
	if len(res.TopDirs) != 1 || res.TopDirs[0].Path != "/" || res.TopDirs[0].Size != 10*512 {
		t.Errorf("超时部分结果 TOP 目录错误: %+v", res.TopDirs)
	}
}

func TestScanCoreErrorEntrySkipped(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       1000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/bad", err: errors.New("permission denied")},
		{path: "/ok", entry: testFile(1, 10, 5)},
	}

	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{})
	if res.Skipped != 1 {
		t.Errorf("权限错误应计入 skipped，实际 %d", res.Skipped)
	}
	if res.ScannedFiles != 1 || len(res.TopFiles) != 1 || res.TopFiles[0].Path != "/ok" {
		t.Errorf("权限错误不应中断扫描: %+v", res.TopFiles)
	}
	if res.ScannedEntries != 3 || res.ScannedDirs != 1 {
		t.Errorf("错误条目计数错误: entries=%d dirs=%d", res.ScannedEntries, res.ScannedDirs)
	}
}

func TestScanCoreTopFilesTieAndRank(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       100 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/a", entry: testFile(1, 10, 10)},
		{path: "/b", entry: testFile(1, 11, 10)},
		{path: "/c", entry: testFile(1, 12, 5)},
	}

	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{})
	if len(res.TopFiles) != 3 {
		t.Fatalf("TOP 文件数量错误: %+v", res.TopFiles)
	}
	wantPaths := []string{"/a", "/b", "/c"}
	wantBlocks := []int64{10, 10, 5}
	for i := range wantPaths {
		f := res.TopFiles[i]
		if f.Rank != i+1 || f.Path != wantPaths[i] || f.Size != wantBlocks[i]*512 {
			t.Errorf("第 %d 个文件错误: %+v", i, f)
		}
	}
	if math.Abs(res.TopFiles[0].UsagePct-10) > 1e-9 {
		t.Errorf("文件使用率错误: %v", res.TopFiles[0].UsagePct)
	}
}

func TestScanDiskUsageSmoke(t *testing.T) {
	if runtime.GOOS != "linux" {
		_, err := scanDiskUsage(context.Background(), scanOptions{MountPoint: "/", MaxEntries: 5, MaxDirs: 5})
		if err == nil || err.Error() != "diskusage: 仅支持 Linux" {
			t.Errorf("非 Linux 应返回明确错误，实际: %v", err)
		}
		t.Skip("真实磁盘扫描仅在 Linux 上执行")
	}

	res, err := scanDiskUsage(context.Background(), scanOptions{MountPoint: "/", MaxEntries: 5, MaxDirs: 5})
	if err != nil {
		t.Fatalf("scanDiskUsage 失败: %v", err)
	}
	if res.MountPoint != "/" {
		t.Errorf("Result.MountPoint=%q，期望 /", res.MountPoint)
	}
	if res.ScannedEntries > 5 {
		t.Errorf("ScannedEntries 超过上限: %d", res.ScannedEntries)
	}
	if res.Filesystems == nil || res.TopDirs == nil || res.TopFiles == nil {
		t.Errorf("结果切片不应为 nil: %+v", res)
	}
	if len(res.Filesystems) != 1 || res.Filesystems[0].MountPoint != "/" {
		t.Fatalf("应只包含选中的挂载点 /: %+v", res.Filesystems)
	}
	for _, f := range res.Filesystems {
		if f.MountPoint == "" || f.Filesystem == "" {
			t.Errorf("文件系统缺少字段: %+v", f)
		}
		if f.UsePct < 0 || f.UsePct > 100 {
			t.Errorf("使用率越界: %+v", f)
		}
	}
	for i, d := range res.TopDirs {
		if d.Rank != i+1 || d.Path == "" || d.UsagePct < 0 {
			t.Errorf("目录行非法: %+v", d)
		}
	}
	for i, f := range res.TopFiles {
		if f.Rank != i+1 || f.Path == "" || f.UsagePct < 0 {
			t.Errorf("文件行非法: %+v", f)
		}
	}
	if res.Truncated && res.TruncatedReason == "" {
		t.Errorf("截断时应有原因")
	}
}

func TestScanDiskUsageRejectsInvalidMountPoint(t *testing.T) {
	cases := []struct {
		name       string
		mountPoint string
		want       string
	}{
		{"empty", "", "diskusage: 挂载点不能为空"},
		{"relative", "data", "diskusage: 挂载点必须是绝对路径"},
		{"dotdot", "/data/../etc", "diskusage: 挂载点不能包含 .."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := scanDiskUsage(context.Background(), scanOptions{MountPoint: c.mountPoint})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("scanDiskUsage(%q) 错误=%v，期望包含 %q", c.mountPoint, err, c.want)
			}
		})
	}
}

func TestScanCoreSkipsAggregateParentWithTinyDirectFiles(t *testing.T) {
	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       100000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/tiny", entry: testFile(1, 2, 1)},
		{path: "/big", entry: testDir(1, 3)},
		{path: "/big/a", entry: testFile(1, 4, 100)},
		{path: "/big/b", entry: testFile(1, 5, 100)},
	}
	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{"/": true}, fakeWalk(nodes), scanOptions{})
	if len(res.TopDirs) != 1 || res.TopDirs[0].Path != "/big" || res.TopDirs[0].Size != 200*512 {
		t.Errorf("根目录只有极少量直接文件时不应上榜，应展示子目录 /big: %+v", res.TopDirs)
	}
}

func TestScanCoreSelectedMountOnly(t *testing.T) {
	dataFS := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sdb1",
			MountPoint: "/data",
			Type:       "xfs",
			Size:       10000 * 512,
		},
		Dev: 2,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/other", entry: testDir(1, 2)},
		{path: "/other/big", entry: testFile(1, 10, 500)},
		{path: "/data", entry: testDir(2, 1)},
		{path: "/data/a", entry: testFile(2, 11, 100)},
		{path: "/data/sub", entry: testDir(2, 2)},
		{path: "/data/sub/b", entry: testFile(2, 12, 50)},
	}
	mounts := map[string]bool{"/": true, "/data": true, "/boot": true, "/dev/shm": true}
	res := scanCore(context.Background(), []scanFS{dataFS}, mounts, fakeWalk(nodes), scanOptions{})

	if len(res.Filesystems) != 1 || res.Filesystems[0].MountPoint != "/data" {
		t.Fatalf("只应包含选中的 /data 文件系统: %+v", res.Filesystems)
	}
	if res.ScannedFiles != 2 || res.ScannedDirs != 2 {
		t.Errorf("只应扫描 /data 下的条目，实际 files=%d dirs=%d", res.ScannedFiles, res.ScannedDirs)
	}
	for _, d := range res.TopDirs {
		if d.Path != "/data" && !strings.HasPrefix(d.Path, "/data/") {
			t.Errorf("目录结果不应来自其他挂载点: %+v", d)
		}
	}
	if len(res.TopFiles) != 2 {
		t.Fatalf("TopFiles 应只来自 /data: %+v", res.TopFiles)
	}
	for _, f := range res.TopFiles {
		if !strings.HasPrefix(f.Path, "/data/") {
			t.Errorf("文件结果不应来自其他挂载点: %+v", f)
		}
	}
}

func TestScanCoreRootPrunesOtherMountPoints(t *testing.T) {
	rootFS := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "/dev/sda1",
			MountPoint: "/",
			Type:       "ext4",
			Size:       10000 * 512,
		},
		Dev: 1,
		Ino: 1,
	}
	nodes := []fakeNode{
		{path: "/", entry: testDir(1, 1)},
		{path: "/etc", entry: testDir(1, 2)},
		{path: "/etc/f", entry: testFile(1, 10, 10)},
		{path: "/boot", entry: testDir(1, 3)},
		{path: "/boot/vmlinuz", entry: testFile(1, 11, 100)},
		{path: "/data", entry: testDir(1, 4)},
		{path: "/data/f", entry: testFile(1, 12, 200)},
		{path: "/dev", entry: testDir(1, 5)},
		{path: "/dev/shm", entry: testDir(1, 6)},
		{path: "/dev/shm/f", entry: testFile(1, 13, 300)},
	}
	mounts := map[string]bool{"/": true, "/boot": true, "/data": true, "/dev/shm": true}
	res := scanCore(context.Background(), []scanFS{rootFS}, mounts, fakeWalk(nodes), scanOptions{})

	if res.ScannedFiles != 1 {
		t.Errorf("只应扫描 / 所在文件系统内的文件，实际 files=%d", res.ScannedFiles)
	}
	if res.ScannedDirs != 3 {
		t.Errorf("不应进入 /boot、/data、/dev/shm 内部，实际 dirs=%d", res.ScannedDirs)
	}
	if res.ScannedEntries != 7 {
		t.Errorf("条目数=%d，期望 7（/、/etc、/etc/f、/boot、/data、/dev、/dev/shm）", res.ScannedEntries)
	}
	for _, f := range res.TopFiles {
		if f.Path != "/etc/f" {
			t.Errorf("TopFiles 不应包含其他挂载点文件: %+v", f)
		}
	}
	for _, d := range res.TopDirs {
		if d.Path == "/boot" || d.Path == "/data" || strings.HasPrefix(d.Path, "/dev/shm") {
			t.Errorf("TopDirs 不应包含其他挂载点: %+v", d)
		}
	}
}
