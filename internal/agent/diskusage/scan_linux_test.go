//go:build linux

package diskusage

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"paw/internal/proto"
)

func TestLinuxWalkAndScanTempDir(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatalf("写测试文件失败: %v", err)
	}
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatalf("创建子目录失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b.txt"), []byte("world"), 0o644); err != nil {
		t.Fatalf("写子目录文件失败: %v", err)
	}
	if err := os.Link(filepath.Join(root, "a.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Fatalf("创建硬链接失败: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, "a.txt"), filepath.Join(root, "sym.txt")); err != nil {
		t.Fatalf("创建符号链接失败: %v", err)
	}

	li, err := os.Lstat(root)
	if err != nil {
		t.Fatalf("Lstat 根目录失败: %v", err)
	}
	st, ok := li.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("无法获取根目录 Stat_t")
	}

	sf := scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: "testfs",
			MountPoint: root,
			Type:       "ext4",
			Size:       1 << 30,
		},
		Dev: uint64(st.Dev),
		Ino: uint64(st.Ino),
	}

	res := scanCore(context.Background(), []scanFS{sf}, map[string]bool{root: true}, linuxWalk, scanOptions{
		MaxEntries: 1000,
		MaxDirs:    1000,
	})
	if res.Truncated {
		t.Fatalf("不应截断: %s", res.TruncatedReason)
	}
	if len(res.Filesystems) != 1 {
		t.Fatalf("文件系统数量错误: %+v", res.Filesystems)
	}
	if res.ScannedDirs != 2 {
		t.Errorf("ScannedDirs=%d，期望 2（根目录 + sub）", res.ScannedDirs)
	}
	if res.ScannedFiles != 3 {
		t.Errorf("ScannedFiles=%d，期望 3（a.txt + 硬链接 + sub/b.txt）", res.ScannedFiles)
	}
	if res.Skipped != 0 {
		t.Errorf("Skipped=%d，期望 0", res.Skipped)
	}
	if len(res.TopFiles) != 2 {
		t.Fatalf("硬链接去重后应有 2 个文件，实际 %+v", res.TopFiles)
	}

	hasA, hasLink := false, false
	for _, f := range res.TopFiles {
		if f.Path == filepath.Join(root, "a.txt") {
			hasA = true
		}
		if f.Path == filepath.Join(root, "link.txt") {
			hasLink = true
		}
	}
	if !hasA || hasLink {
		t.Errorf("硬链接去重结果错误: hasA=%v hasLink=%v files=%+v", hasA, hasLink, res.TopFiles)
	}
	if len(res.TopDirs) == 0 {
		t.Fatal("应至少包含一个目录")
	}
	foundSub := false
	for i, d := range res.TopDirs {
		if d.Rank != i+1 {
			t.Errorf("目录 Rank 错误: %+v", d)
		}
		if d.Path == sub {
			foundSub = true
		}
	}
	if !foundSub {
		t.Errorf("TOP 目录应包含子目录 %s: %+v", sub, res.TopDirs)
	}
}

func TestResolveSelectedFSUsesMountPoint(t *testing.T) {
	root := t.TempDir()
	sf, err := resolveSelectedFS(mountEntry{Device: "testfs", MountPoint: root, FSType: "ext4"}, root)
	if err != nil {
		t.Fatalf("resolveSelectedFS 失败: %v", err)
	}
	if sf.MountPoint != root || sf.Filesystem != "testfs" || sf.Type != "ext4" {
		t.Errorf("文件系统字段错误: %+v", sf)
	}
	if sf.Size <= 0 || sf.Avail < 0 {
		t.Errorf("容量字段错误: %+v", sf)
	}

	missing := filepath.Join(root, "not-exists")
	if _, err := resolveSelectedFS(mountEntry{Device: "testfs", MountPoint: missing, FSType: "ext4"}, missing); err == nil {
		t.Errorf("不存在的挂载点应返回 statfs 错误")
	}
}
