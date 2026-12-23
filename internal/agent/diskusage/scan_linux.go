//go:build linux

package diskusage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"paw/internal/proto"
)

// linuxWalk 用 filepath.WalkDir 遍历目录树，并补齐 syscall.Stat_t 元数据。
// WalkDir 默认不跟随符号链接，Lstat 语义正好满足需求。
func linuxWalk(root string, fn func(path string, entry walkEntry, err error) error) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return fn(path, walkEntry{}, walkErr)
		}
		info, err := d.Info()
		if err != nil {
			return fn(path, walkEntry{}, err)
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fn(path, walkEntry{}, errors.New("diskusage: 无法读取文件系统元数据"))
		}
		return fn(path, walkEntry{
			IsDir:     info.IsDir(),
			IsRegular: info.Mode().IsRegular(),
			Dev:       uint64(st.Dev),
			Ino:       uint64(st.Ino),
			Blocks:    int64(st.Blocks),
		}, nil)
	})
}

// resolveSelectedFS 读取选中挂载点的容量与挂载根元数据；statfs/Lstat 失败直接返回错误。
func resolveSelectedFS(e mountEntry, mountPoint string) (scanFS, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mountPoint, &st); err != nil {
		return scanFS{}, fmt.Errorf("diskusage: 读取挂载点 %s 容量失败: %w", mountPoint, err)
	}
	li, err := os.Lstat(mountPoint)
	if err != nil {
		return scanFS{}, fmt.Errorf("diskusage: 读取挂载点 %s 信息失败: %w", mountPoint, err)
	}
	if !li.IsDir() {
		return scanFS{}, fmt.Errorf("diskusage: 挂载点不是目录: %s", mountPoint)
	}
	sys, ok := li.Sys().(*syscall.Stat_t)
	if !ok {
		return scanFS{}, fmt.Errorf("diskusage: 无法读取挂载点 %s 元数据", mountPoint)
	}

	blockSize := int64(st.Bsize)
	if st.Frsize > 0 {
		blockSize = int64(st.Frsize)
	}
	size := int64(st.Blocks) * blockSize
	avail := int64(st.Bavail) * blockSize
	used := size - int64(st.Bfree)*blockSize

	return scanFS{
		DiskUsageFS: proto.DiskUsageFS{
			Filesystem: e.Device,
			MountPoint: mountPoint,
			Type:       e.FSType,
			Size:       size,
			Used:       used,
			Avail:      avail,
			UsePct:     calcUsePct(used, avail),
		},
		Dev: uint64(sys.Dev),
		Ino: uint64(sys.Ino),
	}, nil
}

func scanDiskUsage(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
	mp, err := cleanMountPoint(opts.MountPoint)
	if err != nil {
		return proto.DiskUsageResult{}, err
	}
	if ctx.Err() != nil {
		res := emptyResult()
		res.MountPoint = mp
		markTruncated(&res, timeoutTruncatedReason)
		return res, nil
	}

	f, err := os.Open("/proc/mounts")
	if err != nil {
		return proto.DiskUsageResult{}, err
	}
	entries, err := parseMounts(f)
	f.Close()
	if err != nil {
		return proto.DiskUsageResult{}, err
	}

	// mountPoints 保留全部挂载点，用于扫描时剪枝，避免进入其他挂载点。
	mountPoints := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.MountPoint == "" {
			continue
		}
		mountPoints[filepath.Clean(e.MountPoint)] = true
	}

	selected, err := selectMount(entries, mp)
	if err != nil {
		return proto.DiskUsageResult{}, err
	}
	sf, err := resolveSelectedFS(selected, mp)
	if err != nil {
		return proto.DiskUsageResult{}, err
	}

	res := scanCore(ctx, []scanFS{sf}, mountPoints, linuxWalk, normalizeScanOptions(opts))
	res.MountPoint = mp
	return res, nil
}
