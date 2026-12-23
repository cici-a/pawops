//go:build !linux

package diskusage

import (
	"context"
	"errors"

	"paw/internal/proto"
)

// 非 Linux 上没有 /proc/mounts + statfs，明确报错而不是返回空结果。
func scanDiskUsage(ctx context.Context, opts scanOptions) (proto.DiskUsageResult, error) {
	if _, err := cleanMountPoint(opts.MountPoint); err != nil {
		return proto.DiskUsageResult{}, err
	}
	return proto.DiskUsageResult{}, errors.New("diskusage: 仅支持 Linux")
}
