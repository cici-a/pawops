//go:build linux

package procscan

import (
	"context"
	"time"

	"paw/internal/proto"
)

// Snapshot 读取真实 /proc，做 1 秒采样后返回 TOP 列表与详情。
func Snapshot(ctx context.Context) (proto.ProcScanSnapshot, error) {
	return snapshotWithRoot(ctx, "/proc", time.Second, osProcFS{}, time.Now)
}
