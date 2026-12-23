//go:build !linux

package procscan

import (
	"context"
	"errors"

	"paw/internal/proto"
)

// 非 Linux 上没有 /proc，明确报错而不是返回空结果。
func Snapshot(_ context.Context) (proto.ProcScanSnapshot, error) {
	return proto.ProcScanSnapshot{}, errors.New("procscan: 仅支持 Linux")
}
