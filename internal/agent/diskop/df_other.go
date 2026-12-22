//go:build !linux

package diskop

import "errors"

// 非 Linux 上没有 /proc/mounts + statfs，明确报错而不是返回空表——
// 空表会被读成"这台机没有磁盘"。
func df() (Out, error) {
	return Out{}, errors.New("diskop: df 只在 Linux 上实现")
}
