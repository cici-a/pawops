//go:build !windows

package fileop

import (
	"os"
	"syscall"
)

// openNoFollow 打开路径时拒绝跟随最后一段符号链接。
func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
}

// openReadNoFollow 读文件用：额外带 O_NONBLOCK，避免目标被换成 FIFO 时
// 阻塞整个 agent 任务循环。
func openReadNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
