//go:build windows

package fileop

import (
	"errors"
	"os"
)

// openNoFollow 在 Windows 上先拒绝符号链接再打开（Windows 没有 O_NOFOLLOW）。
func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("拒绝打开符号链接")
	}
	return os.OpenFile(path, flag, perm)
}

func openReadNoFollow(path string) (*os.File, error) {
	return openNoFollow(path, os.O_RDONLY, 0)
}
