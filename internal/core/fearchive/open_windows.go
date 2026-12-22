//go:build windows

package fearchive

import (
	"errors"
	"os"
)

func openNoFollow(path string) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("拒绝打开符号链接")
	}
	return os.Open(path)
}

func openWriteNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("拒绝打开符号链接")
	}
	return os.OpenFile(path, flag, perm)
}
