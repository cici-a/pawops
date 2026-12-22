//go:build linux

package guard

import (
	"os"
	"syscall"
)

// nlink 取硬链接数。
func nlink(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Nlink)
	}
	return 1
}
