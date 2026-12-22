//go:build windows

package rerunop

import "os/exec"

// detach 在 Windows 上是空操作。目标平台是 Linux，这里只保证能编译。
func detach(cmd *exec.Cmd) {}
