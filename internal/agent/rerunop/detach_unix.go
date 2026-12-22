//go:build !windows

package rerunop

import (
	"os/exec"
	"syscall"
)

// detach 让子进程脱离当前会话：pawd 退出或收到信号时，已经跑起来的脚本
// 不会跟着死——它是生产调度脚本的重跑，不该被一次服务重启打断。
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}
