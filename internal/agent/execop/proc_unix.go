//go:build !windows

package execop

import (
	"os/exec"
	"syscall"
)

// setProcGroup 让子进程成为新进程组的组长。
//
// 不这么做的话，超时只能杀掉直接子进程；它自己再起的进程（比如一个 shell
// 里跑的循环）会变成孤儿继续跑，而调用方以为已经停了。
func setProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killGroup 杀整个进程组。
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	// 负的 pid 在 kill 里表示"进程组"。组长 pid 就是组 id。
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
