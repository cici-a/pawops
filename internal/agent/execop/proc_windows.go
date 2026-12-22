//go:build windows

package execop

import "os/exec"

// setProcGroup 在 Windows 上是空操作。
//
// 明说而不是假装：Windows 没有进程组语义，超时只能杀掉直接子进程。目标
// 平台是 Linux，这里的降级行为不影响线上。
func setProcGroup(cmd *exec.Cmd) {}

// killGroup 杀进程。Windows 上只能杀直接子进程。
func killGroup(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
