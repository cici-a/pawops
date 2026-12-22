//go:build !linux

package guard

import "os"

// nlink 在非 Linux 上恒为 1，也就是第 7 步在这类平台上不生效。
//
// 明说而不是假装支持：P1 的部署目标只有 Linux，硬链接逃逸也只在 Linux 的
// 目录语义下成立。返回 1 意味着开发机（Windows）上的测试不会验证这一步——
// 所以那个用例在非 Linux 上会被跳过，而不是"通过"。
func nlink(os.FileInfo) uint64 { return 1 }
