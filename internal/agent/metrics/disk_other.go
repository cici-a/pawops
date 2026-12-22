//go:build !linux

package metrics

import "paw/internal/proto"

// diskUsage 在非 Linux 上不采集磁盘。
//
// 明说而不是假装：指标采集的目标平台只有 Linux，/proc 与 Statfs 都是 Linux
// 语义。返回 nil 意味着开发机上 disk.* 指标不存在——测试不会验证到它们。
func diskUsage() []proto.MetricSample { return nil }
