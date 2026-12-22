//go:build linux

package metrics

import (
	"bufio"
	"os"
	"strings"
	"syscall"

	"paw/internal/proto"
)

// 这些文件系统类型不是"磁盘快满了"意义上的磁盘：它们要么是内存，要么是
// 内核接口，要么是容器层。算进去只会制造噪音。
var skipFS = map[string]bool{
	"tmpfs": true, "devtmpfs": true, "proc": true, "sysfs": true,
	"cgroup": true, "cgroup2": true, "overlay": true, "squashfs": true,
	"devpts": true, "mqueue": true, "hugetlbfs": true, "debugfs": true,
	"tracefs": true, "pstore": true, "securityfs": true, "autofs": true,
	"nsfs": true, "fusectl": true, "configfs": true, "ramfs": true,
}

// diskUsage 读 /proc/mounts，对每个真实挂载点算用量与 inode。
func diskUsage() []proto.MetricSample {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []proto.MetricSample
	seen := map[string]bool{}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}

		dev, mp, fstype := fields[0], fields[1], fields[2]
		if skipFS[fstype] || !strings.HasPrefix(dev, "/dev/") {
			continue
		}
		// 同一个挂载点可能被重复挂，只取第一次。
		if seen[mp] {
			continue
		}
		seen[mp] = true

		var st syscall.Statfs_t
		if err := syscall.Statfs(mp, &st); err != nil {
			continue
		}

		if st.Blocks > 0 {
			// 与 fs.df / df 命令保持同一口径：used/(used+avail) 向上取整。
			usedBlocks := int64(st.Blocks) - int64(st.Bfree)
			availBlocks := int64(st.Bavail)
			if usedBlocks+availBlocks > 0 {
				pct := float64((usedBlocks*100 + usedBlocks + availBlocks - 1) / (usedBlocks + availBlocks))
				out = append(out, proto.MetricSample{Metric: "disk.used_pct", Dim: mp, Value: pct})
			}
		}
		if st.Files > 0 {
			used := float64(st.Files-st.Ffree) / float64(st.Files) * 100
			out = append(out, proto.MetricSample{Metric: "disk.inode_pct", Dim: mp, Value: used})
		}
	}

	return out
}
