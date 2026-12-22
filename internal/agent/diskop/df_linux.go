//go:build linux

package diskop

import (
	"bufio"
	"os"
	"sort"
	"strings"
	"syscall"
)

// 内核伪文件系统：没有容量可言，df 默认也不显示。tmpfs 保留——df 会显示它，
// 而且 /dev/shm 满了确实会出事。
var skipFS = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "pstore": true, "securityfs": true,
	"debugfs": true, "tracefs": true, "configfs": true, "fusectl": true,
	"mqueue": true, "hugetlbfs": true, "binfmt_misc": true, "autofs": true,
	"rpc_pipefs": true, "nsfs": true, "bpf": true, "efivarfs": true,
	"selinuxfs": true, "ramfs": true, "nfsd": true,
}

func df() (Out, error) {
	f, err := os.Open("/proc/mounts")
	if err != nil {
		return Out{}, err
	}
	defer f.Close()

	rows := []Row{}
	seen := map[string]bool{}

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}

		dev, mp, fstype := unescape(fields[0]), unescape(fields[1]), fields[2]
		if skipFS[fstype] {
			continue
		}
		var st syscall.Statfs_t
		if err := syscall.Statfs(mp, &st); err != nil {
			continue
		}
		// 同一个设备可能被 bind mount 多次；df 默认也只显示第一次。
		// 标记放在 Statfs 成功之后，避免第一个挂载点失败导致整块设备漏采。
		if seen[dev] {
			continue
		}
		seen[dev] = true

		blockSize := int64(st.Bsize)
		if st.Frsize > 0 {
			blockSize = int64(st.Frsize)
		}
		size := int64(st.Blocks) * blockSize
		avail := int64(st.Bavail) * blockSize
		used := size - int64(st.Bfree)*blockSize
		pct := 0
		if used+avail > 0 {
			// 与 df 一致：按 used/(used+avail) 向上取整，不是 used/size。
			pct = int((used*100 + used + avail - 1) / (used + avail))
		}

		rows = append(rows, Row{
			Filesystem: dev,
			Type:       fstype,
			Size:       size,
			Used:       used,
			Avail:      avail,
			UsePct:     pct,
			MountPoint: mp,
		})
	}
	if err := sc.Err(); err != nil {
		return Out{}, err
	}

	sort.Slice(rows, func(i, j int) bool { return rows[i].MountPoint < rows[j].MountPoint })
	return Out{Rows: rows}, nil
}
