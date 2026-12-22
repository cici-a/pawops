// Package diskop 在节点上取 df 级别的磁盘信息。
//
// 控制台的磁盘区块直接展示这份结果，不再拉 metrics 里的历史曲线：磁盘用量
// 是慢变量，看曲线不如看"现在还剩多少"。数据源是 /proc/mounts + statfs，
// 不执行外部 df 二进制——少一个外部依赖，也少一层输出解析。
package diskop

import (
	"context"
	"strings"
)

// Row 是 df 的一行。
type Row struct {
	Filesystem string `json:"filesystem"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Used       int64  `json:"used"`
	Avail      int64  `json:"avail"`
	UsePct     int    `json:"usePct"`
	MountPoint string `json:"mountPoint"`
}

// Out 是 df 的全部行。
type Out struct {
	Rows []Row `json:"rows"`
}

// Df 返回当前挂载点的磁盘用量。
func Df(ctx context.Context) (Out, error) {
	if err := ctx.Err(); err != nil {
		return Out{}, err
	}
	return df()
}

// unescape 还原 /proc/mounts 里的八进制转义（空格写成 \040）。
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			v := 0
			ok := true
			for j := 1; j <= 3; j++ {
				c := s[i+j]
				if c < '0' || c > '7' {
					ok = false
					break
				}
				v = v*8 + int(c-'0')
			}
			if ok {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
