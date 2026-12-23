package diskusage

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	pathpkg "path"
	"sort"
	"strings"

	"paw/internal/proto"
)

const timeoutTruncatedReason = "扫描超时，结果不完整"

// scanFS 是参与扫描的一个本地文件系统及其挂载根标识。
type scanFS struct {
	proto.DiskUsageFS
	Dev uint64
	Ino uint64
}

// walkEntry 是扫描引擎关心的条目元数据，与平台无关，便于单测注入。
type walkEntry struct {
	IsDir     bool
	IsRegular bool
	Dev       uint64
	Ino       uint64
	Blocks    int64
}

// walkFunc 与 filepath.WalkDir 的回调约定一致。
type walkFunc func(root string, fn func(path string, entry walkEntry, err error) error) error

// mountEntry 是 /proc/mounts 中的一行。
type mountEntry struct {
	Device     string
	MountPoint string
	FSType     string
}

// 不参与容量分析的文件系统类型：内核伪文件系统、内存文件系统与网络/分布式文件系统。
var skipFSTypes = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true,
	"cgroup": true, "cgroup2": true, "pstore": true, "securityfs": true,
	"debugfs": true, "tracefs": true, "configfs": true, "fusectl": true,
	"mqueue": true, "hugetlbfs": true, "binfmt_misc": true, "autofs": true,
	"rpc_pipefs": true, "nsfs": true, "bpf": true, "efivarfs": true,
	"selinuxfs": true, "ramfs": true, "nfsd": true, "rootfs": true,
	"tmpfs": true, "devfs": true,
	"nfs": true, "nfs4": true, "cifs": true, "smb": true, "smb2": true,
	"smb3": true, "sshfs": true, "fuse": true, "davfs": true, "9p": true,
	"ceph": true, "glusterfs": true, "afs": true, "lustre": true,
	"gpfs": true, "beegfs": true,
}

func shouldSkipFS(fstype string) bool {
	f := strings.ToLower(fstype)
	if skipFSTypes[f] {
		return true
	}
	return strings.HasPrefix(f, "fuse.")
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

func parseMounts(r io.Reader) ([]mountEntry, error) {
	sc := bufio.NewScanner(r)
	entries := make([]mountEntry, 0, 32)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		entries = append(entries, mountEntry{
			Device:     unescape(fields[0]),
			MountPoint: unescape(fields[1]),
			FSType:     fields[2],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// cleanMountPoint 校验并规范化用户指定的挂载点：必须非空、绝对路径且不含 ".."。
func cleanMountPoint(mountPoint string) (string, error) {
	if strings.TrimSpace(mountPoint) == "" {
		return "", errors.New("diskusage: 挂载点不能为空")
	}
	if !pathpkg.IsAbs(mountPoint) {
		return "", fmt.Errorf("diskusage: 挂载点必须是绝对路径: %s", mountPoint)
	}
	for _, part := range strings.Split(mountPoint, "/") {
		if part == ".." {
			return "", fmt.Errorf("diskusage: 挂载点不能包含 ..: %s", mountPoint)
		}
	}
	return pathpkg.Clean(mountPoint), nil
}

// selectMount 按 path.Clean 匹配指定挂载点；同一挂载点有多个条目时取最后一个（挂载栈顶层）。
// 找不到返回明确错误；fstype 属于排除类型时返回非本地文件系统错误。
func selectMount(entries []mountEntry, mountPoint string) (mountEntry, error) {
	mp, err := cleanMountPoint(mountPoint)
	if err != nil {
		return mountEntry{}, err
	}
	found := false
	var selected mountEntry
	for _, e := range entries {
		if e.MountPoint == "" {
			continue
		}
		if pathpkg.Clean(e.MountPoint) != mp {
			continue
		}
		found = true
		selected = e
	}
	if !found {
		return mountEntry{}, fmt.Errorf("diskusage: 挂载点不存在: %s", mp)
	}
	if shouldSkipFS(selected.FSType) {
		return mountEntry{}, fmt.Errorf("diskusage: 挂载点不是本地文件系统: %s", mp)
	}
	return selected, nil
}

func normalizeScanOptions(opts scanOptions) scanOptions {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = DefaultMaxEntries
	}
	if opts.MaxDirs <= 0 {
		opts.MaxDirs = DefaultMaxDirs
	}
	return opts
}

// sortAndDedupeMounts 按挂载点路径长度升序排列，并按挂载根 (dev, ino) 去重。
func sortAndDedupeMounts(filesystems []scanFS) []scanFS {
	sorted := append([]scanFS(nil), filesystems...)
	sort.Slice(sorted, func(i, j int) bool {
		li, lj := len(sorted[i].MountPoint), len(sorted[j].MountPoint)
		if li != lj {
			return li < lj
		}
		return sorted[i].MountPoint < sorted[j].MountPoint
	})
	type rootKey struct {
		dev uint64
		ino uint64
	}
	seen := make(map[rootKey]bool, len(sorted))
	out := make([]scanFS, 0, len(sorted))
	for _, f := range sorted {
		k := rootKey{dev: f.Dev, ino: f.Ino}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

func calcUsePct(used, avail int64) int {
	if used+avail > 0 {
		// 与 df / diskop 一致：按 used/(used+avail) 向上取整。
		return int((used*100 + used + avail - 1) / (used + avail))
	}
	return 0
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func usagePct(size, total int64) float64 {
	if size <= 0 || total <= 0 {
		return 0
	}
	return round2(float64(size) / float64(total) * 100)
}

// dominates 判断子目录是否占父目录至少 90%（等价于 child*10 >= parent*9）。
func dominates(parent, child int64) bool {
	if parent <= 0 {
		return false
	}
	return child >= parent-parent/10
}

func emptyResult() proto.DiskUsageResult {
	return proto.DiskUsageResult{
		Filesystems: []proto.DiskUsageFS{},
		TopDirs:     []proto.DiskUsageDir{},
		TopFiles:    []proto.DiskUsageFile{},
	}
}

func markTruncated(res *proto.DiskUsageResult, reason string) {
	if !res.Truncated {
		res.Truncated = true
		res.TruncatedReason = reason
	}
}

type dirKey struct {
	fs   int
	path string
}

type fileID struct {
	dev uint64
	ino uint64
}

type dirNode struct {
	path     string
	fsIdx    int
	direct   int64
	size     int64
	hasChild bool
	bigChild *dirNode
}

type fileCandidate struct {
	path string
	size int64
	fs   *scanFS
}

type dirCandidate struct {
	path string
	size int64
	fs   *scanFS
}

func candidateBetter(sizeA int64, pathA string, sizeB int64, pathB string) bool {
	return sizeA > sizeB || (sizeA == sizeB && pathA < pathB)
}

// topFilesList 只保留前 N 个普通文件，避免把整机文件都放在内存里。
type topFilesList struct {
	limit int
	items []fileCandidate
}

func (l *topFilesList) add(path string, size int64, f *scanFS) {
	if l.limit <= 0 {
		return
	}
	c := fileCandidate{path: path, size: size, fs: f}
	idx := 0
	for idx < len(l.items) && !candidateBetter(c.size, c.path, l.items[idx].size, l.items[idx].path) {
		idx++
	}
	if idx >= l.limit {
		return
	}
	oldLen := len(l.items)
	l.items = append(l.items, c)
	copy(l.items[idx+1:], l.items[idx:oldLen])
	l.items[idx] = c
	if len(l.items) > l.limit {
		l.items = l.items[:l.limit]
	}
}

type topDirsList struct {
	limit int
	items []dirCandidate
}

func (l *topDirsList) add(path string, size int64, f *scanFS) {
	if l.limit <= 0 {
		return
	}
	c := dirCandidate{path: path, size: size, fs: f}
	idx := 0
	for idx < len(l.items) && !candidateBetter(c.size, c.path, l.items[idx].size, l.items[idx].path) {
		idx++
	}
	if idx >= l.limit {
		return
	}
	oldLen := len(l.items)
	l.items = append(l.items, c)
	copy(l.items[idx+1:], l.items[idx:oldLen])
	l.items[idx] = c
	if len(l.items) > l.limit {
		l.items = l.items[:l.limit]
	}
}

// scanCore 是与平台无关的扫描引擎：遍历每个挂载点、统计目录/文件并生成 TOP10。
func scanCore(ctx context.Context, filesystems []scanFS, mountPoints map[string]bool, walk walkFunc, opts scanOptions) proto.DiskUsageResult {
	result := emptyResult()
	if walk == nil || len(filesystems) == 0 {
		return result
	}

	mountSet := make(map[string]bool, len(mountPoints)+len(filesystems))
	for p := range mountPoints {
		if p != "" {
			mountSet[pathpkg.Clean(p)] = true
		}
	}
	for i := range filesystems {
		mountSet[pathpkg.Clean(filesystems[i].MountPoint)] = true
	}

	dirs := make(map[dirKey]*dirNode)
	allDirs := make([]*dirNode, 0, 64)
	seenFiles := make(map[fileID]bool)
	topFiles := &topFilesList{limit: 10}
	markTrunc := func(reason string) {
		markTruncated(&result, reason)
	}

	for i := range filesystems {
		if result.Truncated {
			break
		}
		if ctx.Err() != nil {
			markTrunc(timeoutTruncatedReason)
			break
		}
		f := &filesystems[i]
		root := pathpkg.Clean(f.MountPoint)
		result.Filesystems = append(result.Filesystems, f.DiskUsageFS)

		walkErr := walk(root, func(path string, e walkEntry, werr error) error {
			if ctx.Err() != nil {
				markTrunc(timeoutTruncatedReason)
				return fs.SkipAll
			}
			if opts.MaxEntries > 0 && result.ScannedEntries >= opts.MaxEntries {
				markTrunc(fmt.Sprintf("扫描条目数超过上限（%d）", opts.MaxEntries))
				return fs.SkipAll
			}
			result.ScannedEntries++
			if werr != nil {
				result.Skipped++
				return nil
			}

			if path != root {
				// 不跨挂载点：遇到其他挂载点直接剪枝。
				if mountSet[path] {
					if e.IsDir {
						return fs.SkipDir
					}
					return nil
				}
				// 跨设备兜底跳过，避免漏掉未出现在 mountPoints 里的设备。
				if e.Dev != f.Dev {
					if e.IsDir {
						return fs.SkipDir
					}
					return nil
				}
			}

			if e.IsDir {
				if opts.MaxDirs > 0 && result.ScannedDirs >= opts.MaxDirs {
					markTrunc(fmt.Sprintf("扫描目录数超过上限（%d）", opts.MaxDirs))
					return fs.SkipAll
				}
				result.ScannedDirs++
				key := dirKey{fs: i, path: path}
				if _, ok := dirs[key]; !ok {
					n := &dirNode{path: path, fsIdx: i}
					dirs[key] = n
					allDirs = append(allDirs, n)
				}
				return nil
			}

			if !e.IsRegular {
				return nil
			}
			result.ScannedFiles++
			size := e.Blocks * 512
			if size < 0 {
				size = 0
			}

			id := fileID{dev: e.Dev, ino: e.Ino}
			if seenFiles[id] {
				return nil
			}
			seenFiles[id] = true
			if size == 0 {
				return nil
			}

			parentPath := pathpkg.Dir(path)
			pkey := dirKey{fs: i, path: parentPath}
			parent := dirs[pkey]
			if parent == nil {
				parent = &dirNode{path: parentPath, fsIdx: i}
				dirs[pkey] = parent
				allDirs = append(allDirs, parent)
			}
			parent.direct += size
			topFiles.add(path, size, f)
			return nil
		})
		if walkErr != nil {
			result.Skipped++
		}
	}

	// 子目录路径一定比父目录长，按长度倒序即可自底向上汇总目录大小。
	sort.Slice(allDirs, func(i, j int) bool {
		li, lj := len(allDirs[i].path), len(allDirs[j].path)
		if li != lj {
			return li > lj
		}
		return allDirs[i].path > allDirs[j].path
	})
	for _, n := range allDirs {
		n.size = n.direct
	}
	for _, n := range allDirs {
		root := pathpkg.Clean(filesystems[n.fsIdx].MountPoint)
		if n.path == root {
			continue
		}
		parent := dirs[dirKey{fs: n.fsIdx, path: pathpkg.Dir(n.path)}]
		if parent == nil {
			continue
		}
		parent.size += n.size
		parent.hasChild = true
		if parent.bigChild == nil || n.size > parent.bigChild.size ||
			(n.size == parent.bigChild.size && n.path < parent.bigChild.path) {
			parent.bigChild = n
		}
	}

	topDirs := &topDirsList{limit: 10}
	seenDirPaths := make(map[string]bool)
	for _, n := range allDirs {
		if n.size <= 0 {
			continue
		}
		// 纯聚合目录不展示；含直接文件但直接文件不足 10% 的目录也继续向子目录解析，
		// 避免根目录 / 或 /root 这种主要靠子目录撑大的父目录占据 TOP10。
		if n.hasChild && (n.direct <= 0 || n.direct*10 < n.size) {
			continue
		}
		cur := n
		for cur.size > 0 && cur.bigChild != nil && dominates(cur.size, cur.bigChild.size) {
			cur = cur.bigChild
		}
		if cur.direct == 0 && cur.hasChild {
			continue
		}
		if seenDirPaths[cur.path] {
			continue
		}
		seenDirPaths[cur.path] = true
		topDirs.add(cur.path, cur.size, &filesystems[cur.fsIdx])
	}

	dirRows := make([]proto.DiskUsageDir, 0, len(topDirs.items))
	for i, c := range topDirs.items {
		dirRows = append(dirRows, proto.DiskUsageDir{
			Rank:       i + 1,
			Path:       c.path,
			Size:       c.size,
			UsagePct:   usagePct(c.size, c.fs.Size),
			MountPoint: c.fs.MountPoint,
			Filesystem: c.fs.Filesystem,
		})
	}
	result.TopDirs = dirRows

	fileRows := make([]proto.DiskUsageFile, 0, len(topFiles.items))
	for i, c := range topFiles.items {
		fileRows = append(fileRows, proto.DiskUsageFile{
			Rank:       i + 1,
			Path:       c.path,
			Size:       c.size,
			UsagePct:   usagePct(c.size, c.fs.Size),
			MountPoint: c.fs.MountPoint,
			Filesystem: c.fs.Filesystem,
		})
	}
	result.TopFiles = fileRows
	return result
}
