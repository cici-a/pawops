package procscan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"paw/internal/proto"
)

const (
	passwdPath = "/etc/passwd"
	maxCmdline = 4096
	topLimit   = 10
	userHZ     = 100
)

// procFS 是采集 /proc 所需的最小文件系统抽象，便于在非 Linux 上用假数据测试。
type procFS interface {
	readFile(path string) ([]byte, error)
	readDir(path string) ([]fs.DirEntry, error)
	readlink(path string) (string, error)
}

type osProcFS struct{}

func (osProcFS) readFile(p string) ([]byte, error)       { return os.ReadFile(p) }
func (osProcFS) readDir(p string) ([]fs.DirEntry, error) { return os.ReadDir(p) }
func (osProcFS) readlink(p string) (string, error)       { return os.Readlink(p) }

type procStat struct {
	pid       int
	ppid      int
	comm      string
	state     string
	utime     int64
	stime     int64
	priority  int
	nice      int
	threads   int
	starttime uint64
	vsize     int64
	rss       int64
}

type procSample struct {
	stat       procStat
	status     []byte
	statusErr  error
	cmdline    []byte
	cmdlineErr error
}

type statusInfo struct {
	name         string
	hasName      bool
	state        string
	hasState     bool
	uid          int
	hasUID       bool
	gid          int
	hasGID       bool
	threads      int
	hasThreads   bool
	vmRSS        int64
	vmSize       int64
	vmSwap       int64
	hasVmSwap    bool
	volCtx       int64
	hasVolCtx    bool
	nonvolCtx    int64
	hasNonvolCtx bool
}

// snapshotWithRoot 是平台无关的采集核心。root 在生产环境为 /proc，测试可传假路径。
func snapshotWithRoot(ctx context.Context, root string, window time.Duration, ops procFS, now func() time.Time) (proto.ProcScanSnapshot, error) {
	if now == nil {
		now = time.Now
	}
	if err := ctx.Err(); err != nil {
		return proto.ProcScanSnapshot{}, err
	}

	start := now()
	total1, _, _, err := readCPUStat(ops, root)
	if err != nil {
		return proto.ProcScanSnapshot{}, err
	}
	firstTicks, err := readTicksMap(ops, root)
	if err != nil {
		return proto.ProcScanSnapshot{}, err
	}

	if window > 0 {
		timer := time.NewTimer(window)
		select {
		case <-ctx.Done():
			timer.Stop()
			return proto.ProcScanSnapshot{}, ctx.Err()
		case <-timer.C:
		}
	} else if err := ctx.Err(); err != nil {
		return proto.ProcScanSnapshot{}, err
	}

	total2, btime, btimeOK, err := readCPUStat(ops, root)
	if err != nil {
		return proto.ProcScanSnapshot{}, err
	}
	second, skipped, err := readProcSamples(ops, root)
	if err != nil {
		return proto.ProcScanSnapshot{}, err
	}
	end := now()

	memTotal := readMemTotal(ops, root)
	users := readPasswd(ops)

	snap := proto.ProcScanSnapshot{
		SampledAt:      end.UTC().Format(time.RFC3339),
		SampleMs:       elapsedMillis(start, end),
		TotalProcesses: len(second),
		MemTotalBytes:  memTotal,
		TopCPU:         []proto.ProcEntry{},
		TopMem:         []proto.ProcEntry{},
		Warnings:       []string{},
		Skipped:        skipped,
	}

	var deltaTotal int64
	if total2 > total1 {
		deltaTotal = int64(total2 - total1)
	}

	pageSize := int64(os.Getpagesize())
	entries := make([]proto.ProcEntry, 0, len(second))
	for pid, s := range second {
		st := s.stat
		cpuPct := 0.0
		if deltaTotal > 0 {
			cur := st.utime + st.stime
			var delta int64
			if prev, ok := firstTicks[pid]; ok {
				delta = cur - prev
				if delta < 0 {
					delta = 0
				}
			} else {
				// 第二次出现但第一次没有：按窗口内新建进程处理。
				delta = cur
			}
			if delta > 0 {
				cpuPct = float64(delta) / float64(deltaTotal) * 100
				if cpuPct < 0 {
					cpuPct = 0
				}
				if cpuPct > 100 {
					cpuPct = 100
				}
				cpuPct = round2(cpuPct)
			}
		}

		rssBytes := st.rss * pageSize
		if rssBytes < 0 {
			rssBytes = 0
		}
		vmsBytes := st.vsize
		if vmsBytes < 0 {
			vmsBytes = 0
		}
		memPct := 0.0
		if memTotal > 0 {
			memPct = round2(float64(rssBytes) / float64(memTotal) * 100)
		}

		user := ""
		if s.statusErr == nil {
			info := parseStatus(s.status)
			if info.hasUID {
				user = userForUID(info.uid, users)
			}
		}
		cmdline := ""
		if s.cmdlineErr == nil {
			cmdline = formatCmdline(s.cmdline)
		}

		entries = append(entries, proto.ProcEntry{
			PID:      pid,
			PPID:     st.ppid,
			Name:     st.comm,
			User:     user,
			State:    st.state,
			CPUPct:   cpuPct,
			MemPct:   memPct,
			RSSBytes: rssBytes,
			VMSBytes: vmsBytes,
			Cmdline:  cmdline,
		})
	}

	snap.TopCPU = topCPU(entries)
	snap.TopMem = topMem(entries)

	var cpuDetail, memDetail *proto.ProcDetail
	if len(snap.TopCPU) > 0 {
		entry := snap.TopCPU[0]
		cpuDetail = buildDetail(ops, root, entry, second[entry.PID], btime, btimeOK, end, users)
	}
	if len(snap.TopMem) > 0 {
		entry := snap.TopMem[0]
		if cpuDetail != nil && cpuDetail.PID == entry.PID {
			memDetail = cpuDetail
		} else {
			memDetail = buildDetail(ops, root, entry, second[entry.PID], btime, btimeOK, end, users)
		}
	}
	snap.TopCPUDetail = cpuDetail
	snap.TopMemDetail = memDetail
	return snap, nil
}

func elapsedMillis(start, end time.Time) int64 {
	d := end.Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func topCPU(entries []proto.ProcEntry) []proto.ProcEntry {
	out := make([]proto.ProcEntry, len(entries))
	copy(out, entries)
	sort.Slice(out, func(i, j int) bool {
		if out[i].CPUPct != out[j].CPUPct {
			return out[i].CPUPct > out[j].CPUPct
		}
		if out[i].RSSBytes != out[j].RSSBytes {
			return out[i].RSSBytes > out[j].RSSBytes
		}
		return out[i].PID < out[j].PID
	})
	if len(out) > topLimit {
		out = out[:topLimit]
	}
	if out == nil {
		out = []proto.ProcEntry{}
	}
	return out
}

func topMem(entries []proto.ProcEntry) []proto.ProcEntry {
	out := make([]proto.ProcEntry, len(entries))
	copy(out, entries)
	sort.Slice(out, func(i, j int) bool {
		if out[i].RSSBytes != out[j].RSSBytes {
			return out[i].RSSBytes > out[j].RSSBytes
		}
		if out[i].CPUPct != out[j].CPUPct {
			return out[i].CPUPct > out[j].CPUPct
		}
		return out[i].PID < out[j].PID
	})
	if len(out) > topLimit {
		out = out[:topLimit]
	}
	if out == nil {
		out = []proto.ProcEntry{}
	}
	return out
}

func parsePIDName(name string) (int, bool) {
	if name == "" {
		return 0, false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	pid, err := strconv.Atoi(name)
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func readCPUStat(ops procFS, root string) (uint64, int64, bool, error) {
	data, err := ops.readFile(path.Join(root, "stat"))
	if err != nil {
		return 0, 0, false, fmt.Errorf("procscan: 读取 %s/stat 失败: %w", root, err)
	}
	var total uint64
	var cpuFound bool
	var btime int64
	var btimeOK bool
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			var sum uint64
			for _, f := range fields[1:] {
				v, err := strconv.ParseUint(f, 10, 64)
				if err != nil {
					continue
				}
				sum += v
			}
			total = sum
			cpuFound = true
		} else if strings.HasPrefix(line, "btime ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					btime = v
					btimeOK = true
				}
			}
		}
	}
	if !cpuFound {
		return 0, 0, false, fmt.Errorf("procscan: %s/stat 缺少 cpu 行", root)
	}
	return total, btime, btimeOK, nil
}

func readTicksMap(ops procFS, root string) (map[int]int64, error) {
	entries, err := ops.readDir(root)
	if err != nil {
		return nil, fmt.Errorf("procscan: 读取 %s 失败: %w", root, err)
	}
	out := make(map[int]int64)
	for _, e := range entries {
		pid, ok := parsePIDName(e.Name())
		if !ok {
			continue
		}
		data, err := ops.readFile(path.Join(root, e.Name(), "stat"))
		if err != nil {
			continue
		}
		st, err := parseProcStat(data)
		if err != nil {
			continue
		}
		out[pid] = st.utime + st.stime
	}
	return out, nil
}

func readProcSamples(ops procFS, root string) (map[int]*procSample, int, error) {
	entries, err := ops.readDir(root)
	if err != nil {
		return nil, 0, fmt.Errorf("procscan: 读取 %s 失败: %w", root, err)
	}
	out := make(map[int]*procSample)
	skipped := 0
	for _, e := range entries {
		pid, ok := parsePIDName(e.Name())
		if !ok {
			continue
		}
		dir := path.Join(root, e.Name())
		data, err := ops.readFile(path.Join(dir, "stat"))
		if err != nil {
			skipped++
			continue
		}
		st, err := parseProcStat(data)
		if err != nil {
			skipped++
			continue
		}
		s := &procSample{stat: st}
		if b, err := ops.readFile(path.Join(dir, "status")); err != nil {
			s.statusErr = err
		} else {
			s.status = b
		}
		if b, err := ops.readFile(path.Join(dir, "cmdline")); err != nil {
			s.cmdlineErr = err
		} else {
			s.cmdline = b
		}
		out[pid] = s
	}
	return out, skipped, nil
}

func readMemTotal(ops procFS, root string) int64 {
	data, err := ops.readFile(path.Join(root, "meminfo"))
	if err != nil {
		return 0
	}
	for _, raw := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(raw, "MemTotal:") {
			continue
		}
		fields := strings.Fields(strings.TrimPrefix(raw, "MemTotal:"))
		if len(fields) == 0 {
			return 0
		}
		n, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil || n < 0 {
			return 0
		}
		return n * 1024
	}
	return 0
}

func readPasswd(ops procFS) map[int]string {
	out := make(map[int]string)
	data, err := ops.readFile(passwdPath)
	if err != nil {
		return out
	}
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 3 {
			continue
		}
		uid, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		if _, exists := out[uid]; !exists {
			out[uid] = parts[0]
		}
	}
	return out
}

func userForUID(uid int, users map[int]string) string {
	if name, ok := users[uid]; ok && name != "" {
		return name
	}
	return strconv.Itoa(uid)
}

func parseProcStat(data []byte) (procStat, error) {
	s := strings.TrimSpace(string(data))
	open := strings.IndexByte(s, '(')
	closeIdx := strings.LastIndexByte(s, ')')
	if open < 0 || closeIdx < open {
		return procStat{}, errors.New("procscan: stat 缺少 comm 括号")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(s[:open]))
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat pid 非法: %w", err)
	}
	comm := s[open+1 : closeIdx]
	fields := strings.Fields(s[closeIdx+1:])
	if len(fields) < 22 {
		return procStat{}, fmt.Errorf("procscan: stat 字段不足: %d", len(fields))
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat ppid 非法: %w", err)
	}
	utime, err := strconv.ParseInt(fields[11], 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat utime 非法: %w", err)
	}
	stime, err := strconv.ParseInt(fields[12], 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat stime 非法: %w", err)
	}
	priority, err := strconv.Atoi(fields[15])
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat priority 非法: %w", err)
	}
	nice, err := strconv.Atoi(fields[16])
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat nice 非法: %w", err)
	}
	threads, err := strconv.Atoi(fields[17])
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat threads 非法: %w", err)
	}
	starttime, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat starttime 非法: %w", err)
	}
	vsize, err := strconv.ParseInt(fields[20], 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat vsize 非法: %w", err)
	}
	rss, err := strconv.ParseInt(fields[21], 10, 64)
	if err != nil {
		return procStat{}, fmt.Errorf("procscan: stat rss 非法: %w", err)
	}
	return procStat{
		pid:       pid,
		ppid:      ppid,
		comm:      comm,
		state:     fields[0],
		utime:     utime,
		stime:     stime,
		priority:  priority,
		nice:      nice,
		threads:   threads,
		starttime: starttime,
		vsize:     vsize,
		rss:       rss,
	}, nil
}

func parseStatus(data []byte) statusInfo {
	var info statusInfo
	for _, raw := range strings.Split(string(data), "\n") {
		idx := strings.IndexByte(raw, ':')
		if idx < 0 {
			continue
		}
		key := strings.TrimSpace(raw[:idx])
		val := strings.TrimSpace(raw[idx+1:])
		switch key {
		case "Name":
			info.name = val
			info.hasName = true
		case "State":
			fields := strings.Fields(val)
			if len(fields) > 0 {
				info.state = fields[0]
				info.hasState = true
			}
		case "Uid":
			if fields := strings.Fields(val); len(fields) > 0 {
				if uid, err := strconv.Atoi(fields[0]); err == nil {
					info.uid = uid
					info.hasUID = true
				}
			}
		case "Gid":
			if fields := strings.Fields(val); len(fields) > 0 {
				if gid, err := strconv.Atoi(fields[0]); err == nil {
					info.gid = gid
					info.hasGID = true
				}
			}
		case "Threads":
			if n, err := strconv.Atoi(val); err == nil {
				info.threads = n
				info.hasThreads = true
			}
		case "VmRSS":
			if n, ok := parseKB(val); ok {
				info.vmRSS = n
			}
		case "VmSize":
			if n, ok := parseKB(val); ok {
				info.vmSize = n
			}
		case "VmSwap":
			if n, ok := parseKB(val); ok {
				info.vmSwap = n
				info.hasVmSwap = true
			}
		case "voluntary_ctxt_switches":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				info.volCtx = n
				info.hasVolCtx = true
			}
		case "nonvoluntary_ctxt_switches":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				info.nonvolCtx = n
				info.hasNonvolCtx = true
			}
		}
	}
	return info
}

func parseKB(val string) (int64, bool) {
	fields := strings.Fields(val)
	if len(fields) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil {
		return 0, false
	}
	return n * 1024, true
}

func formatCmdline(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	args := make([]string, 0)
	for _, part := range bytes.Split(raw, []byte{0}) {
		if len(part) == 0 {
			continue
		}
		args = append(args, strings.ToValidUTF8(string(part), "\uFFFD"))
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if eq := strings.IndexByte(arg, '='); eq > 0 {
			key := arg[:eq]
			if isSensitiveKey(key) && eq+1 < len(arg) {
				args[i] = key + "=***"
			}
			continue
		}
		if isSensitiveKey(arg) && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			args[i+1] = "***"
			i++
		}
	}
	s := strings.TrimSpace(strings.Join(args, " "))
	return truncateUTF8(s, maxCmdline)
}

func isSensitiveKey(key string) bool {
	k := strings.TrimLeft(key, "-")
	if k == "" {
		return false
	}
	k = strings.ToLower(k)
	k = strings.ReplaceAll(k, "_", "-")
	switch k {
	case "password", "passwd", "pass", "pwd",
		"token", "secret", "api-key", "apikey",
		"access-token", "accesstoken", "refresh-token", "auth-token", "api-token",
		"auth", "authorization", "credential", "credentials",
		"client-secret", "access-key", "secret-key", "private-key":
		return true
	}
	return strings.HasSuffix(k, "password") ||
		strings.HasSuffix(k, "passwd") ||
		strings.HasSuffix(k, "token") ||
		strings.HasSuffix(k, "secret") ||
		strings.HasSuffix(k, "api-key")
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const ellipsis = "…"
	limit := max - len(ellipsis)
	if limit < 0 {
		limit = 0
	}
	b := []byte(s)
	cut := limit
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return string(b[:cut]) + ellipsis
}

func buildDetail(ops procFS, root string, entry proto.ProcEntry, s *procSample, btime int64, btimeOK bool, now time.Time, users map[int]string) *proto.ProcDetail {
	d := &proto.ProcDetail{
		PID:         entry.PID,
		PPID:        entry.PPID,
		Name:        entry.Name,
		User:        entry.User,
		State:       entry.State,
		Threads:     s.stat.threads,
		Nice:        s.stat.nice,
		Priority:    s.stat.priority,
		CPUTimeMs:   (s.stat.utime + s.stat.stime) * 10,
		CPUPct:      entry.CPUPct,
		MemPct:      entry.MemPct,
		RSSBytes:    entry.RSSBytes,
		VMSBytes:    entry.VMSBytes,
		Unavailable: []string{},
		Warnings:    []string{},
	}
	if btimeOK {
		started := time.Unix(btime+int64(s.stat.starttime/userHZ), 0).UTC()
		d.StartedAt = started.Format(time.RFC3339)
		rt := int64(now.Sub(started).Seconds())
		if rt < 0 {
			rt = 0
		}
		d.RunTimeSeconds = rt
	}

	if s.statusErr != nil {
		if isPermissionErr(s.statusErr) {
			d.Unavailable = append(d.Unavailable, "status")
			d.Warnings = append(d.Warnings, fmt.Sprintf("无权限读取 PID %d 的进程状态（当前节点进程权限不足）", d.PID))
		}
	} else {
		info := parseStatus(s.status)
		if info.hasName {
			d.Name = info.name
		}
		if info.hasState {
			d.State = info.state
		}
		if info.hasUID {
			d.User = userForUID(info.uid, users)
		}
		if info.hasThreads {
			d.Threads = info.threads
		}
		if info.hasVmSwap {
			d.SwapBytes = info.vmSwap
		}
		if info.hasVolCtx {
			d.VoluntaryCtxSwitches = info.volCtx
		}
		if info.hasNonvolCtx {
			d.NonvoluntaryCtxSwitches = info.nonvolCtx
		}
	}

	if s.cmdlineErr != nil {
		if isPermissionErr(s.cmdlineErr) {
			d.Unavailable = append(d.Unavailable, "cmdline")
			d.Warnings = append(d.Warnings, fmt.Sprintf("无权限读取 PID %d 的命令行（当前节点进程权限不足）", d.PID))
		}
	} else {
		d.Cmdline = formatCmdline(s.cmdline)
	}

	pidDir := path.Join(root, strconv.Itoa(d.PID))
	if v, err := ops.readlink(path.Join(pidDir, "exe")); err != nil {
		if isPermissionErr(err) {
			d.Unavailable = append(d.Unavailable, "exe")
			d.Warnings = append(d.Warnings, fmt.Sprintf("无权限读取 PID %d 的可执行文件（当前节点进程权限不足）", d.PID))
		}
	} else {
		d.Exe = v
	}
	if v, err := ops.readlink(path.Join(pidDir, "cwd")); err != nil {
		if isPermissionErr(err) {
			d.Unavailable = append(d.Unavailable, "cwd")
			d.Warnings = append(d.Warnings, fmt.Sprintf("无权限读取 PID %d 的工作目录（当前节点进程权限不足）", d.PID))
		}
	} else {
		d.Cwd = v
	}
	if list, err := ops.readDir(path.Join(pidDir, "fd")); err != nil {
		if isPermissionErr(err) {
			d.Unavailable = append(d.Unavailable, "fd")
			d.Warnings = append(d.Warnings, fmt.Sprintf("无权限读取 PID %d 的文件描述符列表（当前节点进程权限不足）", d.PID))
		}
	} else {
		d.FDCount = len(list)
	}
	return d
}

func isPermissionErr(err error) bool {
	if err == nil {
		return false
	}
	return os.IsPermission(err) || errors.Is(err, fs.ErrPermission)
}
