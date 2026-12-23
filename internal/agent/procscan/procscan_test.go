package procscan

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"paw/internal/proto"
)

type fakeFS struct {
	files    map[string][]byte
	seqFiles map[string][][]byte
	errs     map[string]error
	dirs     map[string][]fs.DirEntry
	seqDirs  map[string][][]fs.DirEntry
	dirErrs  map[string]error
	links    map[string]string
	linkErrs map[string]error
	counts   map[string]int
}

func newFakeFS() *fakeFS {
	return &fakeFS{
		files:    map[string][]byte{},
		seqFiles: map[string][][]byte{},
		errs:     map[string]error{},
		dirs:     map[string][]fs.DirEntry{},
		seqDirs:  map[string][][]fs.DirEntry{},
		dirErrs:  map[string]error{},
		links:    map[string]string{},
		linkErrs: map[string]error{},
		counts:   map[string]int{},
	}
}

func (f *fakeFS) readFile(p string) ([]byte, error) {
	i := f.counts[p]
	f.counts[p] = i + 1
	if err, ok := f.errs[p]; ok {
		return nil, err
	}
	if seq, ok := f.seqFiles[p]; ok && len(seq) > 0 {
		if i >= len(seq) {
			i = len(seq) - 1
		}
		return seq[i], nil
	}
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
}

func (f *fakeFS) readDir(p string) ([]fs.DirEntry, error) {
	i := f.counts[p]
	f.counts[p] = i + 1
	if err, ok := f.dirErrs[p]; ok {
		return nil, err
	}
	if seq, ok := f.seqDirs[p]; ok && len(seq) > 0 {
		if i >= len(seq) {
			i = len(seq) - 1
		}
		return seq[i], nil
	}
	if d, ok := f.dirs[p]; ok {
		return d, nil
	}
	return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
}

func (f *fakeFS) readlink(p string) (string, error) {
	if err, ok := f.linkErrs[p]; ok {
		return "", err
	}
	if v, ok := f.links[p]; ok {
		return v, nil
	}
	return "", &fs.PathError{Op: "readlink", Path: p, Err: fs.ErrNotExist}
}

type fakeDirEntry string

func (e fakeDirEntry) Name() string               { return string(e) }
func (e fakeDirEntry) IsDir() bool                { return true }
func (e fakeDirEntry) Type() fs.FileMode          { return fs.ModeDir }
func (e fakeDirEntry) Info() (fs.FileInfo, error) { return nil, errors.New("not implemented") }

func dirEntries(names ...string) []fs.DirEntry {
	out := make([]fs.DirEntry, len(names))
	for i, n := range names {
		out[i] = fakeDirEntry(n)
	}
	return out
}

func permErr(p string) error {
	return &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
}

func notExistErr(p string) error {
	return &fs.PathError{Op: "open", Path: p, Err: fs.ErrNotExist}
}

func statLine(pid int, comm, state string, ppid int, utime, stime int64, priority, nice, threads int, starttime uint64, vsize, rss int64) string {
	rest := make([]string, 22)
	rest[0] = state
	rest[1] = strconv.Itoa(ppid)
	for i := 2; i <= 10; i++ {
		rest[i] = "0"
	}
	rest[11] = strconv.FormatInt(utime, 10)
	rest[12] = strconv.FormatInt(stime, 10)
	rest[13] = "0"
	rest[14] = "0"
	rest[15] = strconv.Itoa(priority)
	rest[16] = strconv.Itoa(nice)
	rest[17] = strconv.Itoa(threads)
	rest[18] = "0"
	rest[19] = strconv.FormatUint(starttime, 10)
	rest[20] = strconv.FormatInt(vsize, 10)
	rest[21] = strconv.FormatInt(rss, 10)
	return fmt.Sprintf("%d (%s) %s", pid, comm, strings.Join(rest, " "))
}

func setStatSeq(f *fakeFS, pid int, first, second string) {
	p := fmt.Sprintf("/proc/%d/stat", pid)
	f.seqFiles[p] = [][]byte{[]byte(first), []byte(second)}
}

func simpleStatus(name, state string, uid, threads int) string {
	return fmt.Sprintf("Name:\t%s\nState:\t%s\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nThreads:\t%d\n",
		name, state, uid, uid, uid, uid, uid, uid, uid, uid, threads)
}

func TestSnapshotCPUAndSorting(t *testing.T) {
	f := newFakeFS()
	start := time.Unix(1699999999, 0).UTC()
	end := time.Unix(1700000000, 0).UTC()
	clock := []time.Time{start, end}
	ci := 0
	now := func() time.Time {
		if ci < len(clock) {
			v := clock[ci]
			ci++
			return v
		}
		return end
	}

	f.seqFiles["/proc/stat"] = [][]byte{
		[]byte("cpu  100 0 100 800 0 0 0 0 0 0\nbtime 1699999000\n"),
		[]byte("cpu  200 0 200 1100 0 0 0 0 0 0\nbtime 1699999000\n"),
	}
	f.files["/proc/meminfo"] = []byte("MemTotal:       16384 kB\nMemFree:        100 kB\n")
	f.files["/etc/passwd"] = []byte("root:x:0:0:root:/root:/bin/bash\napp:x:1000:1000::/home/app:/bin/sh\n")
	f.seqDirs["/proc"] = [][]fs.DirEntry{
		dirEntries("100", "300", "50", "400", "self", "stat", "meminfo"),
		dirEntries("100", "200", "50", "400", "self", "stat", "meminfo"),
	}

	// 100: 15 -> 85 ticks, 70/500 = 14%
	setStatSeq(f, 100,
		statLine(100, "my app (x)", "S", 1, 10, 5, 20, 0, 3, 10000, 2048, 100),
		statLine(100, "my app (x)", "S", 1, 60, 25, 20, 0, 3, 10000, 2048, 100),
	)
	f.files["/proc/100/status"] = []byte("Name:\tmy app (x)\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nThreads:\t3\nVmRSS:\t400 kB\nVmSize:\t2048 kB\nVmSwap:\t512 kB\nvoluntary_ctxt_switches:\t10\nnonvoluntary_ctxt_switches:\t2\n")
	f.files["/proc/100/cmdline"] = []byte("demo\x00--password=secret\x00--token\x00tok123\x00--api-key\x00k1\x00")
	f.links["/proc/100/exe"] = "/usr/bin/demo"
	f.links["/proc/100/cwd"] = "/home/app"
	f.dirs["/proc/100/fd"] = dirEntries("0", "1")

	// 200: 窗口内新建，当前 50 ticks，50/500 = 10%
	f.seqFiles["/proc/200/stat"] = [][]byte{
		[]byte(statLine(200, "worker", "R", 1, 50, 0, 20, 0, 1, 20000, 4096, 200)),
	}
	f.files["/proc/200/status"] = []byte(simpleStatus("worker", "R (running)", 0, 1))
	f.files["/proc/200/cmdline"] = []byte("worker\x00--port\x008080\x00")

	// 50 / 400: CPU 无变化
	setStatSeq(f, 50,
		statLine(50, "idle50", "S", 1, 5, 0, 20, 0, 1, 30000, 1024, 100),
		statLine(50, "idle50", "S", 1, 5, 0, 20, 0, 1, 30000, 1024, 100),
	)
	f.files["/proc/50/status"] = []byte(simpleStatus("idle50", "S (sleeping)", 1000, 1))
	f.files["/proc/50/cmdline"] = []byte("idle50")

	setStatSeq(f, 400,
		statLine(400, "idle400", "S", 1, 100, 0, 20, 0, 1, 40000, 1024, 100),
		statLine(400, "idle400", "S", 1, 100, 0, 20, 0, 1, 40000, 1024, 100),
	)
	f.files["/proc/400/status"] = []byte(simpleStatus("idle400", "S (sleeping)", 65534, 1))
	f.files["/proc/400/cmdline"] = []byte("idle400")

	// 300 只存在于第一次采样，第二次已退出，应被忽略
	setStatSeq(f, 300,
		statLine(300, "gone", "S", 1, 10, 10, 20, 0, 1, 5000, 1024, 10),
		statLine(300, "gone", "S", 1, 10, 10, 20, 0, 1, 5000, 1024, 10),
	)

	snap, err := snapshotWithRoot(context.Background(), "/proc", 0, f, now)
	if err != nil {
		t.Fatalf("snapshotWithRoot: %v", err)
	}

	if snap.SampledAt != end.UTC().Format(time.RFC3339) {
		t.Errorf("SampledAt = %q, want %q", snap.SampledAt, end.UTC().Format(time.RFC3339))
	}
	if snap.SampleMs != 1000 {
		t.Errorf("SampleMs = %d, want 1000", snap.SampleMs)
	}
	if snap.TotalProcesses != 4 {
		t.Errorf("TotalProcesses = %d, want 4", snap.TotalProcesses)
	}
	if snap.Skipped != 0 {
		t.Errorf("Skipped = %d, want 0", snap.Skipped)
	}
	if snap.MemTotalBytes != 16384*1024 {
		t.Errorf("MemTotalBytes = %d, want %d", snap.MemTotalBytes, 16384*1024)
	}
	if snap.Warnings == nil || len(snap.Warnings) != 0 {
		t.Errorf("Warnings = %#v, want empty non-nil", snap.Warnings)
	}

	wantCPU := []int{100, 200, 50, 400}
	if len(snap.TopCPU) != len(wantCPU) {
		t.Fatalf("TopCPU len = %d, want %d: %+v", len(snap.TopCPU), len(wantCPU), snap.TopCPU)
	}
	for i, pid := range wantCPU {
		if snap.TopCPU[i].PID != pid {
			t.Errorf("TopCPU[%d].PID = %d, want %d", i, snap.TopCPU[i].PID, pid)
		}
	}
	wantMem := []int{200, 100, 50, 400}
	if len(snap.TopMem) != len(wantMem) {
		t.Fatalf("TopMem len = %d, want %d", len(snap.TopMem), len(wantMem))
	}
	for i, pid := range wantMem {
		if snap.TopMem[i].PID != pid {
			t.Errorf("TopMem[%d].PID = %d, want %d", i, snap.TopMem[i].PID, pid)
		}
	}

	byPID := map[int]proto.ProcEntry{}
	for _, e := range snap.TopCPU {
		byPID[e.PID] = e
	}
	if got := byPID[100].CPUPct; got != 14 {
		t.Errorf("pid100 CPUPct = %v, want 14", got)
	}
	if got := byPID[200].CPUPct; got != 10 {
		t.Errorf("pid200 CPUPct = %v, want 10", got)
	}
	if got := byPID[50].CPUPct; got != 0 {
		t.Errorf("pid50 CPUPct = %v, want 0", got)
	}
	if got := byPID[400].CPUPct; got != 0 {
		t.Errorf("pid400 CPUPct = %v, want 0", got)
	}
	if got := byPID[100].Name; got != "my app (x)" {
		t.Errorf("pid100 Name = %q, want %q", got, "my app (x)")
	}
	if got := byPID[100].User; got != "app" {
		t.Errorf("pid100 User = %q, want app", got)
	}
	if got := byPID[400].User; got != "65534" {
		t.Errorf("pid400 User = %q, want 65534", got)
	}
	if got := byPID[100].Cmdline; got != "demo --password=*** --token *** --api-key ***" {
		t.Errorf("pid100 Cmdline = %q", got)
	}

	pageSize := int64(os.Getpagesize())
	memTotal := int64(16384 * 1024)
	if got, want := byPID[100].RSSBytes, int64(100)*pageSize; got != want {
		t.Errorf("pid100 RSSBytes = %d, want %d", got, want)
	}
	if got, want := byPID[200].RSSBytes, int64(200)*pageSize; got != want {
		t.Errorf("pid200 RSSBytes = %d, want %d", got, want)
	}
	if got, want := byPID[100].VMSBytes, int64(2048); got != want {
		t.Errorf("pid100 VMSBytes = %d, want %d", got, want)
	}
	wantMemPct100 := round2(float64(int64(100)*pageSize) / float64(memTotal) * 100)
	if got := byPID[100].MemPct; got != wantMemPct100 {
		t.Errorf("pid100 MemPct = %v, want %v", got, wantMemPct100)
	}

	if snap.TopCPUDetail == nil {
		t.Fatal("TopCPUDetail is nil")
	}
	d := snap.TopCPUDetail
	if d.PID != 100 || d.PPID != 1 {
		t.Errorf("detail PID/PPID = %d/%d, want 100/1", d.PID, d.PPID)
	}
	if d.Name != "my app (x)" || d.User != "app" || d.State != "S" {
		t.Errorf("detail Name/User/State = %q/%q/%q", d.Name, d.User, d.State)
	}
	if d.Cmdline != "demo --password=*** --token *** --api-key ***" {
		t.Errorf("detail Cmdline = %q", d.Cmdline)
	}
	if d.Exe != "/usr/bin/demo" || d.Cwd != "/home/app" {
		t.Errorf("detail Exe/Cwd = %q/%q", d.Exe, d.Cwd)
	}
	if d.Threads != 3 || d.Nice != 0 || d.Priority != 20 {
		t.Errorf("detail Threads/Nice/Priority = %d/%d/%d", d.Threads, d.Nice, d.Priority)
	}
	if d.CPUTimeMs != 850 {
		t.Errorf("detail CPUTimeMs = %d, want 850", d.CPUTimeMs)
	}
	if d.CPUPct != 14 || d.MemPct != wantMemPct100 {
		t.Errorf("detail CPUPct/MemPct = %v/%v", d.CPUPct, d.MemPct)
	}
	if d.RSSBytes != int64(100)*pageSize || d.VMSBytes != 2048 {
		t.Errorf("detail RSSBytes/VMSBytes = %d/%d", d.RSSBytes, d.VMSBytes)
	}
	if d.SwapBytes != 512*1024 {
		t.Errorf("detail SwapBytes = %d, want %d", d.SwapBytes, 512*1024)
	}
	if d.FDCount != 2 {
		t.Errorf("detail FDCount = %d, want 2", d.FDCount)
	}
	if d.VoluntaryCtxSwitches != 10 || d.NonvoluntaryCtxSwitches != 2 {
		t.Errorf("detail ctx switches = %d/%d", d.VoluntaryCtxSwitches, d.NonvoluntaryCtxSwitches)
	}
	wantStarted := time.Unix(1699999000+10000/100, 0).UTC()
	if d.StartedAt != wantStarted.Format(time.RFC3339) {
		t.Errorf("detail StartedAt = %q, want %q", d.StartedAt, wantStarted.Format(time.RFC3339))
	}
	if d.RunTimeSeconds != 900 {
		t.Errorf("detail RunTimeSeconds = %d, want 900", d.RunTimeSeconds)
	}
	if len(d.Unavailable) != 0 || len(d.Warnings) != 0 {
		t.Errorf("detail Unavailable/Warnings = %v/%v, want empty", d.Unavailable, d.Warnings)
	}

	if snap.TopMemDetail == nil {
		t.Fatal("TopMemDetail is nil")
	}
	md := snap.TopMemDetail
	if md.PID != 200 {
		t.Errorf("TopMemDetail.PID = %d, want 200", md.PID)
	}
	if md.User != "root" || md.Cmdline != "worker --port 8080" {
		t.Errorf("TopMemDetail User/Cmdline = %q/%q", md.User, md.Cmdline)
	}
	if md.CPUPct != 10 {
		t.Errorf("TopMemDetail CPUPct = %v, want 10", md.CPUPct)
	}
	if md.StartedAt != time.Unix(1699999000+20000/100, 0).UTC().Format(time.RFC3339) {
		t.Errorf("TopMemDetail StartedAt = %q", md.StartedAt)
	}
	if md.RunTimeSeconds != 800 {
		t.Errorf("TopMemDetail RunTimeSeconds = %d, want 800", md.RunTimeSeconds)
	}
}

func TestSnapshotMemTotalMissingAndNoBtime(t *testing.T) {
	f := newFakeFS()
	f.seqFiles["/proc/stat"] = [][]byte{
		[]byte("cpu  10 0 10 80 0 0 0 0 0 0\n"),
		[]byte("cpu  10 0 10 80 0 0 0 0 0 0\n"),
	}
	f.dirs["/proc"] = dirEntries("10")
	setStatSeq(f, 10,
		statLine(10, "solo", "S", 1, 3, 2, 20, 5, 1, 12345, 1024, 10),
		statLine(10, "solo", "S", 1, 3, 2, 20, 5, 1, 12345, 1024, 10),
	)
	f.files["/proc/10/status"] = []byte(simpleStatus("solo", "S (sleeping)", 0, 1))
	f.files["/proc/10/cmdline"] = []byte("solo")

	snap, err := snapshotWithRoot(context.Background(), "/proc", 0, f, func() time.Time {
		return time.Unix(1700000000, 0).UTC()
	})
	if err != nil {
		t.Fatalf("snapshotWithRoot: %v", err)
	}
	if snap.MemTotalBytes != 0 {
		t.Errorf("MemTotalBytes = %d, want 0", snap.MemTotalBytes)
	}
	if len(snap.TopCPU) != 1 {
		t.Fatalf("TopCPU len = %d, want 1", len(snap.TopCPU))
	}
	if snap.TopCPU[0].MemPct != 0 || snap.TopCPU[0].CPUPct != 0 {
		t.Errorf("entry MemPct/CPUPct = %v/%v, want 0/0", snap.TopCPU[0].MemPct, snap.TopCPU[0].CPUPct)
	}
	if snap.TopCPU[0].User != "0" {
		t.Errorf("User = %q, want fallback uid \"0\"", snap.TopCPU[0].User)
	}
	if snap.TopCPUDetail == nil || snap.TopMemDetail == nil {
		t.Fatal("details should be non-nil")
	}
	if snap.TopCPUDetail != snap.TopMemDetail {
		t.Errorf("single pid should share detail pointer")
	}
	d := snap.TopCPUDetail
	if d.MemPct != 0 || d.StartedAt != "" || d.RunTimeSeconds != 0 {
		t.Errorf("detail MemPct/StartedAt/RunTime = %v/%q/%d", d.MemPct, d.StartedAt, d.RunTimeSeconds)
	}
	if d.CPUTimeMs != 50 {
		t.Errorf("detail CPUTimeMs = %d, want 50", d.CPUTimeMs)
	}
}

func TestSnapshotDeltaTotalNonPositiveAndTop10Limit(t *testing.T) {
	f := newFakeFS()
	f.files["/proc/stat"] = []byte("cpu  100 0 100 800 0 0 0 0 0 0\n")
	f.files["/proc/meminfo"] = []byte("MemTotal: 1024 kB\n")

	names := []string{}
	for pid := 100; pid <= 111; pid++ {
		names = append(names, strconv.Itoa(pid))
		rss := int64(50)
		if pid == 105 {
			rss = 200
		}
		line := statLine(pid, fmt.Sprintf("p%d", pid), "S", 1, 10, 0, 20, 0, 1, 1000, 1024, rss)
		setStatSeq(f, pid, line, line)
	}
	f.dirs["/proc"] = dirEntries(names...)

	snap, err := snapshotWithRoot(context.Background(), "/proc", 0, f, func() time.Time {
		return time.Unix(1700000000, 0).UTC()
	})
	if err != nil {
		t.Fatalf("snapshotWithRoot: %v", err)
	}
	if snap.TotalProcesses != 12 {
		t.Errorf("TotalProcesses = %d, want 12", snap.TotalProcesses)
	}
	if len(snap.TopCPU) != 10 || len(snap.TopMem) != 10 {
		t.Fatalf("TopCPU/TopMem len = %d/%d, want 10/10", len(snap.TopCPU), len(snap.TopMem))
	}
	wantOrder := []int{105, 100, 101, 102, 103, 104, 106, 107, 108, 109}
	for i, pid := range wantOrder {
		if snap.TopCPU[i].PID != pid {
			t.Errorf("TopCPU[%d].PID = %d, want %d", i, snap.TopCPU[i].PID, pid)
		}
		if snap.TopMem[i].PID != pid {
			t.Errorf("TopMem[%d].PID = %d, want %d", i, snap.TopMem[i].PID, pid)
		}
	}
	for _, e := range snap.TopCPU {
		if e.CPUPct != 0 {
			t.Errorf("pid %d CPUPct = %v, want 0 when delta(total) <= 0", e.PID, e.CPUPct)
		}
	}
}

func TestSnapshotDetailPermission(t *testing.T) {
	f := newFakeFS()
	f.seqFiles["/proc/stat"] = [][]byte{
		[]byte("cpu  100 0 0 0 0 0 0 0 0 0\nbtime 1700000000\n"),
		[]byte("cpu  200 0 0 0 0 0 0 0 0 0\nbtime 1700000000\n"),
	}
	f.dirs["/proc"] = dirEntries("1234")
	f.files["/proc/meminfo"] = []byte("MemTotal: 1024 kB\n")
	setStatSeq(f, 1234,
		statLine(1234, "permproc", "R", 7, 10, 5, 15, -5, 4, 1000, 4096, 100),
		statLine(1234, "permproc", "R", 7, 40, 25, 15, -5, 4, 1000, 4096, 100),
	)
	f.errs["/proc/1234/status"] = permErr("/proc/1234/status")
	f.errs["/proc/1234/cmdline"] = permErr("/proc/1234/cmdline")
	f.linkErrs["/proc/1234/exe"] = permErr("/proc/1234/exe")
	f.linkErrs["/proc/1234/cwd"] = permErr("/proc/1234/cwd")
	f.dirErrs["/proc/1234/fd"] = permErr("/proc/1234/fd")

	end := time.Unix(1700000100, 0).UTC()
	snap, err := snapshotWithRoot(context.Background(), "/proc", 0, f, func() time.Time { return end })
	if err != nil {
		t.Fatalf("snapshotWithRoot should succeed with permission errors: %v", err)
	}
	if snap.TopCPUDetail == nil || snap.TopMemDetail == nil {
		t.Fatal("details should be non-nil")
	}
	if snap.TopCPUDetail != snap.TopMemDetail {
		t.Errorf("same pid should share detail pointer")
	}
	d := snap.TopCPUDetail
	wantUnavailable := []string{"status", "cmdline", "exe", "cwd", "fd"}
	if len(d.Unavailable) != len(wantUnavailable) {
		t.Fatalf("Unavailable = %v, want %v", d.Unavailable, wantUnavailable)
	}
	for i, v := range wantUnavailable {
		if d.Unavailable[i] != v {
			t.Errorf("Unavailable[%d] = %q, want %q", i, d.Unavailable[i], v)
		}
	}
	wantWarnings := []string{
		"无权限读取 PID 1234 的进程状态（当前节点进程权限不足）",
		"无权限读取 PID 1234 的命令行（当前节点进程权限不足）",
		"无权限读取 PID 1234 的可执行文件（当前节点进程权限不足）",
		"无权限读取 PID 1234 的工作目录（当前节点进程权限不足）",
		"无权限读取 PID 1234 的文件描述符列表（当前节点进程权限不足）",
	}
	if len(d.Warnings) != len(wantWarnings) {
		t.Fatalf("Warnings = %v, want %v", d.Warnings, wantWarnings)
	}
	for i, v := range wantWarnings {
		if d.Warnings[i] != v {
			t.Errorf("Warnings[%d] = %q, want %q", i, d.Warnings[i], v)
		}
	}
	if d.Cmdline != "" || d.Exe != "" || d.Cwd != "" || d.FDCount != 0 {
		t.Errorf("unavailable fields should be empty/0: cmdline=%q exe=%q cwd=%q fd=%d", d.Cmdline, d.Exe, d.Cwd, d.FDCount)
	}
	if d.User != "" {
		t.Errorf("User = %q, want empty when status unavailable", d.User)
	}
	// 其余来自 stat 的字段仍应正常。
	if d.PID != 1234 || d.PPID != 7 || d.Name != "permproc" || d.State != "R" {
		t.Errorf("basic fields = %d/%d/%q/%q", d.PID, d.PPID, d.Name, d.State)
	}
	if d.Threads != 4 || d.Nice != -5 || d.Priority != 15 {
		t.Errorf("stat detail fields = threads %d nice %d priority %d", d.Threads, d.Nice, d.Priority)
	}
	if d.CPUTimeMs != 650 {
		t.Errorf("CPUTimeMs = %d, want 650", d.CPUTimeMs)
	}
	if d.CPUPct != 50 {
		t.Errorf("CPUPct = %v, want 50", d.CPUPct)
	}
	pageSize := int64(os.Getpagesize())
	if d.RSSBytes != 100*pageSize || d.VMSBytes != 4096 {
		t.Errorf("RSS/VMS = %d/%d", d.RSSBytes, d.VMSBytes)
	}
	wantStarted := time.Unix(1700000000+1000/100, 0).UTC()
	if d.StartedAt != wantStarted.Format(time.RFC3339) {
		t.Errorf("StartedAt = %q, want %q", d.StartedAt, wantStarted.Format(time.RFC3339))
	}
	if d.RunTimeSeconds != 90 {
		t.Errorf("RunTimeSeconds = %d, want 90", d.RunTimeSeconds)
	}
	if len(snap.Warnings) != 0 {
		t.Errorf("top-level Warnings = %v, want empty", snap.Warnings)
	}
}

func TestFormatCmdline(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "NUL to space",
			raw:  "a\x00b\x00c\x00",
			want: "a b c",
		},
		{
			name: "password equals",
			raw:  "app\x00--password=xxx\x00--port=8080\x00",
			want: "app --password=*** --port=8080",
		},
		{
			name: "token separate",
			raw:  "app\x00--token\x00xxx\x00--verbose\x00",
			want: "app --token *** --verbose",
		},
		{
			name: "secret and api-key",
			raw:  "app\x00--secret\x00s1\x00--api-key=ak\x00--access-token\x00at\x00",
			want: "app --secret *** --api-key=*** --access-token ***",
		},
		{
			name: "single dash and prefixed key",
			raw:  "app\x00-password\x00p1\x00--db-password=dbp\x00--refresh_token=rt\x00",
			want: "app -password *** --db-password=*** --refresh_token=***",
		},
		{
			name: "secret without value",
			raw:  "app\x00--secret",
			want: "app --secret",
		},
		{
			name: "empty cmdline",
			raw:  "",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatCmdline([]byte(tc.raw)); got != tc.want {
				t.Errorf("formatCmdline(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}

	long := strings.Repeat("a", 5000)
	got := formatCmdline([]byte(long))
	if len(got) > maxCmdline {
		t.Errorf("truncated len = %d, want <= %d", len(got), maxCmdline)
	}
	if !strings.HasSuffix(got, "…") {
		t.Errorf("truncated cmdline should end with ellipsis")
	}
	if !utf8.ValidString(got) {
		t.Errorf("truncated cmdline is not valid UTF-8")
	}

	cn := strings.Repeat("中", 2000)
	gotCN := formatCmdline([]byte(cn))
	if len(gotCN) > maxCmdline {
		t.Errorf("truncated CN len = %d, want <= %d", len(gotCN), maxCmdline)
	}
	if !utf8.ValidString(gotCN) {
		t.Errorf("truncated CN cmdline is not valid UTF-8")
	}
	if !strings.HasSuffix(gotCN, "…") {
		t.Errorf("truncated CN cmdline should end with ellipsis")
	}
}

func TestSnapshotSkippedAndKernelThread(t *testing.T) {
	f := newFakeFS()
	f.seqFiles["/proc/stat"] = [][]byte{
		[]byte("cpu  100 0 0 0 0 0 0 0 0 0\nbtime 1700000000\n"),
		[]byte("cpu  200 0 0 0 0 0 0 0 0 0\nbtime 1700000000\n"),
	}
	f.dirs["/proc"] = dirEntries("100", "200")
	f.files["/proc/meminfo"] = []byte("MemTotal: 1024 kB\n")
	f.files["/etc/passwd"] = []byte("root:x:0:0:root:/root:/bin/sh\n")

	setStatSeq(f, 100,
		statLine(100, "kthreadd", "S", 2, 0, 0, 20, 0, 1, 100, 0, 10),
		statLine(100, "kthreadd", "S", 2, 0, 0, 20, 0, 1, 100, 0, 10),
	)
	f.files["/proc/100/status"] = []byte(simpleStatus("kthreadd", "S (sleeping)", 0, 1))
	f.files["/proc/100/cmdline"] = []byte{}
	f.linkErrs["/proc/100/exe"] = notExistErr("/proc/100/exe")
	f.linkErrs["/proc/100/cwd"] = notExistErr("/proc/100/cwd")
	f.dirErrs["/proc/100/fd"] = notExistErr("/proc/100/fd")

	f.errs["/proc/200/stat"] = permErr("/proc/200/stat")

	snap, err := snapshotWithRoot(context.Background(), "/proc", 0, f, func() time.Time {
		return time.Unix(1700000000, 0).UTC()
	})
	if err != nil {
		t.Fatalf("snapshotWithRoot: %v", err)
	}
	if snap.TotalProcesses != 1 {
		t.Errorf("TotalProcesses = %d, want 1", snap.TotalProcesses)
	}
	if snap.Skipped != 1 {
		t.Errorf("Skipped = %d, want 1", snap.Skipped)
	}
	if len(snap.TopCPU) != 1 || snap.TopCPU[0].PID != 100 {
		t.Fatalf("TopCPU = %+v, want pid 100", snap.TopCPU)
	}
	if snap.TopCPU[0].Cmdline != "" {
		t.Errorf("kernel thread Cmdline = %q, want empty", snap.TopCPU[0].Cmdline)
	}
	d := snap.TopCPUDetail
	if d == nil {
		t.Fatal("TopCPUDetail is nil")
	}
	if d.Cmdline != "" || d.Exe != "" || d.Cwd != "" || d.FDCount != 0 {
		t.Errorf("kernel thread detail fields = cmdline %q exe %q cwd %q fd %d", d.Cmdline, d.Exe, d.Cwd, d.FDCount)
	}
	if len(d.Unavailable) != 0 || len(d.Warnings) != 0 {
		t.Errorf("kernel thread should not record unavailable/warnings: %v/%v", d.Unavailable, d.Warnings)
	}
	if d.User != "root" {
		t.Errorf("User = %q, want root", d.User)
	}
}

func TestSnapshotContextCancel(t *testing.T) {
	f := newFakeFS()
	f.files["/proc/stat"] = []byte("cpu  1 0 1 0 0 0 0 0 0 0\n")
	f.dirs["/proc"] = nil

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := snapshotWithRoot(ctx, "/proc", time.Hour, f, time.Now)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("snapshotWithRoot did not return after context cancel")
	}

	canceled, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if _, err := snapshotWithRoot(canceled, "/proc", time.Hour, f, time.Now); !errors.Is(err, context.Canceled) {
		t.Errorf("pre-canceled ctx err = %v, want context.Canceled", err)
	}
}
