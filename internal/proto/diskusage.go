package proto

// 磁盘容量分析（主机详情页手动触发）的节点协议。
//
// 扫描在节点上异步执行：scan.start 立即返回 jobId，scan.status 查询进度/结果。
// 结果只保存在 agent 内存中，不落 CP 数据库，也不暴露 MCP。

const (
	DiskUsageStateRunning = "running"
	DiskUsageStateDone    = "done"
	DiskUsageStateFailed  = "failed"
	DiskUsageStateUnknown = "unknown"

	// DiskUsageBusyMsg 是同一主机已有扫描进行中时的固定错误文本，
	// CP 用它把节点错误映射成 409，而不是按任意错误字符串猜。
	DiskUsageBusyMsg = "已有容量分析任务进行中"
)

// DiskUsageStartIn 是 diskusage.scan.start 的入参。
type DiskUsageStartIn struct {
	// MountPoint 是本次要分析的本地文件系统挂载点，例如 "/"、"/data"。
	// 必须由用户显式选择；空值拒绝。
	MountPoint string `json:"mountPoint"`
}

// DiskUsageStartOut 是启动扫描的结果。
type DiskUsageStartOut struct {
	JobID     string `json:"jobId"`
	State     string `json:"state"`
	StartedAt string `json:"startedAt,omitempty"`
}

// DiskUsageStatusIn 是 diskusage.scan.status 的入参。
type DiskUsageStatusIn struct {
	JobID string `json:"jobId"`
}

// DiskUsageStatusOut 是扫描任务的状态与结果。
type DiskUsageStatusOut struct {
	JobID      string           `json:"jobId"`
	State      string           `json:"state"`
	StartedAt  string           `json:"startedAt,omitempty"`
	FinishedAt string           `json:"finishedAt,omitempty"`
	Error      string           `json:"error,omitempty"`
	Result     *DiskUsageResult `json:"result,omitempty"`
}

// DiskUsageFS 是参与分析的一个本地文件系统。
type DiskUsageFS struct {
	Filesystem string `json:"filesystem"`
	MountPoint string `json:"mountPoint"`
	Type       string `json:"type"`
	Size       int64  `json:"size"`
	Used       int64  `json:"used"`
	Avail      int64  `json:"avail"`
	UsePct     int    `json:"usePct"`
}

// DiskUsageDir 是目录 TOP10 的一行。
type DiskUsageDir struct {
	Rank       int     `json:"rank"`
	Path       string  `json:"path"`
	Size       int64   `json:"size"`
	UsagePct   float64 `json:"usagePct"`
	MountPoint string  `json:"mountPoint"`
	Filesystem string  `json:"filesystem,omitempty"`
}

// DiskUsageFile 是文件 TOP10 的一行。
type DiskUsageFile struct {
	Rank       int     `json:"rank"`
	Path       string  `json:"path"`
	Size       int64   `json:"size"`
	UsagePct   float64 `json:"usagePct"`
	MountPoint string  `json:"mountPoint"`
	Filesystem string  `json:"filesystem,omitempty"`
}

// DiskUsageResult 是一次扫描的完整结果。
type DiskUsageResult struct {
	MountPoint      string          `json:"mountPoint,omitempty"`
	StartedAt       string          `json:"startedAt"`
	FinishedAt      string          `json:"finishedAt"`
	DurationMs      int64           `json:"durationMs"`
	ScannedEntries  int64           `json:"scannedEntries"`
	ScannedDirs     int64           `json:"scannedDirs"`
	ScannedFiles    int64           `json:"scannedFiles"`
	Skipped         int64           `json:"skipped"`
	Truncated       bool            `json:"truncated"`
	TruncatedReason string          `json:"truncatedReason,omitempty"`
	Filesystems     []DiskUsageFS   `json:"filesystems"`
	TopDirs         []DiskUsageDir  `json:"topDirs"`
	TopFiles        []DiskUsageFile `json:"topFiles"`
}
