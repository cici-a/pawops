package proto

// ProcEntry 是进程解析 TOP 列表中的一行。
type ProcEntry struct {
	PID      int     `json:"pid"`
	PPID     int     `json:"ppid"`
	Name     string  `json:"name"`
	User     string  `json:"user"`
	State    string  `json:"state"`
	CPUPct   float64 `json:"cpuPct"`
	MemPct   float64 `json:"memPct"`
	RSSBytes int64   `json:"rssBytes"`
	VMSBytes int64   `json:"vmsBytes"`
	Cmdline  string  `json:"cmdline"`
}

// ProcDetail 是 CPU 最高 / 内存最高进程的详细信息。
// 权限不足的字段留空并记录在 Unavailable 中，同时给出 Warnings 提示。
type ProcDetail struct {
	PID                     int      `json:"pid"`
	PPID                    int      `json:"ppid"`
	Name                    string   `json:"name"`
	User                    string   `json:"user"`
	State                   string   `json:"state"`
	Cmdline                 string   `json:"cmdline"`
	Exe                     string   `json:"exe"`
	Cwd                     string   `json:"cwd"`
	Threads                 int      `json:"threads"`
	Nice                    int      `json:"nice"`
	Priority                int      `json:"priority"`
	StartedAt               string   `json:"startedAt,omitempty"`
	RunTimeSeconds          int64    `json:"runTimeSeconds"`
	CPUTimeMs               int64    `json:"cpuTimeMs"`
	CPUPct                  float64  `json:"cpuPct"`
	MemPct                  float64  `json:"memPct"`
	RSSBytes                int64    `json:"rssBytes"`
	VMSBytes                int64    `json:"vmsBytes"`
	SwapBytes               int64    `json:"swapBytes"`
	FDCount                 int      `json:"fdCount"`
	VoluntaryCtxSwitches    int64    `json:"voluntaryCtxSwitches"`
	NonvoluntaryCtxSwitches int64    `json:"nonvoluntaryCtxSwitches"`
	Unavailable             []string `json:"unavailable"`
	Warnings                []string `json:"warnings"`
}

// ProcScanSnapshot 是 procscan.snapshot 的返回：1 秒采样后的 TOP 列表与详情。
type ProcScanSnapshot struct {
	SampledAt      string      `json:"sampledAt"`
	SampleMs       int64       `json:"sampleMs"`
	TotalProcesses int         `json:"totalProcesses"`
	MemTotalBytes  int64       `json:"memTotalBytes"`
	TopCPU         []ProcEntry `json:"topCpu"`
	TopMem         []ProcEntry `json:"topMem"`
	TopCPUDetail   *ProcDetail `json:"topCpuDetail,omitempty"`
	TopMemDetail   *ProcDetail `json:"topMemDetail,omitempty"`
	Warnings       []string    `json:"warnings"`
	Skipped        int         `json:"skipped"`
}
