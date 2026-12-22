package proto

// 进程管理的节点侧操作。
//
// 配置清单保存在被管主机 agent.json 的 processConfigs 里，CP 不落库；
// 启动/停止脚本是目录下的相对路径，由节点侧 bash 在目标目录执行。

// ProcessConfig 是某台主机上的一条进程管理配置。
type ProcessConfig struct {
	ID          string `json:"id"`
	Mark        string `json:"mark,omitempty"`
	Path        string `json:"path"`
	StartScript string `json:"startScript"`
	StopScript  string `json:"stopScript"`
	Note        string `json:"note,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

// ProcessConfigListIn 是 process.config.list 的入参。
type ProcessConfigListIn struct{}

// ProcessConfigListOut 是 process.config.list 的结果。
type ProcessConfigListOut struct {
	Items []ProcessConfig `json:"items"`
}

// ProcessConfigPutIn 新增或修改一条进程配置（ID 为空表示新增/按配置键合并）。
type ProcessConfigPutIn struct {
	ID          string `json:"id,omitempty"`
	Mark        string `json:"mark"`
	Path        string `json:"path"`
	StartScript string `json:"startScript"`
	StopScript  string `json:"stopScript"`
	Note        string `json:"note,omitempty"`
}

// ProcessConfigPutOut 是 process.config.put 的结果。
type ProcessConfigPutOut struct {
	Item ProcessConfig `json:"item"`
}

// ProcessConfigDeleteIn 删除一条进程配置。
type ProcessConfigDeleteIn struct {
	ID string `json:"id"`
}

// ProcessConfigDeleteOut 是 process.config.delete 的结果。
type ProcessConfigDeleteOut struct {
	OK bool `json:"ok"`
}

// ProcessRunIn 是 process.start / process.stop 的入参。
type ProcessRunIn struct {
	Path        string `json:"path"`
	StartScript string `json:"startScript"`
	StopScript  string `json:"stopScript"`
	Note        string `json:"note,omitempty"`
	Mark        string `json:"mark,omitempty"`
}

// ProcessRunOut 是 process.start / process.stop 的结果。
type ProcessRunOut struct {
	Action    string        `json:"action"`
	Output    string        `json:"output"`
	Truncated bool          `json:"truncated"`
	Config    ProcessConfig `json:"config"`
}
