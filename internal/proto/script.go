package proto

// script 模块的节点侧操作。

// ScriptPutIn 把脚本正文写到节点上的 managedScriptDir/<scriptId>。
type ScriptPutIn struct {
	ScriptID string `json:"scriptId"`
	Content  string `json:"content"`
	SHA256   string `json:"sha256"`
}

// ScriptPutOut 是 script.put 的结果。
type ScriptPutOut struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

// ScriptExecuteIn 让节点执行已落盘的脚本。
type ScriptExecuteIn struct {
	ScriptID string `json:"scriptId"`
	SHA256   string `json:"sha256"`
}

// ScriptExecuteOut 是 script.execute 的结果。
type ScriptExecuteOut struct {
	ExitCode   int    `json:"exitCode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timedOut"`
	DurationMs int64  `json:"durationMs"`
	LogPath    string `json:"logPath"`
}

// ScriptReadIn 读一个脚本文件的正文（adopt 用）。
type ScriptReadIn struct {
	Path string `json:"path"`
}

// ScriptReadOut 是 script.read 的结果。
type ScriptReadOut struct {
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
	Bytes   int    `json:"bytes"`
}

// ScriptRerunIn 是控制台"重跑脚本"下发给节点的载荷。
//
// Dir 是脚本所在目录（节点 cd 进去执行），Script 是脚本文件名（不含目录），
// Args 是这次重跑要传的参数——控制台里可以改，默认填 crontab 里的默认传参。
type ScriptRerunIn struct {
	Dir    string   `json:"dir"`
	Script string   `json:"script"`
	Args   []string `json:"args,omitempty"`
	RunAs  string   `json:"runAs,omitempty"`
}

// ScriptRerunOut 是重跑的启动结果。脚本在节点后台跑，这里只回启动信息。
type ScriptRerunOut struct {
	Command string `json:"command"`
	LogPath string `json:"logPath"`
	PID     int    `json:"pid"`
}
