package proto

// exec 模块的节点侧执行协议。
//
// 入参里**没有命令字符串**，只有可执行文件路径与参数数组。要执行
// "sh -c 'rm -rf /'" 必须让 sh 出现在白名单里——而 sh 通常不在。

// ExecIn 是 exec.run 的载荷。
type ExecIn struct {
	MachineID string   `json:"machineId"`
	ExecEntry string   `json:"execEntry"`
	Argv      []string `json:"argv"`
	// TimeoutSeconds 留空用默认值。上限由 CP 的任务超时决定。
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
}

// ExecOut 是 exec.run 的结果。
type ExecOut struct {
	ExitCode   int    `json:"exitCode"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timedOut"`
	DurationMs int64  `json:"durationMs"`
}
