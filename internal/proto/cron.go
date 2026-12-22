package proto

// cron 模块的上报格式。agent 采集完一次性提交整份清单，CP 侧全量替换。

// PathCron 是 agent 上报定时任务的端点。
const PathCron = "/v1/cron"

// CronEntry 是一条定时任务。
//
// 字段与 store.CronEntry 一一对应，但分开放：store 是 CP 的内部表示，
// 这里是线协议。混用的话改一个字段名会同时改掉数据库列名与线上格式。
type CronEntry struct {
	Source      string   `json:"source"`               // user_crontab / etc_crontab / cron_d
	SourceFile  string   `json:"sourceFile,omitempty"` // cron_d 时是哪一份文件
	RunAs       string   `json:"runAs,omitempty"`      // 6 段格式的用户名
	Schedule    string   `json:"schedule"`
	Command     string   `json:"command"`
	ScriptPath  string   `json:"scriptPath,omitempty"`  // 静态定位到的脚本路径
	LogPath     string   `json:"logPath,omitempty"`     // 可能是日期模板
	Args        string   `json:"args,omitempty"`        // 脚本的默认传参
	Description string   `json:"description,omitempty"` // 紧邻标签注释
	Enabled     bool     `json:"enabled"`
	Raw         string   `json:"raw"`
	RawHash     string   `json:"rawHash"`
	LineNo      int      `json:"lineNo"`
	Notes       []string `json:"notes,omitempty"`
}

// CronReport 是 agent 一次采集的完整结果。
type CronReport struct {
	Entries     []CronEntry `json:"entries"`
	CollectedAt string      `json:"collectedAt"`
}
