package proto

// "上传下载"的节点侧操作。
//
// 由控制台（管理员入口）与 MCP 工具（internal/modules/file）共用，两边都经
// internal/core/filexfer 下发；节点侧仍走 guard 的读写白名单二次校验。

// FileProbeIn 查目标路径在节点上的现状。
type FileProbeIn struct {
	Path string `json:"path"`
}

// FileProbeOut 是 file.probe 的结果。Exists=false 时 Size/SHA256 为空。
type FileProbeOut struct {
	Exists bool   `json:"exists"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

// FileUploadOpenIn 建上传临时文件。目标路径在这一步就过写白名单。
type FileUploadOpenIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
}

// FileUploadChunkIn 往临时文件写一段。Data 是 base64。
//
// 临时文件建在目标文件同目录（Rename 不跨设备），所以每段都要带 Path。
type FileUploadChunkIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
	Offset  int64  `json:"offset"`
	Data    string `json:"data"`
}

// FileUploadChunkOut 是 file.upload.chunk 的结果。
type FileUploadChunkOut struct {
	Written int64 `json:"written"`
}

// FileUploadCommitIn 校验 sha256 后落盘：先按"一天一次"规则备份当天副本，
// 再原子替换目标文件，最后按 Keep 裁剪历史副本。
type FileUploadCommitIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
	SHA256  string `json:"sha256"`
	Keep    int    `json:"keep"`
}

// FileUploadAbortIn 丢弃临时文件。
type FileUploadAbortIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
}

// FileBackup 是一个历史副本（bak_文件名_yyyymmdd）。
type FileBackup struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	ModTime string `json:"modTime"`
}

// FileUploadCommitOut 是 file.upload.commit 的结果。
type FileUploadCommitOut struct {
	Path     string       `json:"path"`
	Size     int64        `json:"size"`
	SHA256   string       `json:"sha256"`
	Skipped  bool         `json:"skipped"`
	Message  string       `json:"message,omitempty"`
	Replaced bool         `json:"replaced"`
	Backup   string       `json:"backup,omitempty"` // 本次新建的副本名；当天已有副本则为空
	Backups  []FileBackup `json:"backups"`
}

// FileStatIn 查一个可读文件的大小与 sha256（下载前用）。
type FileStatIn struct {
	Path string `json:"path"`
}

// FileStatOut 是 file.stat 的结果。
type FileStatOut struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// FileReadIn 从文件某个偏移读一段。
type FileReadIn struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	Length int64  `json:"length"`
}

// FileReadOut 是 file.read 的结果。Data 是 base64。
type FileReadOut struct {
	Data string `json:"data"`
	EOF  bool   `json:"eof"`
}

// FileBackupsIn 列出某个目标文件的所有历史副本。
type FileBackupsIn struct {
	Path string `json:"path"`
}

// FileBackupsOut 是 file.backups 的结果，按副本名倒序（新的在前）。
type FileBackupsOut struct {
	Backups []FileBackup `json:"backups"`
}

// FileRestoreIn 用指定副本回退目标文件。
type FileRestoreIn struct {
	Path   string `json:"path"`
	Backup string `json:"backup"`
	Keep   int    `json:"keep"`
}

// FileRestoreOut 是 file.restore 的结果。
type FileRestoreOut struct {
	Path          string       `json:"path"`
	Backup        string       `json:"backup"`
	Size          int64        `json:"size"`
	SHA256        string       `json:"sha256"`
	BackupCreated string       `json:"backupCreated,omitempty"`
	Backups       []FileBackup `json:"backups"`
}

// FileSettingsIn 是 file.settings.get 的入参（目前没有字段）。
type FileSettingsIn struct{}

// FileSettingsOut 是 file.settings.get 的结果：这台主机的历史副本保留数量。
//
// 权威来源是该主机 agent.json 里的 fileBackupKeep；CP 不落库、不另存副本。
type FileSettingsOut struct {
	Keep int `json:"keep"`
}
