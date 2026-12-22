package proto

// 后端上线的节点侧操作。
//
// 目录上线复用前端上线的 Fe* 协议与 feop 引擎，节点 handler 以 be.dir.* 暴露，
// 配置清单与保留数量使用 agent.json 里的 beDirConfigs / beDirBackupKeep，与
// 前端上线完全隔离。
//
// 单文件上线使用本文件里的 BeFile* 协议；配置清单、保留数量、上线记录、备份
// 生成清单全部保存在被管主机本地，CP 不落库。

type BeFileConfig struct {
	ID          string `json:"id"`
	Mark        string `json:"mark,omitempty"`
	Path        string `json:"path"`
	FileName    string `json:"fileName"`
	StopScript  string `json:"stopScript"`
	StartScript string `json:"startScript"`
	Note        string `json:"note,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
	UpdatedAt   string `json:"updatedAt,omitempty"`
}

// BeFileConfigListIn 是 be.file.config.list 的入参。
type BeFileConfigListIn struct{}

// BeFileConfigListOut 是 be.file.config.list 的结果。
type BeFileConfigListOut struct {
	Items []BeFileConfig `json:"items"`
}

type BeFileConfigPutIn struct {
	ID          string `json:"id,omitempty"`
	Mark        string `json:"mark,omitempty"`
	Path        string `json:"path"`
	FileName    string `json:"fileName"`
	StopScript  string `json:"stopScript"`
	StartScript string `json:"startScript"`
	Note        string `json:"note,omitempty"`
}

// BeFileConfigPutOut 是 be.file.config.put 的结果。
type BeFileConfigPutOut struct {
	Item BeFileConfig `json:"item"`
}

// BeFileConfigDeleteIn 删除一条单文件配置。
type BeFileConfigDeleteIn struct {
	ID string `json:"id"`
}

// BeFileConfigDeleteOut 是 be.file.config.delete 的结果。
type BeFileConfigDeleteOut struct {
	OK bool `json:"ok"`
}

// BeFileSettingsIn 是 be.file.settings.get 的入参。
type BeFileSettingsIn struct{}

// BeFileSettingsOut 是单文件历史备份保留数量。
type BeFileSettingsOut struct {
	Keep int `json:"keep"`
}

// BeFileSettingsSetIn 是 be.file.settings.set 的入参。
type BeFileSettingsSetIn struct {
	Keep int `json:"keep"`
}

// BeFileBackup 是一份历史备份（文件名_yyyymmdd）。
type BeFileBackup struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime string `json:"modTime"`
}

// BeFileCurrent 是当前目标文件状态。
type BeFileCurrent struct {
	Exists  bool   `json:"exists"`
	Size    int64  `json:"size,omitempty"`
	ModTime string `json:"modTime,omitempty"`
}

// BeFileRecord 是一条单文件上线/回退记录。
type BeFileRecord struct {
	Time          string `json:"time"`
	Action        string `json:"action"` // deploy / rollback
	Operator      string `json:"operator,omitempty"`
	FileName      string `json:"fileName,omitempty"`
	Size          int64  `json:"size,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	Backup        string `json:"backup,omitempty"`
	BackupCreated bool   `json:"backupCreated,omitempty"`
	Message       string `json:"message,omitempty"`
}

// BeFileStateIn 查一个单文件目标的当前状态、历史备份与记录。
type BeFileStateIn struct {
	Path     string `json:"path"`
	FileName string `json:"fileName"`
}

// BeFileStateOut 是 be.file.state 的结果。
type BeFileStateOut struct {
	Path         string         `json:"path"`
	FileName     string         `json:"fileName"`
	Target       string         `json:"target"`
	Current      BeFileCurrent  `json:"current"`
	Backups      []BeFileBackup `json:"backups"`
	LatestBackup string         `json:"latestBackup,omitempty"`
	Keep         int            `json:"keep"`
	Records      []BeFileRecord `json:"records"`
}

type BeFileUploadOpenIn struct {
	Session     string `json:"session"`
	Path        string `json:"path"`
	FileName    string `json:"fileName"`
	StopScript  string `json:"stopScript"`
	StartScript string `json:"startScript"`
	Mark        string `json:"mark,omitempty"`
	Size        int64  `json:"size"`
	ConfigID    string `json:"configId,omitempty"`
}

// BeFileUploadOpenOut 是 be.file.upload.open 的结果。
type BeFileUploadOpenOut struct {
	Backup        string `json:"backup,omitempty"`
	BackupCreated bool   `json:"backupCreated,omitempty"`
	OldExists     bool   `json:"oldExists,omitempty"`
}

// BeFileUploadChunkIn 往临时文件写入一段（base64）。
type BeFileUploadChunkIn struct {
	Session  string `json:"session"`
	Path     string `json:"path"`
	FileName string `json:"fileName"`
	Offset   int64  `json:"offset"`
	Data     string `json:"data"`
}

// BeFileUploadChunkOut 是 be.file.upload.chunk 的结果。
type BeFileUploadChunkOut struct {
	Written int64 `json:"written"`
}

// BeFileUploadAbortIn 丢弃上传会话并恢复旧文件/启动进程。
type BeFileUploadAbortIn struct {
	Session  string `json:"session"`
	Path     string `json:"path"`
	FileName string `json:"fileName"`
}

// BeFileUploadAbortOut 是 be.file.upload.abort 的结果。
type BeFileUploadAbortOut struct {
	Restored bool   `json:"restored,omitempty"`
	Message  string `json:"message,omitempty"`
}

type BeFileDeployIn struct {
	Session  string `json:"session"`
	Path     string `json:"path"`
	FileName string `json:"fileName"`
	Mark     string `json:"mark,omitempty"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
	Operator string `json:"operator,omitempty"`
	Note     string `json:"note,omitempty"`
	ConfigID string `json:"configId,omitempty"`
}

// BeFileDeployOut 是 be.file.deploy 的结果。
type BeFileDeployOut struct {
	Target        string         `json:"target"`
	FileName      string         `json:"fileName"`
	Size          int64          `json:"size,omitempty"`
	SHA256        string         `json:"sha256,omitempty"`
	Backup        string         `json:"backup,omitempty"`
	BackupCreated bool           `json:"backupCreated,omitempty"`
	Backups       []BeFileBackup `json:"backups"`
	At            string         `json:"at,omitempty"`
	Message       string         `json:"message,omitempty"`
	Config        BeFileConfig   `json:"config"`
}

// BeFileRollbackIn 用最新一份历史备份回退。
type BeFileRollbackIn struct {
	Path        string `json:"path"`
	FileName    string `json:"fileName"`
	Backup      string `json:"backup"`
	StopScript  string `json:"stopScript"`
	StartScript string `json:"startScript"`
	Operator    string `json:"operator,omitempty"`
}

// BeFileRollbackOut 是 be.file.rollback 的结果。
type BeFileRollbackOut struct {
	Target   string         `json:"target"`
	FileName string         `json:"fileName"`
	Backup   string         `json:"backup"`
	Backups  []BeFileBackup `json:"backups"`
	At       string         `json:"at,omitempty"`
	Message  string         `json:"message,omitempty"`
}
