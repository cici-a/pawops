package proto

// 前端包上线的节点侧操作。
//
// 控制台通过 internal/core/ferelease 下发 fe.* 任务；zip 校验、备份、切换与
// 回退都在节点侧完成。保留数量与目标配置清单保存在被管主机 agent.json 里，
// CP 不落库。

// FeConfigItem 是某台主机上的一个前端上线目标配置。
type FeConfigItem struct {
	ID        string `json:"id"`
	Mark      string `json:"mark,omitempty"`
	Path      string `json:"path"`
	Dir       string `json:"dir"`
	Note      string `json:"note,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// FeConfigListIn 是 fe.config.list 的入参。
type FeConfigListIn struct{}

// FeConfigListOut 是 fe.config.list 的结果。
type FeConfigListOut struct {
	Items []FeConfigItem `json:"items"`
}

type FeConfigPutIn struct {
	ID   string `json:"id,omitempty"`
	Mark string `json:"mark,omitempty"`
	Path string `json:"path"`
	Dir  string `json:"dir"`
	Note string `json:"note,omitempty"`
}

// FeConfigPutOut 是 fe.config.put 的结果。
type FeConfigPutOut struct {
	Item FeConfigItem `json:"item"`
}

// FeConfigDeleteIn 删除一条配置。
type FeConfigDeleteIn struct {
	ID string `json:"id"`
}

// FeConfigDeleteOut 是 fe.config.delete 的结果。
type FeConfigDeleteOut struct {
	OK bool `json:"ok"`
}

// FeSettingsIn 是 fe.settings.get 的入参。
type FeSettingsIn struct{}

// FeSettingsOut 是 fe.settings.get 的结果：前端包历史副本保留数量。
type FeSettingsOut struct {
	Keep int `json:"keep"`
}

// FeSettingsSetIn 是 fe.settings.set 的入参。
type FeSettingsSetIn struct {
	Keep int `json:"keep"`
}

// FeUploadOpenIn 建上传会话并创建临时 zip 文件。
type FeUploadOpenIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
	Dir     string `json:"dir"`
}

// FeUploadOpenOut 是 fe.upload.open 的结果。
type FeUploadOpenOut struct{}

// FeUploadChunkIn 往临时 zip 写入一段（base64）。
type FeUploadChunkIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
	Dir     string `json:"dir"`
	Offset  int64  `json:"offset"`
	Data    string `json:"data"`
}

// FeUploadChunkOut 是 fe.upload.chunk 的结果。
type FeUploadChunkOut struct {
	Written int64 `json:"written"`
}

// FeUploadAbortIn 丢弃上传会话。
type FeUploadAbortIn struct {
	Session string `json:"session"`
	Path    string `json:"path"`
	Dir     string `json:"dir"`
}

// FeUploadAbortOut 是 fe.upload.abort 的结果。
type FeUploadAbortOut struct{}

// FeBackup 是一份历史副本（bak_目录名_yyyymmdd.tar.gz）。
type FeBackup struct {
	Name    string `json:"name"`
	Size    int64  `json:"size"`
	ModTime string `json:"modTime"`
}

// FeCurrent 是当前已上线的版本信息。
type FeCurrent struct {
	Exists    bool   `json:"exists"`
	ZipName   string `json:"zipName,omitempty"`
	ZipSHA256 string `json:"zipSha256,omitempty"`
	At        string `json:"at,omitempty"`
}

// FeRecord 是一条上线/回退记录。
type FeRecord struct {
	Time          string `json:"time"`
	Action        string `json:"action"` // deploy / rollback
	Operator      string `json:"operator,omitempty"`
	ZipName       string `json:"zipName,omitempty"`
	ZipSize       int64  `json:"zipSize,omitempty"`
	ZipSHA256     string `json:"zipSha256,omitempty"`
	Backup        string `json:"backup,omitempty"`
	BackupCreated bool   `json:"backupCreated,omitempty"`
	Message       string `json:"message,omitempty"`
}

// FeStateIn 查一个目标目录的当前状态、历史副本与上线记录。
type FeStateIn struct {
	Path string `json:"path"`
	Dir  string `json:"dir"`
}

// FeStateOut 是 fe.state 的结果。
type FeStateOut struct {
	Path         string     `json:"path"`
	Dir          string     `json:"dir"`
	Target       string     `json:"target"`
	Current      FeCurrent  `json:"current"`
	Backups      []FeBackup `json:"backups"`
	LatestBackup string     `json:"latestBackup,omitempty"`
	Keep         int        `json:"keep"`
	Records      []FeRecord `json:"records"`
}

type FeDeployIn struct {
	Session  string `json:"session"`
	Path     string `json:"path"`
	Dir      string `json:"dir"`
	Mark     string `json:"mark,omitempty"`
	SHA256   string `json:"sha256"`
	ZipName  string `json:"zipName,omitempty"`
	ZipSize  int64  `json:"zipSize,omitempty"`
	Keep     int    `json:"keep,omitempty"`
	Operator string `json:"operator,omitempty"`
}

// FeDeployOut 是 fe.deploy 的结果。
type FeDeployOut struct {
	Target        string     `json:"target"`
	Skipped       bool       `json:"skipped,omitempty"`
	Message       string     `json:"message,omitempty"`
	ZipName       string     `json:"zipName,omitempty"`
	ZipSHA256     string     `json:"zipSha256,omitempty"`
	ZipSize       int64      `json:"zipSize,omitempty"`
	TopDir        string     `json:"topDir,omitempty"`
	Renamed       bool       `json:"renamed,omitempty"`
	Removed       []string   `json:"removed,omitempty"`
	Backup        string     `json:"backup,omitempty"`
	BackupCreated bool       `json:"backupCreated,omitempty"`
	Backups       []FeBackup `json:"backups"`
	At            string     `json:"at,omitempty"`
}

// FeRollbackIn 用最新一份历史副本回退。
type FeRollbackIn struct {
	Path     string `json:"path"`
	Dir      string `json:"dir"`
	Backup   string `json:"backup"`
	Operator string `json:"operator,omitempty"`
}

// FeRollbackOut 是 fe.rollback 的结果。
type FeRollbackOut struct {
	Target  string     `json:"target"`
	Backup  string     `json:"backup"`
	Backups []FeBackup `json:"backups"`
	At      string     `json:"at,omitempty"`
}
