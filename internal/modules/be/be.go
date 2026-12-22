// Package be 把控制台"后端上线"页的 6 个能力暴露成 MCP 工具：
// 目录配置清单查询、单文件配置清单查询（只读），目录上线/回退、单文件上线/回退
// （非查询，恒需人工审批）。
//
// 上线与回退的目标必须已经存在于对应配置清单（agent.json 的 beDirConfigs /
// beFileConfigs）；配置清单的增删改与保留数量设置只在控制台，不暴露。
// 单文件上线/回退使用的停进程脚本、启动进程脚本直接取自配置清单，MCP 入参
// 不能自定义脚本。
package be

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"paw/internal/core/berelelease"
	"paw/internal/core/fearchive"
	"paw/internal/module"
	"paw/internal/proto"
)

// Name 同时是工具名前缀与节点上报的能力名（来自 be.* handler）。
const Name = "be"

// SubPerms 是本模块的子权限，每个工具一个。
var SubPerms = []string{
	"file_config_list", "dir_config_list",
	"file_upload", "file_rollback",
	"dir_upload", "dir_rollback",
}

// MaxInline 是 MCP 内联文件/zip 内容上限（base64 前的原始字节）。
const MaxInline = 1 << 20

// Node 是节点调用接口，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

var node Node

// Configure 注入节点通道。WireRuntime 阶段调用。
func Configure(n Node) { node = n }

var errNoNode = errors.New("be 模块未配置节点通道：cmd 启动时忘了调用 be.Configure")

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "be.file.config.list",
		SubPerm:     "file_config_list",
		Description: "查询一台主机的单文件上线目标配置清单（保存在该主机 agent.json 的 beFileConfigs）：配置 id、目标路径、文件名、停进程脚本、启动进程脚本、备注、更新时间。只读，免审批。单文件上线与回退的目标必须来自这份清单。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkCapability,
	}, fileConfigList)

	module.AddTool(m, module.Tool{
		Name:        "be.dir.config.list",
		SubPerm:     "dir_config_list",
		Description: "查询一台主机的后端目录上线目标配置清单（保存在该主机 agent.json 的 beDirConfigs）：配置 id、目标父目录、目录名、备注、更新时间。只读，免审批。目录上线与回退的目标必须来自这份清单。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkCapability,
	}, dirConfigList)

	module.AddTool(m, module.Tool{
		Name:        "be.file.upload",
		SubPerm:     "file_upload",
		Description: "单文件上线：把文件内容（base64，原始字节上限 1 MiB）上传到一台主机并替换配置清单里已存在的单文件目标。目标路径 + 文件名必须在 beFileConfigs 配置清单里，停进程脚本与启动进程脚本取自配置清单。流程：停进程脚本 → 创建/校验历史备份（文件名_yyyymmdd，一天一次，保留 5）→ 大小波动 ≤30% 且强校验备份 → 替换目标 → 启动进程脚本；失败自动恢复旧文件并启动旧进程。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, checkFileUpload),
	}, fileUpload)

	module.AddTool(m, module.Tool{
		Name:        "be.file.rollback",
		SubPerm:     "file_rollback",
		Description: "单文件回退：把配置清单里已存在的单文件目标回退到上一个版本。目标路径 + 文件名必须在 beFileConfigs 配置清单里；只能回退最新一份历史备份（backup 可省略，省略时自动用最新备份，传了也必须是最新一份）；备份不存在返回告警并中断。流程：停进程脚本 → mv 文件名 文件名_bak → mv 备份 文件名 → 启动进程脚本；失败回滚到回退前版本。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, checkFileRollback),
	}, fileRollback)

	module.AddTool(m, module.Tool{
		Name:        "be.dir.upload",
		SubPerm:     "dir_upload",
		Description: "后端目录上线：把 zip 包（base64，原始字节上限 1 MiB）上传到一台主机并上线配置清单里已存在的目录目标。目标父目录 + 目录名必须在 beDirConfigs 配置清单里。复用前端上线规则：zip 校验、一天一次 tar.gz 备份、_bak/_rbak、保留 5 份、只能回退最新副本；上传入口先强校验备份，部署/失败/取消清理上传 zip 暂存。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, checkDirUpload),
	}, dirUpload)

	module.AddTool(m, module.Tool{
		Name:        "be.dir.rollback",
		SubPerm:     "dir_rollback",
		Description: "后端目录回退：把配置清单里已存在的目录目标回退到上一个版本。目标父目录 + 目录名必须在 beDirConfigs 配置清单里；只允许回退最新一份历史副本（backup 可省略，省略时自动用最新副本，传了也必须是最新一份）。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, checkDirRollback),
	}, dirRollback)

	module.Register(m)
}

// ── 入参出参 ──────────────────────────────

type MachineIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
}

type FileConfigListOut struct {
	MachineID string               `json:"machineId"`
	Items     []proto.BeFileConfig `json:"items"`
}

type DirConfigListOut struct {
	MachineID string               `json:"machineId"`
	Items     []proto.FeConfigItem `json:"items"`
}

type FileUploadIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标路径，必须已在该主机的单文件配置清单 beFileConfigs 中"`
	FileName  string `json:"fileName" jsonschema:"文件名，必须已在该主机的单文件配置清单 beFileConfigs 中"`
	Content   string `json:"content" jsonschema:"单文件内容，base64 编码；原始字节上限 1 MiB"`
}

type FileUploadOut struct {
	MachineID     string               `json:"machineId"`
	Target        string               `json:"target"`
	FileName      string               `json:"fileName"`
	Size          int64                `json:"size,omitempty"`
	SHA256        string               `json:"sha256,omitempty"`
	Backup        string               `json:"backup,omitempty"`
	BackupCreated bool                 `json:"backupCreated,omitempty"`
	Backups       []proto.BeFileBackup `json:"backups"`
	At            string               `json:"at,omitempty"`
	Message       string               `json:"message,omitempty"`
	Config        proto.BeFileConfig   `json:"config"`
}

type FileRollbackIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标路径，必须已在该主机的单文件配置清单 beFileConfigs 中"`
	FileName  string `json:"fileName" jsonschema:"文件名，必须已在该主机的单文件配置清单 beFileConfigs 中"`
	Backup    string `json:"backup,omitempty" jsonschema:"历史备份名（可选）；省略时自动用最新一份，传了也必须是最新一份"`
}

type FileRollbackOut struct {
	MachineID string               `json:"machineId"`
	Target    string               `json:"target"`
	FileName  string               `json:"fileName"`
	Backup    string               `json:"backup"`
	Backups   []proto.BeFileBackup `json:"backups"`
	At        string               `json:"at,omitempty"`
	Message   string               `json:"message,omitempty"`
}

type DirUploadIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标父目录，必须已在该主机的后端目录配置清单 beDirConfigs 中"`
	Dir       string `json:"dir" jsonschema:"目录名，必须已在该主机的后端目录配置清单 beDirConfigs 中"`
	ZipName   string `json:"zipName,omitempty" jsonschema:"zip 展示文件名（可选，默认 backend.zip）"`
	Content   string `json:"content" jsonschema:"zip 内容，base64 编码；原始字节上限 1 MiB"`
}

type DirUploadOut struct {
	MachineID     string           `json:"machineId"`
	Target        string           `json:"target"`
	Skipped       bool             `json:"skipped"`
	Message       string           `json:"message,omitempty"`
	ZipName       string           `json:"zipName,omitempty"`
	ZipSHA256     string           `json:"zipSha256,omitempty"`
	ZipSize       int64            `json:"zipSize,omitempty"`
	TopDir        string           `json:"topDir,omitempty"`
	Renamed       bool             `json:"renamed,omitempty"`
	Removed       []string         `json:"removed,omitempty"`
	Backup        string           `json:"backup,omitempty"`
	BackupCreated bool             `json:"backupCreated,omitempty"`
	Backups       []proto.FeBackup `json:"backups"`
	At            string           `json:"at,omitempty"`
}

type DirRollbackIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标父目录，必须已在该主机的后端目录配置清单 beDirConfigs 中"`
	Dir       string `json:"dir" jsonschema:"目录名，必须已在该主机的后端目录配置清单 beDirConfigs 中"`
	Backup    string `json:"backup,omitempty" jsonschema:"历史副本名（可选）；省略时自动用最新一份，传了也必须是最新一份"`
}

type DirRollbackOut struct {
	MachineID string           `json:"machineId"`
	Target    string           `json:"target"`
	Backup    string           `json:"backup"`
	Backups   []proto.FeBackup `json:"backups"`
	At        string           `json:"at,omitempty"`
}

// ── Precheck ─────────────────────────────

func checkCapability(ctx context.Context, c *module.Call, in any) error {
	for _, cap := range c.Capabilities {
		if cap == Name {
			return nil
		}
	}
	return module.Deny(module.DenyCapability,
		"目标机没有上报 be 能力，先看 machine.describe 的 capabilities",
		"节点能力清单里没有 be")
}

func chain(fs ...func(context.Context, *module.Call, any) error) func(context.Context, *module.Call, any) error {
	return func(ctx context.Context, c *module.Call, in any) error {
		for _, f := range fs {
			if f == nil {
				continue
			}
			if err := f(ctx, c, in); err != nil {
				return err
			}
		}
		return nil
	}
}

func checkDirTarget(ctx context.Context, c *module.Call, parent, dir string) (string, string, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return "", "", err
	}
	if err := c.Whitelist.AllowWrite(filepath.ToSlash(clean)); err != nil {
		return "", "", err
	}
	target := filepath.Join(clean, name)
	if err := c.Whitelist.AllowWrite(filepath.ToSlash(target)); err != nil {
		return "", "", err
	}
	return clean, name, nil
}

func checkFileTarget(ctx context.Context, c *module.Call, path, fileName string) (string, error) {
	if strings.TrimSpace(path) == "" || !(filepath.IsAbs(path) || strings.HasPrefix(path, "/")) {
		return "", errors.New("path 必须是绝对路径")
	}
	if fileName == "" || fileName == "." || fileName == ".." || strings.ContainsAny(fileName, `/\`) {
		return "", errors.New("fileName 只能是单个文件名，不能带目录")
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	if err := c.Whitelist.AllowWrite(clean); err != nil {
		return "", err
	}
	target := filepath.ToSlash(filepath.Join(filepath.FromSlash(clean), fileName))
	if err := c.Whitelist.AllowWrite(target); err != nil {
		return "", err
	}
	return clean, nil
}

func findFileConfig(ctx context.Context, machineID, path, fileName string) (proto.BeFileConfig, error) {
	if node == nil {
		return proto.BeFileConfig{}, errNoNode
	}
	out, err := berelease.FileConfigList(ctx, node, machineID)
	if err != nil {
		return proto.BeFileConfig{}, err
	}
	clean := filepath.ToSlash(filepath.Clean(path))
	for _, it := range out.Items {
		if filepath.ToSlash(it.Path) == clean && it.FileName == fileName {
			return it, nil
		}
	}
	return proto.BeFileConfig{}, errors.New("目标 " + clean + "/" + fileName + " 不在该主机的单文件配置清单里；请先在控制台「后端上线」页的单文件配置清单中配置")
}

func checkDirConfigured(ctx context.Context, machineID, parent, dir string) error {
	if node == nil {
		return errNoNode
	}
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return err
	}
	want := filepath.ToSlash(clean)
	out, err := berelease.DirConfigList(ctx, node, machineID)
	if err != nil {
		return err
	}
	for _, it := range out.Items {
		if filepath.ToSlash(it.Path) == want && it.Dir == name {
			return nil
		}
	}
	return errors.New("目标 " + want + "/" + name + " 不在该主机的后端目录配置清单里；请先在控制台「后端上线」页的目录配置清单中配置")
}

func checkFileConfigured(ctx context.Context, machineID, path, fileName string) error {
	_, err := findFileConfig(ctx, machineID, path, fileName)
	return err
}

func checkDirUpload(ctx context.Context, c *module.Call, in any) error {
	v, ok := in.(DirUploadIn)
	if !ok {
		return nil
	}
	id := strings.TrimSpace(v.MachineID)
	if id == "" {
		return errors.New("machineId 不能为空")
	}
	if _, _, err := checkDirTarget(ctx, c, v.Path, v.Dir); err != nil {
		return err
	}
	if err := checkDirConfigured(ctx, id, v.Path, v.Dir); err != nil {
		return err
	}
	if _, err := decodeInline(v.Content, "zip"); err != nil {
		return err
	}
	return nil
}

func checkDirRollback(ctx context.Context, c *module.Call, in any) error {
	v, ok := in.(DirRollbackIn)
	if !ok {
		return nil
	}
	id := strings.TrimSpace(v.MachineID)
	if id == "" {
		return errors.New("machineId 不能为空")
	}
	if _, _, err := checkDirTarget(ctx, c, v.Path, v.Dir); err != nil {
		return err
	}
	if err := checkDirConfigured(ctx, id, v.Path, v.Dir); err != nil {
		return err
	}
	if strings.TrimSpace(v.Backup) != "" {
		if err := checkBackupName(v.Backup); err != nil {
			return err
		}
	}
	return nil
}

func checkFileUpload(ctx context.Context, c *module.Call, in any) error {
	v, ok := in.(FileUploadIn)
	if !ok {
		return nil
	}
	id := strings.TrimSpace(v.MachineID)
	if id == "" {
		return errors.New("machineId 不能为空")
	}
	clean, err := checkFileTarget(ctx, c, v.Path, v.FileName)
	if err != nil {
		return err
	}
	if err := checkFileConfigured(ctx, id, clean, v.FileName); err != nil {
		return err
	}
	if _, err := decodeInline(v.Content, "文件"); err != nil {
		return err
	}
	return nil
}

func checkFileRollback(ctx context.Context, c *module.Call, in any) error {
	v, ok := in.(FileRollbackIn)
	if !ok {
		return nil
	}
	id := strings.TrimSpace(v.MachineID)
	if id == "" {
		return errors.New("machineId 不能为空")
	}
	clean, err := checkFileTarget(ctx, c, v.Path, v.FileName)
	if err != nil {
		return err
	}
	if err := checkFileConfigured(ctx, id, clean, v.FileName); err != nil {
		return err
	}
	if strings.TrimSpace(v.Backup) != "" {
		if err := checkBackupName(v.Backup); err != nil {
			return err
		}
	}
	return nil
}

func checkBackupName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("backup 不能为空")
	}
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return errors.New("backup 只能是备份文件名，不能带目录")
	}
	return nil
}

func decodeInline(content, label string) ([]byte, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, errors.New("content 不能为空")
	}
	if base64.StdEncoding.DecodedLen(len(content)) > MaxInline+2 {
		return nil, errors.New(label + "超过 MCP 内联上限 1 MiB，请用控制台「后端上线」页上传")
	}
	data, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		return nil, errors.New("content 不是合法的 base64")
	}
	if len(data) == 0 {
		return nil, errors.New(label + "内容为空")
	}
	if len(data) > MaxInline {
		return nil, errors.New(label + "超过 MCP 内联上限 1 MiB，请用控制台「后端上线」页上传")
	}
	return data, nil
}

// ── 实现 ──────────────────────────────────

func fileConfigList(ctx context.Context, c *module.Call, in MachineIn) (FileConfigListOut, error) {
	if node == nil {
		return FileConfigListOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return FileConfigListOut{}, errors.New("machineId 不能为空")
	}
	out, err := berelease.FileConfigList(ctx, node, id)
	if err != nil {
		return FileConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.BeFileConfig{}
	}
	return FileConfigListOut{MachineID: id, Items: out.Items}, nil
}

func dirConfigList(ctx context.Context, c *module.Call, in MachineIn) (DirConfigListOut, error) {
	if node == nil {
		return DirConfigListOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return DirConfigListOut{}, errors.New("machineId 不能为空")
	}
	out, err := berelease.DirConfigList(ctx, node, id)
	if err != nil {
		return DirConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.FeConfigItem{}
	}
	return DirConfigListOut{MachineID: id, Items: out.Items}, nil
}

func fileUpload(ctx context.Context, c *module.Call, in FileUploadIn) (FileUploadOut, error) {
	if node == nil {
		return FileUploadOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return FileUploadOut{}, errors.New("machineId 不能为空")
	}
	cfg, err := findFileConfig(ctx, id, in.Path, in.FileName)
	if err != nil {
		return FileUploadOut{}, err
	}
	data, err := decodeInline(in.Content, "文件")
	if err != nil {
		return FileUploadOut{}, err
	}
	tmp, err := os.CreateTemp("", "paw-be-mcp-file-*")
	if err != nil {
		return FileUploadOut{}, errors.New("创建临时文件失败")
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return FileUploadOut{}, errors.New("写临时文件失败")
	}
	if err := tmp.Close(); err != nil {
		return FileUploadOut{}, errors.New("关闭临时文件失败")
	}
	sum := sha256.Sum256(data)
	out, err := berelease.FileUpload(ctx, node, id, proto.BeFileUploadOpenIn{
		Path: cfg.Path, FileName: cfg.FileName,
		StopScript: cfg.StopScript, StartScript: cfg.StartScript, Mark: cfg.Mark, ConfigID: cfg.ID,
	}, tmpName, int64(len(data)), hex.EncodeToString(sum[:]), operator(c), cfg.Note)
	if err != nil {
		return FileUploadOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.BeFileBackup{}
	}
	return FileUploadOut{
		MachineID: id, Target: out.Target, FileName: out.FileName, Size: out.Size,
		SHA256: out.SHA256, Backup: out.Backup, BackupCreated: out.BackupCreated,
		Backups: out.Backups, At: out.At, Message: out.Message, Config: out.Config,
	}, nil
}

func fileRollback(ctx context.Context, c *module.Call, in FileRollbackIn) (FileRollbackOut, error) {
	if node == nil {
		return FileRollbackOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return FileRollbackOut{}, errors.New("machineId 不能为空")
	}
	cfg, err := findFileConfig(ctx, id, in.Path, in.FileName)
	if err != nil {
		return FileRollbackOut{}, err
	}
	backup := strings.TrimSpace(in.Backup)
	if backup != "" {
		if err := checkBackupName(backup); err != nil {
			return FileRollbackOut{}, err
		}
	} else {
		st, err := berelease.FileState(ctx, node, id, cfg.Path, cfg.FileName)
		if err != nil {
			return FileRollbackOut{}, err
		}
		if st.LatestBackup == "" {
			return FileRollbackOut{}, errors.New("告警：没有可回退的历史备份，已中断回退")
		}
		backup = st.LatestBackup
	}
	out, err := berelease.FileRollback(ctx, node, id, proto.BeFileRollbackIn{
		Path: cfg.Path, FileName: cfg.FileName, Backup: backup,
		StopScript: cfg.StopScript, StartScript: cfg.StartScript, Operator: operator(c),
	})
	if err != nil {
		return FileRollbackOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.BeFileBackup{}
	}
	return FileRollbackOut{
		MachineID: id, Target: out.Target, FileName: out.FileName, Backup: out.Backup,
		Backups: out.Backups, At: out.At, Message: out.Message,
	}, nil
}

func dirUpload(ctx context.Context, c *module.Call, in DirUploadIn) (DirUploadOut, error) {
	if node == nil {
		return DirUploadOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return DirUploadOut{}, errors.New("machineId 不能为空")
	}
	data, err := decodeInline(in.Content, "zip")
	if err != nil {
		return DirUploadOut{}, err
	}
	zipName := strings.TrimSpace(in.ZipName)
	if zipName == "" {
		zipName = "backend.zip"
	}
	if strings.ContainsAny(zipName, `/\`) {
		return DirUploadOut{}, errors.New("zipName 只能是文件名，不能带目录")
	}
	tmp, err := os.CreateTemp("", "paw-be-mcp-*.zip")
	if err != nil {
		return DirUploadOut{}, errors.New("创建 zip 临时文件失败")
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return DirUploadOut{}, errors.New("写 zip 临时文件失败")
	}
	if err := tmp.Close(); err != nil {
		return DirUploadOut{}, errors.New("关闭 zip 临时文件失败")
	}
	if _, err := fearchive.InspectZip(tmpName, in.Dir); err != nil {
		return DirUploadOut{}, err
	}
	sum := sha256.Sum256(data)
	out, err := berelease.DirUpload(ctx, node, id, in.Path, in.Dir, tmpName, zipName, int64(len(data)), hex.EncodeToString(sum[:]), operator(c), "")
	if err != nil {
		return DirUploadOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FeBackup{}
	}
	return DirUploadOut{
		MachineID: id, Target: out.Target, Skipped: out.Skipped, Message: out.Message,
		ZipName: out.ZipName, ZipSHA256: out.ZipSHA256, ZipSize: out.ZipSize,
		TopDir: out.TopDir, Renamed: out.Renamed, Removed: out.Removed,
		Backup: out.Backup, BackupCreated: out.BackupCreated, Backups: out.Backups, At: out.At,
	}, nil
}

func dirRollback(ctx context.Context, c *module.Call, in DirRollbackIn) (DirRollbackOut, error) {
	if node == nil {
		return DirRollbackOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return DirRollbackOut{}, errors.New("machineId 不能为空")
	}
	backup := strings.TrimSpace(in.Backup)
	if backup != "" {
		if err := checkBackupName(backup); err != nil {
			return DirRollbackOut{}, err
		}
	} else {
		st, err := berelease.DirState(ctx, node, id, in.Path, in.Dir)
		if err != nil {
			return DirRollbackOut{}, err
		}
		if st.LatestBackup == "" {
			return DirRollbackOut{}, errors.New("没有可回退的历史副本")
		}
		backup = st.LatestBackup
	}
	out, err := berelease.DirRollback(ctx, node, id, in.Path, in.Dir, backup, operator(c))
	if err != nil {
		return DirRollbackOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FeBackup{}
	}
	return DirRollbackOut{MachineID: id, Target: out.Target, Backup: out.Backup, Backups: out.Backups, At: out.At}, nil
}

func operator(c *module.Call) string {
	if c == nil {
		return ""
	}
	return c.ActorUserID
}
