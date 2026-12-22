// Package file 把控制台"上传下载"页的功能暴露成 MCP 工具：上传、下载、
// 历史副本列表、回退、历史副本保留数量读取。
//
// 本模块是单次调用内联字节（base64，≤ 32 KiB，确保 MCP Text 不触发 64 KiB 截断），方便模型看小文件、改小配置，
// 与上传下载页共用 internal/core/filexfer 的编排和同一套节点 handler、同一条
// "一天一次"备份规则。更大的文件不走 MCP，走管理端「上传下载」页（Basic Auth，
// 上限 64 MiB）。
//
// 上传覆盖目标文件、回退覆盖目标文件，都是非查询操作，恒需人工审批。
// 节点侧仍走 guard 的读写白名单二次校验。
package file

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"paw/internal/core/filexfer"
	"paw/internal/module"
	"paw/internal/proto"
)

// Name 同时是工具名前缀；节点上报的能力名也是 file（来自 file.* handler）。
const Name = "file"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"settings", "backups", "download", "upload", "restore"}

// MaxInline 是单次 MCP 调用内联文件内容的上限（原始字节，base64 前的）。
//
// 不是 64 MiB（控制台的上限）：MCP 的入参/出参与审批单的 args 都是 JSON，
// 内联几十 MB 会把上下文与审批记录一起撑爆。超过这个大小的文件走管理端
// 「上传下载」页，不走 MCP。
const MaxInline = 32 << 10

// Node 是节点调用接口，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

var node Node

// Configure 注入节点通道。WireRuntime 阶段调用（那时 tasks 才建好）。
func Configure(n Node) { node = n }

var errNoNode = errors.New("file 模块未配置节点通道：cmd 启动时忘了调用 file.Configure")

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "file.settings.get",
		SubPerm:     "settings",
		Description: "查看一台主机的历史副本保留数量（上传下载页的 keep，来源是该主机 agent.json 的 fileBackupKeep，默认 5）。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkCapability,
	}, settingsGet)

	module.AddTool(m, module.Tool{
		Name:        "file.backups",
		SubPerm:     "backups",
		Description: "列出目标文件在一台主机上的所有历史副本（bak_文件名_yyyymmdd，新的在前）：副本名、路径、大小、修改时间。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    chain(checkCapability, writePath),
	}, backups)

	module.AddTool(m, module.Tool{
		Name:        "file.download",
		SubPerm:     "download",
		Description: "下载一台主机上的一个文件，返回 base64 内容（单次内联上限 32 KiB；更大的文件请用控制台「上传下载」页）。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    chain(checkCapability, readPath),
	}, download)

	module.AddTool(m, module.Tool{
		Name:        "file.upload",
		SubPerm:     "upload",
		Description: "上传一个文件到一台主机上的指定路径（内容 base64，单次内联上限 32 KiB；更大的文件请用控制台「上传下载」页）。与上传下载页同一套规则：目标已有相同内容时幂等跳过不传；覆盖前按一天一次留副本 bak_文件名_yyyymmdd，并按主机的保留数量裁剪。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, writePath, checkUploadContent),
	}, upload)

	module.AddTool(m, module.Tool{
		Name:        "file.restore",
		SubPerm:     "restore",
		Description: "用历史副本回退一台主机上的目标文件（backup 传 file.backups 里的副本名，不能带目录）。回退前同样按当天规则留副本并按保留数量裁剪。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, writePath),
	}, restore)

	module.Register(m)
}

// ── 入参出参 ──────────────────────────────

type SettingsGetIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
}

type SettingsGetOut struct {
	MachineID string `json:"machineId"`
	Keep      int    `json:"keep"`
}

type BackupsIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标主机上的完整路径（含文件名），必须在 writeRoots 内"`
}

type BackupsOut struct {
	MachineID string             `json:"machineId"`
	Path      string             `json:"path"`
	Backups   []proto.FileBackup `json:"backups"`
}

type DownloadIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标主机上的完整路径（含文件名），必须在 paths.read 内"`
}

type DownloadOut struct {
	MachineID string `json:"machineId"`
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Encoding  string `json:"encoding"`
	Content   string `json:"content" jsonschema:"文件内容，base64 编码"`
}

type UploadIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标主机上的完整路径（含文件名），必须在 writeRoots 内"`
	Content   string `json:"content" jsonschema:"要写入的文件内容，base64 编码；原始字节上限 32 KiB"`
}

type UploadOut struct {
	MachineID string             `json:"machineId"`
	Path      string             `json:"path"`
	Size      int64              `json:"size"`
	SHA256    string             `json:"sha256"`
	Skipped   bool               `json:"skipped"`
	Message   string             `json:"message,omitempty"`
	Replaced  bool               `json:"replaced"`
	Backup    string             `json:"backup,omitempty"`
	Backups   []proto.FileBackup `json:"backups"`
}

type RestoreIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标主机上的完整路径（含文件名），必须在 writeRoots 内"`
	Backup    string `json:"backup" jsonschema:"历史副本名，来自 file.backups（如 bak_app.conf_20261216），不能带目录"`
}

type RestoreOut struct {
	MachineID     string             `json:"machineId"`
	Path          string             `json:"path"`
	Backup        string             `json:"backup"`
	Size          int64              `json:"size"`
	SHA256        string             `json:"sha256"`
	BackupCreated string             `json:"backupCreated,omitempty"`
	Backups       []proto.FileBackup `json:"backups"`
}

// ── Precheck ─────────────────────────────

// checkCapability 检查目标机是否上报了 file 能力（有 file.* handler 才有）。
func checkCapability(ctx context.Context, c *module.Call, in any) error {
	for _, cap := range c.Capabilities {
		if cap == Name {
			return nil
		}
	}
	return module.Deny(module.DenyCapability,
		"目标机没有上报 file 能力，先看 machine.describe 的 capabilities",
		"节点能力清单里没有 file")
}

// chain 把多个 Precheck 串起来，先跑前面的。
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

// readPath 校验路径格式并过 paths.read 白名单（只有下载读文件内容）。
func readPath(ctx context.Context, c *module.Call, in any) error {
	var p string
	switch v := in.(type) {
	case DownloadIn:
		p = v.Path
	default:
		return module.Deny(module.DenyWhitelist, "无法从入参提取路径", "未知入参类型")
	}
	if err := filexfer.CheckPath(p); err != nil {
		return err
	}
	return c.Whitelist.AllowRead(p)
}

// writePath 校验路径格式并过 writeRoots 白名单。
//
// 历史副本列表与回退都按 writeRoots 判：节点侧 file.backups / file.restore
// 走的是写白名单（副本与目标同目录），两边必须一致。
func writePath(ctx context.Context, c *module.Call, in any) error {
	var p string
	switch v := in.(type) {
	case UploadIn:
		p = v.Path
	case RestoreIn:
		p = v.Path
	case BackupsIn:
		p = v.Path
	default:
		return module.Deny(module.DenyWhitelist, "无法从入参提取路径", "未知入参类型")
	}
	if err := filexfer.CheckPath(p); err != nil {
		return err
	}
	return c.Whitelist.AllowWrite(p)
}

// checkUploadContent 在审批前校验内联大小与 base64，避免超大入参进入审批表。
func checkUploadContent(ctx context.Context, c *module.Call, in any) error {
	v, ok := in.(UploadIn)
	if !ok {
		return nil
	}
	if len(v.Content) > base64.StdEncoding.EncodedLen(MaxInline) {
		return fmt.Errorf("文件超过 MCP 内联上限 %d 字节（更大的文件请用控制台「上传下载」页）", MaxInline)
	}
	if _, err := base64.StdEncoding.DecodeString(v.Content); err != nil {
		return errors.New("content 不是合法的 base64")
	}
	return nil
}

// ── 实现 ──────────────────────────────────

func settingsGet(ctx context.Context, c *module.Call, in SettingsGetIn) (SettingsGetOut, error) {
	if node == nil {
		return SettingsGetOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return SettingsGetOut{}, errors.New("machineId 不能为空")
	}
	keep, err := filexfer.Keep(ctx, node, id)
	if err != nil {
		return SettingsGetOut{}, err
	}
	return SettingsGetOut{MachineID: id, Keep: keep}, nil
}

func backups(ctx context.Context, c *module.Call, in BackupsIn) (BackupsOut, error) {
	if node == nil {
		return BackupsOut{}, errNoNode
	}
	id, p, err := checkArgs(in.MachineID, in.Path)
	if err != nil {
		return BackupsOut{}, err
	}
	out, err := filexfer.Backups(ctx, node, id, p)
	if err != nil {
		return BackupsOut{}, err
	}
	return BackupsOut{MachineID: id, Path: p, Backups: out.Backups}, nil
}

func download(ctx context.Context, c *module.Call, in DownloadIn) (DownloadOut, error) {
	if node == nil {
		return DownloadOut{}, errNoNode
	}
	id, p, err := checkArgs(in.MachineID, in.Path)
	if err != nil {
		return DownloadOut{}, err
	}
	st, data, err := filexfer.Download(ctx, node, id, p, MaxInline)
	if err != nil {
		if errors.Is(err, filexfer.ErrTooLarge) {
			return DownloadOut{}, fmt.Errorf("文件超过 MCP 内联上限 %d 字节（更大的文件请用控制台「上传下载」页）", MaxInline)
		}
		return DownloadOut{}, err
	}
	sum := st.SHA256
	if sum == "" {
		sum = filexfer.SHA256Hex(data)
	}
	return DownloadOut{
		MachineID: id,
		Path:      p,
		Size:      int64(len(data)),
		SHA256:    sum,
		Encoding:  "base64",
		Content:   base64.StdEncoding.EncodeToString(data),
	}, nil
}

func upload(ctx context.Context, c *module.Call, in UploadIn) (UploadOut, error) {
	if node == nil {
		return UploadOut{}, errNoNode
	}
	id, p, err := checkArgs(in.MachineID, in.Path)
	if err != nil {
		return UploadOut{}, err
	}
	if len(in.Content) > base64.StdEncoding.EncodedLen(MaxInline) {
		return UploadOut{}, fmt.Errorf("文件超过 MCP 内联上限 %d 字节（更大的文件请用控制台「上传下载」页）", MaxInline)
	}
	data, err := base64.StdEncoding.DecodeString(in.Content)
	if err != nil {
		return UploadOut{}, errors.New("content 不是合法的 base64")
	}
	if len(data) > MaxInline {
		return UploadOut{}, fmt.Errorf("文件超过 MCP 内联上限 %d 字节（更大的文件请用控制台「上传下载」页）", MaxInline)
	}
	keep, err := filexfer.Keep(ctx, node, id)
	if err != nil {
		return UploadOut{}, err
	}
	out, err := filexfer.Upload(ctx, node, id, p, bytes.NewReader(data), int64(len(data)),
		filexfer.SHA256Hex(data), keep)
	if err != nil {
		return UploadOut{}, err
	}
	return UploadOut{
		MachineID: id,
		Path:      out.Path,
		Size:      out.Size,
		SHA256:    out.SHA256,
		Skipped:   out.Skipped,
		Message:   out.Message,
		Replaced:  out.Replaced,
		Backup:    out.Backup,
		Backups:   out.Backups,
	}, nil
}

func restore(ctx context.Context, c *module.Call, in RestoreIn) (RestoreOut, error) {
	if node == nil {
		return RestoreOut{}, errNoNode
	}
	id, p, err := checkArgs(in.MachineID, in.Path)
	if err != nil {
		return RestoreOut{}, err
	}
	if err := filexfer.CheckBackupName(in.Backup); err != nil {
		return RestoreOut{}, err
	}
	keep, err := filexfer.Keep(ctx, node, id)
	if err != nil {
		return RestoreOut{}, err
	}
	out, err := filexfer.Restore(ctx, node, id, p, in.Backup, keep)
	if err != nil {
		return RestoreOut{}, err
	}
	return RestoreOut{
		MachineID:     id,
		Path:          out.Path,
		Backup:        out.Backup,
		Size:          out.Size,
		SHA256:        out.SHA256,
		BackupCreated: out.BackupCreated,
		Backups:       out.Backups,
	}, nil
}

// checkArgs 校验 machineId 与路径格式。
func checkArgs(machineID, filePath string) (string, string, error) {
	id := strings.TrimSpace(machineID)
	if id == "" {
		return "", "", errors.New("machineId 不能为空")
	}
	p := strings.TrimSpace(filePath)
	if err := filexfer.CheckPath(p); err != nil {
		return "", "", err
	}
	return id, p, nil
}
