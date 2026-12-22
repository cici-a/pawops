// Package fe 把控制台"前端上线"页的目标配置清单查询、升级（上传并上线）与
// 回退暴露成 MCP 工具；配置清单的增删改、当前状态/历史副本/上线记录查询只在
// 控制台，不暴露。
//
// 前提：目标父目录 + 前端包目录名必须已经在该主机的"目标配置清单"（agent.json
// 的 feConfigs）里，Precheck 会先读配置清单校验，不在清单里直接拒绝。
//
// 本模块是单次调用内联 zip 字节（base64，≤ 1 MiB），方便模型上线小体积前端包；
// 与前端上线页共用 internal/core/ferelease 的编排和同一套节点 handler、同一套
// 目标配置清单与历史副本规则。更大的包不走 MCP，走管理端「前端上线」页
// （Basic Auth，上限 256 MiB）。
//
// 上线、回退都是非查询操作，恒需人工审批。节点侧仍走 guard 的写白名单二次校验。
package fe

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

	"paw/internal/core/fearchive"
	"paw/internal/core/ferelease"
	"paw/internal/module"
	"paw/internal/proto"
)

// Name 同时是工具名前缀与节点上报的能力名（来自 fe.* handler）。
const Name = "fe"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"config_list", "upload", "rollback"}

// MaxZipInline 是单次 MCP 调用内联 zip 内容的上限（原始字节，base64 前的）。
//
// 不是 256 MiB（控制台的上限）：MCP 入参、审批单 args 都是 JSON，内联几百 MB
// 会把上下文与审批记录一起撑爆。超过这个大小的 zip 走管理端「前端上线」页。
const MaxZipInline = 1 << 20

// Node 是节点调用接口，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

var node Node

// Configure 注入节点通道。WireRuntime 阶段调用（那时 tasks 才建好）。
func Configure(n Node) { node = n }

var errNoNode = errors.New("fe 模块未配置节点通道：cmd 启动时忘了调用 fe.Configure")

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "fe.config.list",
		SubPerm:     "config_list",
		Description: "查询一台主机的目标配置清单（保存在该主机 agent.json 的 feConfigs）：配置 id、目标父目录、前端包目录名、备注、更新时间。只读，免审批。升级与回退的目标必须来自这份清单。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
		Precheck:    checkCapability,
	}, configList)

	module.AddTool(m, module.Tool{
		Name:        "fe.upload",
		SubPerm:     "upload",
		Description: "升级（上传并上线）一台主机上的前端包。目标父目录 + 前端包目录名必须已在该主机的目标配置清单里（不在清单里会被拒绝）。zip 内容 base64，单次内联上限 1 MiB；更大的包请用控制台「前端上线」页。zip 必须包含前端包目录、根目录不能散落文件，多余顶级目录与垃圾项会被剥离；与当前版本 zip sha256 相同时幂等跳过；覆盖前按一天一次备份为 bak_目录名_yyyymmdd.tar.gz 并保留 _bak 目录。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, checkUpload),
	}, upload)

	module.AddTool(m, module.Tool{
		Name:        "fe.rollback",
		SubPerm:     "rollback",
		Description: "回退一台主机上的前端包到上一个版本。目标父目录 + 前端包目录名必须已在该主机的目标配置清单里（不在清单里会被拒绝）。只允许回退到最新一份历史副本（backup 可省略，省略时自动使用最新副本；传了也必须是最新一份）；回退前把当前目录移到 .paw-fe/backups/目录名_rbak。**需人工审批**。",
		ReadOnly:    false,
		Destructive: true,
		Approval:    module.ApprovalAlways,
		Precheck:    chain(checkCapability, checkRollback),
	}, rollback)

	module.Register(m)
}

// ── 入参出参 ──────────────────────────────

type ConfigListIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
}

type ConfigListOut struct {
	MachineID string               `json:"machineId"`
	Items     []proto.FeConfigItem `json:"items"`
}

type UploadIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标父目录，如 /opt/web，必须在 writeRoots 内"`
	Dir       string `json:"dir" jsonschema:"前端包目录名，如 dist"`
	ZipName   string `json:"zipName,omitempty" jsonschema:"zip 展示文件名（可选，默认 frontend.zip）"`
	Content   string `json:"content" jsonschema:"前端 zip 包内容，base64 编码；原始字节上限 1 MiB"`
}

type UploadOut struct {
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

type RollbackIn struct {
	MachineID string `json:"machineId" jsonschema:"目标机器的 machineId，先用 machine.list 查"`
	Path      string `json:"path" jsonschema:"目标父目录，如 /opt/web，必须在 writeRoots 内"`
	Dir       string `json:"dir" jsonschema:"前端包目录名，如 dist"`
	Backup    string `json:"backup,omitempty" jsonschema:"历史副本名（可选）；省略时自动用最新一份，传了也必须是最新一份"`
}

type RollbackOut struct {
	MachineID string           `json:"machineId"`
	Target    string           `json:"target"`
	Backup    string           `json:"backup"`
	Backups   []proto.FeBackup `json:"backups"`
	At        string           `json:"at,omitempty"`
}

// ── Precheck ─────────────────────────────

// checkCapability 检查目标机是否上报了 fe 能力（有 fe.* handler 才有）。
func checkCapability(ctx context.Context, c *module.Call, in any) error {
	for _, cap := range c.Capabilities {
		if cap == Name {
			return nil
		}
	}
	return module.Deny(module.DenyCapability,
		"目标机没有上报 fe 能力，先看 machine.describe 的 capabilities",
		"节点能力清单里没有 fe")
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

// checkWriteTarget 校验目标语法并过 writeRoots 白名单。
func checkWriteTarget(ctx context.Context, c *module.Call, in any) error {
	var parent, dir string
	switch v := in.(type) {
	case UploadIn:
		parent, dir = v.Path, v.Dir
	case RollbackIn:
		parent, dir = v.Path, v.Dir
	default:
		return module.Deny(module.DenyWhitelist, "无法从入参提取目标路径", "未知入参类型")
	}
	clean, _, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return err
	}
	// CP 白名单用斜杠路径；Windows 上 filepath.Clean 会把分隔符换成反斜杠。
	if err := c.Whitelist.AllowWrite(filepath.ToSlash(clean)); err != nil {
		return err
	}
	// 父目录在白名单内不代表最终目标不在 denyPaths 里：例如 denyPaths 配了
	// "secret" 或 "/opt/web/secret"，目标目录 /opt/web/secret 也必须被拦。
	target := filepath.Join(clean, dir)
	return c.Whitelist.AllowWrite(filepath.ToSlash(target))
}

// checkConfigured 校验目标父目录 + 前端包目录名已经在目标配置清单（feConfigs）里。
// 这是 MCP 升级/回退的前置条件：配置清单只能通过控制台维护，MCP 不能自己加配置。
func checkConfigured(ctx context.Context, c *module.Call, machineID, parent, dir string) error {
	if node == nil {
		return errNoNode
	}
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return err
	}
	wantPath := filepath.ToSlash(clean)
	out, err := ferelease.ConfigList(ctx, node, machineID)
	if err != nil {
		return err
	}
	for _, it := range out.Items {
		if filepath.ToSlash(it.Path) == wantPath && it.Dir == name {
			return nil
		}
	}
	return errors.New("目标 " + wantPath + "/" + name + " 不在该主机的目标配置清单里；请先在控制台「前端上线」页的目标配置清单中配置")
}

func checkUpload(ctx context.Context, c *module.Call, in any) error {
	if err := checkWriteTarget(ctx, c, in); err != nil {
		return err
	}
	v, ok := in.(UploadIn)
	if !ok {
		return nil
	}
	id := strings.TrimSpace(v.MachineID)
	if id == "" {
		return errors.New("machineId 不能为空")
	}
	if err := checkConfigured(ctx, c, id, v.Path, v.Dir); err != nil {
		return err
	}
	if _, err := decodeZipContent(v.Content); err != nil {
		return err
	}
	return nil
}

func checkRollback(ctx context.Context, c *module.Call, in any) error {
	if err := checkWriteTarget(ctx, c, in); err != nil {
		return err
	}
	v, ok := in.(RollbackIn)
	if !ok {
		return nil
	}
	id := strings.TrimSpace(v.MachineID)
	if id == "" {
		return errors.New("machineId 不能为空")
	}
	if err := checkConfigured(ctx, c, id, v.Path, v.Dir); err != nil {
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
		return errors.New("backup 只能是副本文件名，不能带目录")
	}
	return nil
}

// decodeZipContent 解码 base64 并校验内联上限。
func decodeZipContent(content string) ([]byte, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, errors.New("content 不能为空")
	}
	// 先按编码长度估算，避免超大入参先解出一大块内存再拒。
	if base64.StdEncoding.DecodedLen(len(content)) > MaxZipInline+2 {
		return nil, errors.New("zip 超过 MCP 内联上限 1 MiB，请用控制台「前端上线」页上传")
	}
	data, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		return nil, errors.New("content 不是合法的 base64")
	}
	if len(data) == 0 {
		return nil, errors.New("zip 内容为空")
	}
	if len(data) > MaxZipInline {
		return nil, errors.New("zip 超过 MCP 内联上限 1 MiB，请用控制台「前端上线」页上传")
	}
	return data, nil
}

// ── 实现 ──────────────────────────────────

func configList(ctx context.Context, c *module.Call, in ConfigListIn) (ConfigListOut, error) {
	if node == nil {
		return ConfigListOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return ConfigListOut{}, errors.New("machineId 不能为空")
	}
	out, err := ferelease.ConfigList(ctx, node, id)
	if err != nil {
		return ConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.FeConfigItem{}
	}
	return ConfigListOut{MachineID: id, Items: out.Items}, nil
}

func upload(ctx context.Context, c *module.Call, in UploadIn) (UploadOut, error) {
	if node == nil {
		return UploadOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return UploadOut{}, errors.New("machineId 不能为空")
	}
	data, err := decodeZipContent(in.Content)
	if err != nil {
		return UploadOut{}, err
	}
	zipName := strings.TrimSpace(in.ZipName)
	if zipName == "" {
		zipName = "frontend.zip"
	}
	if strings.ContainsAny(zipName, `/\`) {
		return UploadOut{}, errors.New("zipName 只能是文件名，不能带目录")
	}

	tmp, err := os.CreateTemp("", "paw-fe-mcp-*.zip")
	if err != nil {
		return UploadOut{}, errors.New("创建 zip 临时文件失败")
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return UploadOut{}, errors.New("写 zip 临时文件失败")
	}
	if err := tmp.Close(); err != nil {
		return UploadOut{}, errors.New("关闭 zip 临时文件失败")
	}

	// 与前端上线页一致：CP 先校验 zip 结构并确定前端包目录，一个字节都不传。
	if _, err := ferelease.InspectZip(tmpName, in.Dir); err != nil {
		return UploadOut{}, err
	}
	sum := sha256.Sum256(data)
	out, err := ferelease.Upload(ctx, node, id, in.Path, in.Dir, tmpName, zipName, int64(len(data)), hex.EncodeToString(sum[:]), operator(c), "")
	if err != nil {
		return UploadOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FeBackup{}
	}
	return UploadOut{
		MachineID: id, Target: out.Target, Skipped: out.Skipped, Message: out.Message,
		ZipName: out.ZipName, ZipSHA256: out.ZipSHA256, ZipSize: out.ZipSize,
		TopDir: out.TopDir, Renamed: out.Renamed, Removed: out.Removed,
		Backup: out.Backup, BackupCreated: out.BackupCreated, Backups: out.Backups, At: out.At,
	}, nil
}

func rollback(ctx context.Context, c *module.Call, in RollbackIn) (RollbackOut, error) {
	if node == nil {
		return RollbackOut{}, errNoNode
	}
	id := strings.TrimSpace(in.MachineID)
	if id == "" {
		return RollbackOut{}, errors.New("machineId 不能为空")
	}
	backup := strings.TrimSpace(in.Backup)
	if backup != "" {
		if err := checkBackupName(backup); err != nil {
			return RollbackOut{}, err
		}
	} else {
		// 未指定副本时用最新一份（回退本来也只允许最新一份）。
		st, err := ferelease.State(ctx, node, id, in.Path, in.Dir)
		if err != nil {
			return RollbackOut{}, err
		}
		if st.LatestBackup == "" {
			return RollbackOut{}, errors.New("没有可回退的历史副本")
		}
		backup = st.LatestBackup
	}
	out, err := ferelease.Rollback(ctx, node, id, in.Path, in.Dir, backup, operator(c))
	if err != nil {
		return RollbackOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FeBackup{}
	}
	return RollbackOut{MachineID: id, Target: out.Target, Backup: out.Backup, Backups: out.Backups, At: out.At}, nil
}

func operator(c *module.Call) string {
	if c == nil {
		return ""
	}
	return c.ActorUserID
}
