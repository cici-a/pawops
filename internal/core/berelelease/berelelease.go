// Package berelease 是控制台"后端上线"的 CP 侧编排。
//
// 目录模式复用前端上线的发布语义（zip 校验、tar.gz 备份、_bak/_rbak、一天一次
// 备份、只能回退最新副本），节点 handler 走 be.dir.*；单文件模式走 be.file.*，
// 由节点侧执行停/启进程脚本、备份、大小校验与失败补偿。配置与保留数量全部在
// 被管主机 agent.json，CP 不落库。
package berelease

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"paw/internal/core/fearchive"
	"paw/internal/proto"
)

const (
	// ChunkSize 是单次下发分片大小。
	ChunkSize = 1 << 20
	// NodeDeadline 是普通节点调用等待上限。
	NodeDeadline = 30 * time.Second
	// DeployDeadline 是上线/回退（脚本、备份、解压、校验）的等待上限。
	DeployDeadline = 3 * time.Minute

	abortDeadline = NodeDeadline
)

// Node 是节点任务通道，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

func nodeCall[T any](ctx context.Context, n Node, machineID, kind string, in any, deadline time.Duration) (T, error) {
	var zero T
	if n == nil {
		return zero, errors.New("未配置节点通道")
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return zero, fmt.Errorf("构造请求失败: %w", err)
	}
	raw, err := n.Run(ctx, machineID, kind, payload, deadline)
	if err != nil {
		return zero, err
	}
	if _, pending := raw.(proto.Pending); pending {
		return zero, errors.New("节点未在超时内响应（离线？）")
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return zero, errors.New("节点结果无法序列化")
	}
	var out T
	if err := json.Unmarshal(b, &out); err != nil {
		return zero, errors.New("节点结果格式不对")
	}
	return out, nil
}

func newSession() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成会话 id 失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ── 目录模式 ────────────────────────────────

func DirState(ctx context.Context, n Node, machineID, parent, dir string) (proto.FeStateOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeStateOut{}, err
	}
	return nodeCall[proto.FeStateOut](ctx, n, machineID, "be.dir.state", proto.FeStateIn{Path: clean, Dir: name}, NodeDeadline)
}

func DirSettingsGet(ctx context.Context, n Node, machineID string) (proto.FeSettingsOut, error) {
	return nodeCall[proto.FeSettingsOut](ctx, n, machineID, "be.dir.settings.get", proto.FeSettingsIn{}, NodeDeadline)
}

func DirSettingsSet(ctx context.Context, n Node, machineID string, keep int) (proto.FeSettingsOut, error) {
	return nodeCall[proto.FeSettingsOut](ctx, n, machineID, "be.dir.settings.set", proto.FeSettingsSetIn{Keep: keep}, NodeDeadline)
}

func DirConfigList(ctx context.Context, n Node, machineID string) (proto.FeConfigListOut, error) {
	out, err := nodeCall[proto.FeConfigListOut](ctx, n, machineID, "be.dir.config.list", proto.FeConfigListIn{}, NodeDeadline)
	if err != nil {
		return proto.FeConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.FeConfigItem{}
	}
	return out, nil
}

func DirConfigPut(ctx context.Context, n Node, machineID, id, parent, dir, note, mark string) (proto.FeConfigPutOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeConfigPutOut{}, err
	}
	return nodeCall[proto.FeConfigPutOut](ctx, n, machineID, "be.dir.config.put", proto.FeConfigPutIn{
		ID: id, Mark: mark, Path: clean, Dir: name, Note: note,
	}, NodeDeadline)
}

func DirConfigDelete(ctx context.Context, n Node, machineID, id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("缺少配置 id")
	}
	_, err := nodeCall[proto.FeConfigDeleteOut](ctx, n, machineID, "be.dir.config.delete",
		proto.FeConfigDeleteIn{ID: id}, NodeDeadline)
	return err
}

// DirUpload 上传 zip 并完成目录上线。上传入口先由节点强校验备份。
func DirUpload(ctx context.Context, n Node, machineID, parent, dir, zipPath, zipName string, size int64, sum, operator, mark string) (proto.FeDeployOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	st, err := nodeCall[proto.FeStateOut](ctx, n, machineID, "be.dir.state", proto.FeStateIn{Path: clean, Dir: name}, NodeDeadline)
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	realParent := st.Path
	if realParent == "" {
		realParent = clean
	}
	// 幂等：目标主机上当前已上线版本就是同一个 zip，直接跳过上传与切换。
	if st.Current.Exists && st.Current.ZipSHA256 != "" && strings.EqualFold(st.Current.ZipSHA256, sum) {
		note := ""
		if list, lerr := DirConfigList(ctx, n, machineID); lerr != nil {
			return proto.FeDeployOut{}, fmt.Errorf("已跳过上传，但读取配置清单失败: %w", lerr)
		} else {
			for _, it := range list.Items {
				if it.Dir == name && (it.Path == realParent || it.Path == clean) {
					note = it.Note
					break
				}
			}
		}
		if _, err := nodeCall[proto.FeConfigPutOut](ctx, n, machineID, "be.dir.config.put",
			proto.FeConfigPutIn{Mark: mark, Path: realParent, Dir: name, Note: note}, NodeDeadline); err != nil {
			return proto.FeDeployOut{}, fmt.Errorf("已跳过上传，但自动加入配置清单失败: %w", err)
		}
		return proto.FeDeployOut{
			Target: st.Target, Skipped: true,
			Message: "目标主机上已存在相同内容的前端包，未执行上传",
			ZipName: st.Current.ZipName, ZipSHA256: st.Current.ZipSHA256, ZipSize: size,
			Backups: st.Backups, At: time.Now().UTC().Format(time.RFC3339),
		}, nil
	}
	keep := st.Keep
	if keep <= 0 {
		keep = fearchive.DefaultKeep
	}
	session, err := newSession()
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	if _, err := nodeCall[proto.FeUploadOpenOut](ctx, n, machineID, "be.dir.upload.open",
		proto.FeUploadOpenIn{Session: session, Path: realParent, Dir: name}, DeployDeadline); err != nil {
		return proto.FeDeployOut{}, err
	}
	abort := func() {
		_, _ = nodeCall[proto.FeUploadAbortOut](context.WithoutCancel(ctx), n, machineID, "be.dir.upload.abort",
			proto.FeUploadAbortIn{Session: session, Path: realParent, Dir: name}, abortDeadline)
	}
	f, err := os.Open(zipPath)
	if err != nil {
		abort()
		return proto.FeDeployOut{}, fmt.Errorf("打开 zip 临时文件失败: %w", err)
	}
	buf := make([]byte, ChunkSize)
	var offset int64
	for offset < size {
		want := int64(len(buf))
		if size-offset < want {
			want = size - offset
		}
		nr, rerr := f.ReadAt(buf[:want], offset)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			_ = f.Close()
			abort()
			return proto.FeDeployOut{}, fmt.Errorf("读 zip 临时文件失败: %w", rerr)
		}
		if nr == 0 {
			break
		}
		if _, err := nodeCall[proto.FeUploadChunkOut](ctx, n, machineID, "be.dir.upload.chunk",
			proto.FeUploadChunkIn{
				Session: session, Path: realParent, Dir: name,
				Offset: offset, Data: base64.StdEncoding.EncodeToString(buf[:nr]),
			}, NodeDeadline); err != nil {
			_ = f.Close()
			abort()
			return proto.FeDeployOut{}, err
		}
		offset += int64(nr)
	}
	_ = f.Close()
	if offset != size {
		abort()
		return proto.FeDeployOut{}, fmt.Errorf("zip 读取不完整：应为 %d 字节，实际 %d 字节", size, offset)
	}
	out, err := nodeCall[proto.FeDeployOut](ctx, n, machineID, "be.dir.deploy", proto.FeDeployIn{
		Session: session, Path: realParent, Dir: name, Mark: mark,
		SHA256: sum, ZipName: zipName, ZipSize: size, Keep: keep, Operator: operator,
	}, DeployDeadline)
	if err != nil {
		abort()
		return proto.FeDeployOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FeBackup{}
	}
	return out, nil
}

func DirRollback(ctx context.Context, n Node, machineID, parent, dir, backup, operator string) (proto.FeRollbackOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	if backup == "" || strings.ContainsAny(backup, `/\`) {
		return proto.FeRollbackOut{}, errors.New("backup 只能是副本文件名")
	}
	out, err := nodeCall[proto.FeRollbackOut](ctx, n, machineID, "be.dir.rollback", proto.FeRollbackIn{
		Path: clean, Dir: name, Backup: backup, Operator: operator,
	}, DeployDeadline)
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FeBackup{}
	}
	return out, nil
}

// ── 单文件模式 ──────────────────────────────

func FileState(ctx context.Context, n Node, machineID, path, fileName string) (proto.BeFileStateOut, error) {
	return nodeCall[proto.BeFileStateOut](ctx, n, machineID, "be.file.state",
		proto.BeFileStateIn{Path: path, FileName: fileName}, NodeDeadline)
}

func FileConfigList(ctx context.Context, n Node, machineID string) (proto.BeFileConfigListOut, error) {
	out, err := nodeCall[proto.BeFileConfigListOut](ctx, n, machineID, "be.file.config.list", proto.BeFileConfigListIn{}, NodeDeadline)
	if err != nil {
		return proto.BeFileConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.BeFileConfig{}
	}
	return out, nil
}

func FileConfigPut(ctx context.Context, n Node, machineID string, in proto.BeFileConfigPutIn) (proto.BeFileConfigPutOut, error) {
	return nodeCall[proto.BeFileConfigPutOut](ctx, n, machineID, "be.file.config.put", in, NodeDeadline)
}

func FileConfigDelete(ctx context.Context, n Node, machineID, id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("缺少配置 id")
	}
	_, err := nodeCall[proto.BeFileConfigDeleteOut](ctx, n, machineID, "be.file.config.delete",
		proto.BeFileConfigDeleteIn{ID: id}, NodeDeadline)
	return err
}

func FileSettingsGet(ctx context.Context, n Node, machineID string) (proto.BeFileSettingsOut, error) {
	return nodeCall[proto.BeFileSettingsOut](ctx, n, machineID, "be.file.settings.get", proto.BeFileSettingsIn{}, NodeDeadline)
}

func FileSettingsSet(ctx context.Context, n Node, machineID string, keep int) (proto.BeFileSettingsOut, error) {
	return nodeCall[proto.BeFileSettingsOut](ctx, n, machineID, "be.file.settings.set", proto.BeFileSettingsSetIn{Keep: keep}, NodeDeadline)
}

// FileUpload 把单文件传到主机并完成停进程、备份、大小校验、替换、启动。
// 任一步失败都会调用 abort 触发节点回滚（恢复旧文件并启动旧进程）。
func FileUpload(ctx context.Context, n Node, machineID string, in proto.BeFileUploadOpenIn, filePath string, size int64, sum, operator, note string) (proto.BeFileDeployOut, error) {
	session, err := newSession()
	if err != nil {
		return proto.BeFileDeployOut{}, err
	}
	in.Session = session
	in.Size = size
	if _, err := nodeCall[proto.BeFileUploadOpenOut](ctx, n, machineID, "be.file.upload.open", in, DeployDeadline); err != nil {
		return proto.BeFileDeployOut{}, err
	}
	abort := func() {
		_, _ = nodeCall[proto.BeFileUploadAbortOut](context.WithoutCancel(ctx), n, machineID, "be.file.upload.abort",
			proto.BeFileUploadAbortIn{Session: session, Path: in.Path, FileName: in.FileName}, abortDeadline)
	}
	f, err := os.Open(filePath)
	if err != nil {
		abort()
		return proto.BeFileDeployOut{}, fmt.Errorf("打开临时文件失败: %w", err)
	}
	buf := make([]byte, ChunkSize)
	var offset int64
	for offset < size {
		want := int64(len(buf))
		if size-offset < want {
			want = size - offset
		}
		nr, rerr := f.ReadAt(buf[:want], offset)
		if rerr != nil && !errors.Is(rerr, io.EOF) {
			_ = f.Close()
			abort()
			return proto.BeFileDeployOut{}, fmt.Errorf("读临时文件失败: %w", rerr)
		}
		if nr == 0 {
			break
		}
		if _, err := nodeCall[proto.BeFileUploadChunkOut](ctx, n, machineID, "be.file.upload.chunk",
			proto.BeFileUploadChunkIn{
				Session: session, Path: in.Path, FileName: in.FileName,
				Offset: offset, Data: base64.StdEncoding.EncodeToString(buf[:nr]),
			}, NodeDeadline); err != nil {
			_ = f.Close()
			abort()
			return proto.BeFileDeployOut{}, err
		}
		offset += int64(nr)
	}
	_ = f.Close()
	if offset != size {
		abort()
		return proto.BeFileDeployOut{}, fmt.Errorf("文件读取不完整：应为 %d 字节，实际 %d 字节", size, offset)
	}
	out, err := nodeCall[proto.BeFileDeployOut](ctx, n, machineID, "be.file.deploy", proto.BeFileDeployIn{
		Session: session, Path: in.Path, FileName: in.FileName, Mark: in.Mark,
		Size: size, SHA256: sum, Operator: operator, Note: note, ConfigID: in.ConfigID,
	}, DeployDeadline)
	if err != nil {
		abort()
		return proto.BeFileDeployOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.BeFileBackup{}
	}
	return out, nil
}

func FileRollback(ctx context.Context, n Node, machineID string, in proto.BeFileRollbackIn) (proto.BeFileRollbackOut, error) {
	if in.Backup == "" || strings.ContainsAny(in.Backup, `/\`) {
		return proto.BeFileRollbackOut{}, errors.New("backup 只能是备份文件名")
	}
	out, err := nodeCall[proto.BeFileRollbackOut](ctx, n, machineID, "be.file.rollback", in, DeployDeadline)
	if err != nil {
		return proto.BeFileRollbackOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.BeFileBackup{}
	}
	return out, nil
}
