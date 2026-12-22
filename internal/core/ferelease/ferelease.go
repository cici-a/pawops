// Package ferelease 是控制台"前端上线"的 CP 侧编排：目标校验、zip 校验、
// 幂等判断、分片上传、上线与回退。
//
// 节点侧 fe.* handler 才真正动文件；CP 不落库，保留数量与目标配置清单都在
// 被管主机 agent.json 里。
package ferelease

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
	// DeployDeadline 是上线/回退（打包、解压、校验）的等待上限。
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

// CheckTarget 校验目标父目录与前端包目录名。
func CheckTarget(parent, dir string) (string, string, error) {
	return fearchive.CheckTarget(parent, dir)
}

// InspectZip 校验 zip 结构并确定前端包目录。
func InspectZip(zipPath, dir string) (*fearchive.ZipPlan, error) {
	return fearchive.InspectZip(zipPath, dir)
}

// State 查目标目录当前状态、历史副本与上线记录。
func State(ctx context.Context, n Node, machineID, parent, dir string) (proto.FeStateOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeStateOut{}, err
	}
	return nodeCall[proto.FeStateOut](ctx, n, machineID, "fe.state", proto.FeStateIn{Path: clean, Dir: name}, NodeDeadline)
}

// Upload 把 zip 传到主机并完成上线；zip 内容与当前版本相同时直接返回 Skipped。
func Upload(ctx context.Context, n Node, machineID, parent, dir, zipPath, zipName string, size int64, sum, operator, mark string) (proto.FeDeployOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	st, err := nodeCall[proto.FeStateOut](ctx, n, machineID, "fe.state", proto.FeStateIn{Path: clean, Dir: name}, NodeDeadline)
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
		if list, lerr := ConfigList(ctx, n, machineID); lerr != nil {
			return proto.FeDeployOut{}, fmt.Errorf("已跳过上传，但读取配置清单失败: %w", lerr)
		} else {
			for _, it := range list.Items {
				if it.Dir == name && (it.Path == realParent || it.Path == clean) {
					note = it.Note
					break
				}
			}
		}
		if _, err := nodeCall[proto.FeConfigPutOut](ctx, n, machineID, "fe.config.put",
			proto.FeConfigPutIn{Mark: mark, Path: realParent, Dir: name, Note: note}, NodeDeadline); err != nil {
			return proto.FeDeployOut{}, fmt.Errorf("已跳过上传，但自动加入配置清单失败: %w", err)
		}
		return proto.FeDeployOut{
			Target:    st.Target,
			Skipped:   true,
			Message:   "目标主机上已存在相同内容的前端包，未执行上传",
			ZipName:   st.Current.ZipName,
			ZipSHA256: st.Current.ZipSHA256,
			ZipSize:   size,
			Backups:   st.Backups,
			At:        time.Now().UTC().Format(time.RFC3339),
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
	if _, err := nodeCall[proto.FeUploadOpenOut](ctx, n, machineID, "fe.upload.open",
		proto.FeUploadOpenIn{Session: session, Path: realParent, Dir: name}, NodeDeadline); err != nil {
		return proto.FeDeployOut{}, err
	}
	abort := func() {
		_, _ = nodeCall[proto.FeUploadAbortOut](context.WithoutCancel(ctx), n, machineID, "fe.upload.abort",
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
		if _, err := nodeCall[proto.FeUploadChunkOut](ctx, n, machineID, "fe.upload.chunk",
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

	out, err := nodeCall[proto.FeDeployOut](ctx, n, machineID, "fe.deploy", proto.FeDeployIn{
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

// Rollback 用最新一份历史副本回退。
func Rollback(ctx context.Context, n Node, machineID, parent, dir, backup, operator string) (proto.FeRollbackOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	if err := checkBackupName(backup); err != nil {
		return proto.FeRollbackOut{}, err
	}
	out, err := nodeCall[proto.FeRollbackOut](ctx, n, machineID, "fe.rollback", proto.FeRollbackIn{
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

func checkBackupName(name string) error {
	if name == "" {
		return errors.New("backup 不能为空")
	}
	if strings.ContainsAny(name, `/\`) || name == "." || name == ".." {
		return errors.New("backup 只能是副本文件名，不能带目录")
	}
	return nil
}

// SettingsGet 读保留数量。
func SettingsGet(ctx context.Context, n Node, machineID string) (proto.FeSettingsOut, error) {
	return nodeCall[proto.FeSettingsOut](ctx, n, machineID, "fe.settings.get", proto.FeSettingsIn{}, NodeDeadline)
}

// SettingsSet 写保留数量。
func SettingsSet(ctx context.Context, n Node, machineID string, keep int) (proto.FeSettingsOut, error) {
	return nodeCall[proto.FeSettingsOut](ctx, n, machineID, "fe.settings.set", proto.FeSettingsSetIn{Keep: keep}, NodeDeadline)
}

// ConfigList 列目标配置清单。
func ConfigList(ctx context.Context, n Node, machineID string) (proto.FeConfigListOut, error) {
	out, err := nodeCall[proto.FeConfigListOut](ctx, n, machineID, "fe.config.list", proto.FeConfigListIn{}, NodeDeadline)
	if err != nil {
		return proto.FeConfigListOut{}, err
	}
	if out.Items == nil {
		out.Items = []proto.FeConfigItem{}
	}
	return out, nil
}

// ConfigPut 新增或修改一条配置。
func ConfigPut(ctx context.Context, n Node, machineID, id, parent, dir, note, mark string) (proto.FeConfigPutOut, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return proto.FeConfigPutOut{}, err
	}
	return nodeCall[proto.FeConfigPutOut](ctx, n, machineID, "fe.config.put", proto.FeConfigPutIn{
		ID: id, Mark: mark, Path: clean, Dir: name, Note: note,
	}, NodeDeadline)
}

// ConfigDelete 删除一条配置。
func ConfigDelete(ctx context.Context, n Node, machineID, id string) error {
	if strings.TrimSpace(id) == "" {
		return errors.New("缺少配置 id")
	}
	_, err := nodeCall[proto.FeConfigDeleteOut](ctx, n, machineID, "fe.config.delete",
		proto.FeConfigDeleteIn{ID: id}, NodeDeadline)
	return err
}

func newSession() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成会话 id 失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}
