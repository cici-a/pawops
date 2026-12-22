// Package filexfer 是"上传下载"背后的文件传输编排：幂等探测、分片上传、
// 覆盖备份、历史副本列表与回退、下载校验、历史副本保留数量读取。
//
// 控制台（internal/web）与 MCP 工具（internal/modules/file）共用这一套实现：
// 两边下发的节点任务完全一样（file.*），差别只在入口的鉴权与字节怎么进出。
//
// CP 不落库：keep 每次向节点现读（权威来源是被管主机 agent.json 的
// fileBackupKeep），历史副本直接列主机上的 bak_ 文件。
package filexfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"paw/internal/proto"
)

const (
	// ChunkSize 是单次下发/读取的分片大小。
	ChunkSize = 1 << 20
	// NodeDeadline 是单次节点调用的等待上限。
	NodeDeadline = 30 * time.Second

	abortDeadline = 5 * time.Second
)

// ErrTooLarge 表示文件超过调用方给的内联上限。
var ErrTooLarge = errors.New("文件超过上限")

// Node 是节点任务通道，由 transport 实现。
type Node interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// nodeCall 调一次节点任务并解出结果。节点离线（Pending）当错误处理。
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

// CheckPath 校验目标路径：必须绝对、带文件名、不含 ".."。
//
// 这里只是早拒（省得白传一个文件再被节点拒）；真正的白名单判定在节点侧
// guard 里做，MCP 侧还会在 Precheck 里按 CP 记的白名单先判一次。
func CheckPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return errors.New("目标路径必须是绝对路径")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return errors.New(`目标路径不能含 ".."`)
		}
	}
	base := path.Base(p)
	if base == "" || base == "/" || base == "." || strings.HasSuffix(p, "/") {
		return errors.New("目标路径必须带文件名")
	}
	return nil
}

// CheckBackupName 校验历史副本名：只能是同目录下的单个文件名，不能带路径。
func CheckBackupName(name string) error {
	if name == "" {
		return errors.New("backup 不能为空")
	}
	if name != path.Base(name) || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return errors.New("backup 只能是副本文件名，不能带目录")
	}
	return nil
}

// Keep 读这台主机的历史副本保留数量（file.settings.get）。
func Keep(ctx context.Context, n Node, machineID string) (int, error) {
	out, err := nodeCall[proto.FileSettingsOut](ctx, n, machineID,
		"file.settings.get", proto.FileSettingsIn{}, NodeDeadline)
	if err != nil {
		return 0, err
	}
	if out.Keep < 1 {
		return 0, errors.New("主机返回的历史副本保留数量不合法")
	}
	return out.Keep, nil
}

// Backups 列出目标文件在主机上的历史副本（新的在前）。
func Backups(ctx context.Context, n Node, machineID, filePath string) (proto.FileBackupsOut, error) {
	out, err := nodeCall[proto.FileBackupsOut](ctx, n, machineID,
		"file.backups", proto.FileBackupsIn{Path: filePath}, NodeDeadline)
	if err != nil {
		return proto.FileBackupsOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FileBackup{}
	}
	return out, nil
}

// Restore 用指定副本回退目标文件，keep 按当天规则留副本并裁剪。
func Restore(ctx context.Context, n Node, machineID, filePath, backup string, keep int) (proto.FileRestoreOut, error) {
	out, err := nodeCall[proto.FileRestoreOut](ctx, n, machineID,
		"file.restore", proto.FileRestoreIn{Path: filePath, Backup: backup, Keep: keep}, NodeDeadline)
	if err != nil {
		return proto.FileRestoreOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FileBackup{}
	}
	return out, nil
}

// newSession 生成一次上传的临时会话 id。
func newSession() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成会话 id 失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Upload 把 src 的 size 字节（sha256 必须是 sum）传到主机上的 filePath。
//
// 先 probe 目标现状：内容相同直接返回 Skipped=true，一个字节都不传（幂等）。
// 否则开临时会话分片下发，节点 commit 时校验 sha256、按"一天一次"规则备份
// 当天副本、原子替换目标、按 keep 裁剪历史副本。中途失败会 abort 临时文件。
func Upload(ctx context.Context, n Node, machineID, filePath string, src io.ReaderAt, size int64, sum string, keep int) (proto.FileUploadCommitOut, error) {
	probe, err := nodeCall[proto.FileProbeOut](ctx, n, machineID,
		"file.probe", proto.FileProbeIn{Path: filePath}, NodeDeadline)
	if err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	if probe.Exists && strings.EqualFold(probe.SHA256, sum) {
		return proto.FileUploadCommitOut{
			Path:    filePath,
			Size:    probe.Size,
			SHA256:  sum,
			Skipped: true,
			Message: "目标主机上已存在相同内容的文件，未执行上传",
			Backups: []proto.FileBackup{},
		}, nil
	}

	session, err := newSession()
	if err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	abort := func() {
		_, _ = nodeCall[proto.FileUploadAbortIn](context.WithoutCancel(ctx), n, machineID,
			"file.upload.abort", proto.FileUploadAbortIn{Session: session, Path: filePath}, abortDeadline)
	}

	if _, err := nodeCall[proto.FileUploadOpenIn](ctx, n, machineID,
		"file.upload.open", proto.FileUploadOpenIn{Session: session, Path: filePath}, NodeDeadline); err != nil {
		return proto.FileUploadCommitOut{}, err
	}

	buf := make([]byte, ChunkSize)
	for offset := int64(0); offset < size; {
		want := int64(len(buf))
		if size-offset < want {
			want = size - offset
		}
		read, err := src.ReadAt(buf[:want], offset)
		if err != nil && err != io.EOF {
			abort()
			return proto.FileUploadCommitOut{}, errors.New("读源数据失败: " + err.Error())
		}
		if read == 0 {
			break
		}
		if _, err := nodeCall[proto.FileUploadChunkOut](ctx, n, machineID,
			"file.upload.chunk", proto.FileUploadChunkIn{
				Session: session, Path: filePath, Offset: offset,
				Data: base64.StdEncoding.EncodeToString(buf[:read]),
			}, NodeDeadline); err != nil {
			abort()
			return proto.FileUploadCommitOut{}, err
		}
		offset += int64(read)
	}

	out, err := nodeCall[proto.FileUploadCommitOut](ctx, n, machineID,
		"file.upload.commit", proto.FileUploadCommitIn{
			Session: session, Path: filePath, SHA256: sum, Keep: keep,
		}, NodeDeadline)
	if err != nil {
		abort()
		return proto.FileUploadCommitOut{}, err
	}
	if out.Backups == nil {
		out.Backups = []proto.FileBackup{}
	}
	return out, nil
}

// Download 从主机读回整个文件并核对 sha256 与大小。
//
// maxBytes > 0 时超过上限直接返回 ErrTooLarge，不读任何分片。
func Download(ctx context.Context, n Node, machineID, filePath string, maxBytes int64) (proto.FileStatOut, []byte, error) {
	st, err := nodeCall[proto.FileStatOut](ctx, n, machineID,
		"file.stat", proto.FileStatIn{Path: filePath}, NodeDeadline)
	if err != nil {
		return proto.FileStatOut{}, nil, err
	}
	if maxBytes > 0 && st.Size > maxBytes {
		return st, nil, fmt.Errorf("%w：%d 字节，上限 %d 字节", ErrTooLarge, st.Size, maxBytes)
	}

	var buf bytes.Buffer
	h := sha256.New()
	for offset := int64(0); offset < st.Size; {
		want := int64(ChunkSize)
		if st.Size-offset < want {
			want = st.Size - offset
		}
		out, err := nodeCall[proto.FileReadOut](ctx, n, machineID,
			"file.read", proto.FileReadIn{Path: filePath, Offset: offset, Length: want}, NodeDeadline)
		if err != nil {
			return st, nil, err
		}
		chunk, err := base64.StdEncoding.DecodeString(out.Data)
		if err != nil {
			return st, nil, errors.New("节点返回的数据不是合法 base64")
		}
		if len(chunk) == 0 {
			break
		}
		buf.Write(chunk)
		h.Write(chunk)
		offset += int64(len(chunk))
	}
	if got := hex.EncodeToString(h.Sum(nil)); st.SHA256 != "" && !strings.EqualFold(got, st.SHA256) {
		return st, nil, errors.New("读取过程中文件发生变化，下载中止")
	}
	if int64(buf.Len()) != st.Size {
		return st, nil, fmt.Errorf("下载不完整：应为 %d 字节，实际 %d 字节", st.Size, buf.Len())
	}
	return st, buf.Bytes(), nil
}

// SHA256Hex 返回一段字节的 sha256 十六进制串。
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
