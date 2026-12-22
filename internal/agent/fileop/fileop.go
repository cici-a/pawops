// Package fileop 是"上传下载"的节点侧操作（控制台与 file.* MCP 工具共用）。
//
// 上传落盘：先写临时文件、commit 校验 sha256、再 os.Rename 原子替换。临时
// 文件建在目标文件所在目录里（同一文件系统，Rename 不会跨设备失败），文件名
// .paw-file-<session>.part。
//
// 覆盖前先备份历史副本，命名 bak_<文件名>_<yyyymmdd>，放在同目录：
//   - 一天之内第一次覆盖才建副本，当天已有副本就直接覆盖（不覆盖副本本身）
//   - 副本保留数量由 CP 下发的 keep 决定，默认 5，建完新副本后裁掉最旧的
package fileop

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"paw/internal/agent/guard"
	"paw/internal/module"
	"paw/internal/proto"
)

// MaxChunk 是单次读写的上限（base64 前的字节数）。
const MaxChunk = 1 << 20 // 1 MiB

// DefaultKeep 是历史副本保留数量的默认值。
const DefaultKeep = 5

// MaxKeep 是保留数量上限，防止有人把 keep 设成几万条。
const MaxKeep = 50

// backupPrefix 是历史副本名的前缀。
const backupPrefix = "bak_"

// dateLayout 是副本名里的日期格式（yyyymmdd）。
const dateLayout = "20060102"

// Ops 用一份白名单执行上传下载操作。
type Ops struct {
	w module.Whitelist
}

// New 构造 Ops。
func New(w module.Whitelist) *Ops { return &Ops{w: w} }

// safeSession 校验 session id 只含安全字符。
//
// session 会被拼进临时文件名，不校验的话一个 ../ 就能写到目录外。
func safeSession(s string) (string, error) {
	if s == "" || len(s) > 64 {
		return "", errors.New("session 不合法")
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '_') {
			return "", errors.New("session 只允许字母数字与 -_")
		}
	}
	return s, nil
}

// tmpPath 是目标文件同目录下的临时文件。
func tmpPath(target, session string) (string, error) {
	s, err := safeSession(session)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(target), ".paw-file-"+s+".part"), nil
}

// writeTarget 校验写入目标：必须是绝对路径、父目录在写白名单内、目标不是
// 符号链接。目标还不存在也能通过（先解析父目录）。
func (o *Ops) writeTarget(p string) (string, error) {
	return guard.New(o.w).ResolveForCreate(p)
}

// Probe 查目标路径现状：存在则回大小与 sha256。
func (o *Ops) Probe(ctx context.Context, in proto.FileProbeIn) (proto.FileProbeOut, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileProbeOut{}, err
	}
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return proto.FileProbeOut{Exists: false}, nil
	}
	if err != nil {
		return proto.FileProbeOut{}, fmt.Errorf("查目标文件失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return proto.FileProbeOut{}, errors.New("目标路径已存在且不是普通文件")
	}
	sum, err := fileSHA256(target)
	if err != nil {
		return proto.FileProbeOut{}, err
	}
	return proto.FileProbeOut{Exists: true, Size: info.Size(), SHA256: sum}, nil
}

// Open 建上传临时文件。目标路径在这一步就过写白名单，免得传完才发现写不进去。
func (o *Ops) Open(ctx context.Context, in proto.FileUploadOpenIn) (proto.FileUploadOpenIn, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileUploadOpenIn{}, err
	}
	tmp, err := tmpPath(target, in.Session)
	if err != nil {
		return proto.FileUploadOpenIn{}, err
	}
	// 先清理目标目录里超过 24 小时的残留 .part，再清掉同名旧临时文件
	// （os.Remove 删的是链接本身，不会跟随符号链接），最后用 O_EXCL|O_NOFOLLOW
	// 创建：即使本地用户在窗口期预置符号链接，也只会失败。
	cleanupStaleParts(filepath.Dir(target), time.Now())
	_ = os.Remove(tmp)
	f, err := openNoFollow(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return proto.FileUploadOpenIn{}, fmt.Errorf("建临时文件失败: %w", err)
	}
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		_ = os.Remove(tmp)
		return proto.FileUploadOpenIn{}, errors.New("临时文件不是普通文件")
	}
	_ = f.Close()
	return proto.FileUploadOpenIn{}, nil
}

// Chunk 往临时文件的 offset 处写一段。offset 允许乱序重传，用 WriteAt 定位。
func (o *Ops) Chunk(ctx context.Context, in proto.FileUploadChunkIn) (proto.FileUploadChunkOut, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileUploadChunkOut{}, err
	}
	tmp, err := tmpPath(target, in.Session)
	if err != nil {
		return proto.FileUploadChunkOut{}, err
	}
	if in.Offset < 0 {
		return proto.FileUploadChunkOut{}, errors.New("offset 不能为负")
	}
	data, err := base64.StdEncoding.DecodeString(in.Data)
	if err != nil {
		return proto.FileUploadChunkOut{}, fmt.Errorf("data 不是合法 base64: %w", err)
	}
	if len(data) > MaxChunk {
		return proto.FileUploadChunkOut{}, fmt.Errorf("单次写入上限 %d 字节，收到 %d", MaxChunk, len(data))
	}
	f, err := openNoFollow(tmp, os.O_WRONLY, 0o600)
	if err != nil {
		return proto.FileUploadChunkOut{}, fmt.Errorf("打开临时文件失败: %w", err)
	}
	defer f.Close()
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		return proto.FileUploadChunkOut{}, errors.New("临时文件不是普通文件")
	}
	n, err := f.WriteAt(data, in.Offset)
	if err != nil {
		return proto.FileUploadChunkOut{}, fmt.Errorf("写临时文件失败: %w", err)
	}
	return proto.FileUploadChunkOut{Written: int64(n)}, nil
}

// Abort 丢弃临时文件。目标文件从未被碰过。
func (o *Ops) Abort(ctx context.Context, in proto.FileUploadAbortIn) (proto.FileUploadAbortIn, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileUploadAbortIn{}, err
	}
	tmp, err := tmpPath(target, in.Session)
	if err != nil {
		return proto.FileUploadAbortIn{}, err
	}
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return proto.FileUploadAbortIn{}, fmt.Errorf("删临时文件失败: %w", err)
	}
	return proto.FileUploadAbortIn{}, nil
}

// Commit 校验 sha256 后落盘：幂等判断 → 备份当天副本 → 原子替换 → 裁剪副本。
func (o *Ops) Commit(ctx context.Context, in proto.FileUploadCommitIn) (proto.FileUploadCommitOut, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	base := filepath.Base(target)
	dir := filepath.Dir(target)
	tmp, err := tmpPath(target, in.Session)
	if err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	tmpInfo, got, err := regularFileSHA256(tmp)
	if err != nil {
		return proto.FileUploadCommitOut{}, fmt.Errorf("读临时文件失败: %w", err)
	}
	if !strings.EqualFold(got, in.SHA256) {
		_ = os.Remove(tmp)
		return proto.FileUploadCommitOut{}, fmt.Errorf("sha256 不一致：期望 %s，实际 %s", in.SHA256, got)
	}
	// 重命名前再次确认路径仍是同一个普通文件，没被替换成符号链接。
	li, err := os.Lstat(tmp)
	if err != nil || li.Mode()&os.ModeSymlink != 0 || !li.Mode().IsRegular() || !os.SameFile(li, tmpInfo) {
		_ = os.Remove(tmp)
		return proto.FileUploadCommitOut{}, errors.New("临时文件在校验后被替换，拒绝落盘")
	}

	// 幂等：目标已存在且内容相同，直接丢弃临时文件，不动目标。
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() {
			return proto.FileUploadCommitOut{}, errors.New("目标路径已存在且不是普通文件")
		}
		existing, err := fileSHA256(target)
		if err != nil {
			return proto.FileUploadCommitOut{}, err
		}
		if strings.EqualFold(existing, got) {
			_ = os.Remove(tmp)
			list, err := listBackups(dir, base)
			if err != nil {
				return proto.FileUploadCommitOut{}, err
			}
			return proto.FileUploadCommitOut{
				Path:    target,
				Size:    info.Size(),
				SHA256:  got,
				Skipped: true,
				Message: "目标主机上已存在相同内容的文件，未执行上传",
				Backups: list,
			}, nil
		}
	} else if !os.IsNotExist(err) {
		return proto.FileUploadCommitOut{}, fmt.Errorf("查目标文件失败: %w", err)
	}

	existed := false
	if _, err := os.Lstat(target); err == nil {
		existed = true
	}
	backup, err := o.backupOnce(target, base, dir)
	if err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	if err := preserveTargetMode(target, tmp); err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	if err := os.Rename(tmp, target); err != nil {
		return proto.FileUploadCommitOut{}, fmt.Errorf("替换目标文件失败: %w", err)
	}
	if err := pruneBackups(dir, base, NormalizeKeep(in.Keep)); err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	list, err := listBackups(dir, base)
	if err != nil {
		return proto.FileUploadCommitOut{}, err
	}
	info, err := os.Lstat(target)
	if err != nil {
		return proto.FileUploadCommitOut{}, fmt.Errorf("查目标文件失败: %w", err)
	}
	return proto.FileUploadCommitOut{
		Path:     target,
		Size:     info.Size(),
		SHA256:   got,
		Replaced: existed,
		Backup:   backup,
		Backups:  list,
	}, nil
}

// Stat 返回一个可读文件的大小与 sha256。
func (o *Ops) Stat(ctx context.Context, in proto.FileStatIn) (proto.FileStatOut, error) {
	real, err := guard.New(o.w).Resolve(in.Path, guard.Read)
	if err != nil {
		return proto.FileStatOut{}, err
	}
	info, err := os.Stat(real)
	if err != nil {
		return proto.FileStatOut{}, fmt.Errorf("读文件信息失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return proto.FileStatOut{}, errors.New("不是普通文件")
	}
	sum, err := fileSHA256(real)
	if err != nil {
		return proto.FileStatOut{}, err
	}
	return proto.FileStatOut{Size: info.Size(), SHA256: sum}, nil
}

// Read 从偏移读一段。
func (o *Ops) Read(ctx context.Context, in proto.FileReadIn) (proto.FileReadOut, error) {
	real, err := guard.New(o.w).Resolve(in.Path, guard.Read)
	if err != nil {
		return proto.FileReadOut{}, err
	}
	if in.Offset < 0 {
		return proto.FileReadOut{}, errors.New("offset 不能为负")
	}
	n := in.Length
	if n <= 0 || n > MaxChunk {
		n = MaxChunk
	}
	f, err := openReadNoFollow(real)
	if err != nil {
		return proto.FileReadOut{}, fmt.Errorf("打开文件失败: %w", err)
	}
	defer f.Close()
	if info, serr := f.Stat(); serr != nil || !info.Mode().IsRegular() {
		return proto.FileReadOut{}, errors.New("不是普通文件")
	}

	buf := make([]byte, n)
	read, err := f.ReadAt(buf, in.Offset)
	if err != nil && err != io.EOF {
		return proto.FileReadOut{}, fmt.Errorf("读文件失败: %w", err)
	}
	buf = buf[:read]
	info, err := f.Stat()
	if err != nil {
		return proto.FileReadOut{}, fmt.Errorf("读文件信息失败: %w", err)
	}
	return proto.FileReadOut{
		Data: base64.StdEncoding.EncodeToString(buf),
		EOF:  in.Offset+int64(read) >= info.Size(),
	}, nil
}

// Backups 列出目标文件的所有历史副本（按名字倒序，新的在前）。
func (o *Ops) Backups(ctx context.Context, in proto.FileBackupsIn) (proto.FileBackupsOut, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileBackupsOut{}, err
	}
	list, err := listBackups(filepath.Dir(target), filepath.Base(target))
	if err != nil {
		return proto.FileBackupsOut{}, err
	}
	return proto.FileBackupsOut{Backups: list}, nil
}

// Restore 用指定副本回退目标文件。
//
// 回退也算一次覆盖：当前文件若当天还没有副本，先按同样规则建一份，避免
// 回退把今天刚传的新版本直接弄丢。
func (o *Ops) Restore(ctx context.Context, in proto.FileRestoreIn) (proto.FileRestoreOut, error) {
	target, err := o.writeTarget(in.Path)
	if err != nil {
		return proto.FileRestoreOut{}, err
	}
	base := filepath.Base(target)
	dir := filepath.Dir(target)

	name := in.Backup
	if name == "" || filepath.Base(name) != name || !isBackupOf(name, base) {
		return proto.FileRestoreOut{}, fmt.Errorf("副本名 %q 不是 %s 的历史副本", in.Backup, base)
	}
	bpath := filepath.Join(dir, name)
	info, err := os.Lstat(bpath)
	if err != nil {
		return proto.FileRestoreOut{}, fmt.Errorf("读副本失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return proto.FileRestoreOut{}, errors.New("副本不是普通文件")
	}

	created, err := o.backupOnce(target, base, dir)
	if err != nil {
		return proto.FileRestoreOut{}, err
	}

	tmp, err := restoreTemp(dir)
	if err != nil {
		return proto.FileRestoreOut{}, err
	}
	sum, size, err := copyFile(bpath, tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return proto.FileRestoreOut{}, fmt.Errorf("复制副本失败: %w", err)
	}
	if err := preserveTargetMode(target, tmp); err != nil {
		_ = os.Remove(tmp)
		return proto.FileRestoreOut{}, err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return proto.FileRestoreOut{}, fmt.Errorf("回退目标文件失败: %w", err)
	}

	keep := NormalizeKeep(in.Keep)
	if err := pruneBackups(dir, base, keep); err != nil {
		return proto.FileRestoreOut{}, err
	}
	list, err := listBackups(dir, base)
	if err != nil {
		return proto.FileRestoreOut{}, err
	}
	return proto.FileRestoreOut{
		Path:          target,
		Backup:        name,
		Size:          size,
		SHA256:        sum,
		BackupCreated: created,
		Backups:       list,
	}, nil
}

// backupOnce 按"一天一次"规则建当天副本，返回新建的副本名（当天已有则空）。
func (o *Ops) backupOnce(target, base, dir string) (string, error) {
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("查目标文件失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("目标路径已存在且不是普通文件")
	}
	name := backupName(base, time.Now())
	bpath := filepath.Join(dir, name)
	if _, err := os.Lstat(bpath); err == nil {
		// 当天副本已存在：不覆盖副本，后续直接覆盖目标文件。
		return "", nil
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("查当天副本失败: %w", err)
	}
	tmp, err := restoreTemp(dir)
	if err != nil {
		return "", err
	}
	if _, _, err := copyFile(target, tmp); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("备份当前文件失败: %w", err)
	}
	if err := os.Rename(tmp, bpath); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("写副本失败: %w", err)
	}
	return name, nil
}

// backupName 是历史副本的命名：bak_<文件名>_<yyyymmdd>。
func backupName(base string, now time.Time) string {
	return backupPrefix + base + "_" + now.Format(dateLayout)
}

// isBackupOf 判断 name 是不是 base 的历史副本名。
func isBackupOf(name, base string) bool {
	pfx := backupPrefix + base + "_"
	if !strings.HasPrefix(name, pfx) {
		return false
	}
	suffix := strings.TrimPrefix(name, pfx)
	if len(suffix) != 8 {
		return false
	}
	for _, r := range suffix {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// listBackups 列出目录里 base 的所有历史副本，按名字倒序（新的在前）。
func listBackups(dir, base string) ([]proto.FileBackup, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("列目录失败: %w", err)
	}
	out := []proto.FileBackup{}
	for _, e := range entries {
		name := e.Name()
		if !isBackupOf(name, base) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, proto.FileBackup{
			Name:    name,
			Path:    filepath.Join(dir, name),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

// pruneBackups 保留最新的 keep 个副本，删掉更旧的。
func pruneBackups(dir, base string, keep int) error {
	list, err := listBackups(dir, base)
	if err != nil {
		return err
	}
	for i := keep; i < len(list); i++ {
		if err := os.Remove(list[i].Path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("清理旧副本失败: %w", err)
		}
	}
	return nil
}

// NormalizeKeep 把 keep 收敛到 [1, MaxKeep]，0 用默认值。
func NormalizeKeep(keep int) int {
	if keep <= 0 {
		return DefaultKeep
	}
	if keep > MaxKeep {
		return MaxKeep
	}
	return keep
}

const stalePartAge = 24 * time.Hour

// cleanupStaleParts 清理目标目录里遗留的上传/回退临时文件。只删普通文件，
// 且文件名必须是 .paw-file-*.part 或 .paw-restore-*.part，修改时间超过 24h。
func cleanupStaleParts(dir string, now time.Time) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		isPart := (strings.HasPrefix(name, ".paw-file-") || strings.HasPrefix(name, ".paw-restore-")) &&
			strings.HasSuffix(name, ".part")
		if !isPart {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if now.Sub(info.ModTime()) < stalePartAge {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// preserveTargetMode 在覆盖前保留已存在目标文件的权限位；目标不存在时保持
// 临时文件默认的 0600。
func preserveTargetMode(target, tmp string) error {
	info, err := os.Lstat(target)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("查目标文件权限失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("目标路径已存在且不是普通文件")
	}
	if err := os.Chmod(tmp, info.Mode().Perm()); err != nil {
		return fmt.Errorf("设置目标文件权限失败: %w", err)
	}
	return nil
}

// restoreTemp 在目录里建一个临时文件（复制/回退用）。
func restoreTemp(dir string) (string, error) {
	cleanupStaleParts(dir, time.Now())
	f, err := os.CreateTemp(dir, ".paw-restore-*.part")
	if err != nil {
		return "", fmt.Errorf("建临时文件失败: %w", err)
	}
	name := f.Name()
	_ = f.Close()
	return name, nil
}

// copyFile 把 src 复制到 dst，边复制边算 sha256，返回摘要与字节数。
func copyFile(src, dst string) (string, int64, error) {
	in, err := openNoFollow(src, os.O_RDONLY, 0)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	if fi, serr := in.Stat(); serr != nil || !fi.Mode().IsRegular() {
		return "", 0, errors.New("源文件不是普通文件")
	}
	out, err := openNoFollow(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return "", 0, err
	}
	if fi, serr := out.Stat(); serr != nil || !fi.Mode().IsRegular() {
		_ = out.Close()
		return "", 0, errors.New("目标临时文件不是普通文件")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if cerr := out.Close(); err == nil && cerr != nil {
		err = cerr
	}
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func fileSHA256(path string) (string, error) {
	_, sum, err := regularFileSHA256(path)
	return sum, err
}

// regularFileSHA256 用 O_NOFOLLOW 打开并确认是普通文件后算摘要。
func regularFileSHA256(path string) (os.FileInfo, string, error) {
	f, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, "", fmt.Errorf("打开文件失败: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, "", fmt.Errorf("查文件失败: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, "", errors.New("不是普通文件")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, "", fmt.Errorf("算 sha256 失败: %w", err)
	}
	return info, hex.EncodeToString(h.Sum(nil)), nil
}
