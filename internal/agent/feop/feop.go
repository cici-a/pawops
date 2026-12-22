// Package feop 是"前端包上线"的节点侧操作：分片接收 zip、校验、tar.gz 备份、
// 目录切换、回退，以及保存在 agent.json 里的保留数量与目标配置清单。
//
// 所有路径操作都先过 guard 的写白名单二次校验；临时目录、历史副本、上线记录
// 都放在目标父目录下的 .paw-fe/ 里，避免备份文件被 Web 直接访问。
package feop

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"paw/internal/agent/guard"
	"paw/internal/agent/poll"
	"paw/internal/core/fearchive"
	"paw/internal/module"
	"paw/internal/proto"
)

const (
	// MaxChunk 是单次写入临时 zip 的上限（base64 前的字节数）。
	MaxChunk = 1 << 20
)

// Ops 用一份白名单与 agent.json 路径执行前端包操作。
type Ops struct {
	w         module.Whitelist
	statePath string
	// ns 决定配置清单与保留数量读 agent.json 的哪一组字段：
	// "fe" 是前端上线， "beDir" 是后端上线的目录模式（方案 B：独立配置）。
	ns string
	// mu 串行化同一节点的上线/回退，避免并发调用互相覆盖 _bak/_rbak 与记录。
	mu sync.Mutex
	// chunkMu 串行化同一节点上的分片写入，避免同一会话并发写乱序覆盖。
	chunkMu sync.Mutex
}

// New 构造前端上线的 Ops。
func New(w module.Whitelist, statePath string) *Ops {
	return &Ops{w: w, statePath: statePath, ns: "fe"}
}

// NewBeDir 构造后端上线目录模式的 Ops：复用同一套目录发布引擎，
// 但配置清单与保留数量读写 beDirConfigs / beDirBackupKeep。
func NewBeDir(w module.Whitelist, statePath string) *Ops {
	return &Ops{w: w, statePath: statePath, ns: "beDir"}
}

func (o *Ops) isBeDir() bool { return o.ns == "beDir" }

func (o *Ops) configsPtr(st *poll.State) *[]proto.FeConfigItem {
	if o.isBeDir() {
		return &st.BeDirConfigs
	}
	return &st.FeConfigs
}

func (o *Ops) keepOf(st poll.State) int {
	if o.isBeDir() {
		return st.BeDirBackupKeep
	}
	return st.FeBackupKeep
}

func (o *Ops) setKeep(st *poll.State, keep int) {
	if o.isBeDir() {
		st.BeDirBackupKeep = keep
		return
	}
	st.FeBackupKeep = keep
}

var stateMu sync.Mutex

// resolveTarget 校验目标父目录/目录名，并返回真实父目录、目标路径。
func (o *Ops) resolveTarget(parent, dir string) (string, string, error) {
	clean, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return "", "", err
	}
	g := guard.New(o.w)
	realParent, err := g.Resolve(clean, guard.Write)
	if err != nil {
		return "", "", err
	}
	info, err := os.Stat(realParent)
	if err != nil {
		return "", "", fmt.Errorf("读目标父目录失败: %w", err)
	}
	if !info.IsDir() {
		return "", "", errors.New("目标父目录不是目录")
	}
	target := filepath.Join(realParent, name)
	// 目标本身也要过 denyPaths（父目录通过不代表目标目录没被硬拒规则覆盖）。
	if _, err := g.ResolveForCreate(target); err != nil {
		return "", "", err
	}
	if ti, err := os.Lstat(target); err == nil {
		if ti.Mode()&os.ModeSymlink != 0 {
			return "", "", errors.New("目标目录是符号链接，拒绝操作")
		}
		if !ti.IsDir() {
			return "", "", errors.New("目标路径已存在且不是目录")
		}
	} else if !os.IsNotExist(err) {
		return "", "", fmt.Errorf("查目标目录失败: %w", err)
	}
	return realParent, target, nil
}

func ensureDirNoSymlink(p string) error {
	if info, err := os.Lstat(p); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("%s 已存在且不是普通目录", p)
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(p, 0o755); err != nil {
		return fmt.Errorf("建目录 %s 失败: %w", p, err)
	}
	return nil
}

type metaPaths struct {
	root    string
	staging string
	backups string
	records string
}

func metaPathsAt(realParent string) metaPaths {
	root := filepath.Join(realParent, fearchive.MetaDirName)
	return metaPaths{
		root:    root,
		staging: filepath.Join(root, "staging"),
		backups: filepath.Join(root, "backups"),
		records: filepath.Join(root, "records"),
	}
}

func (o *Ops) ensureMeta(realParent string) (metaPaths, error) {
	m := metaPathsAt(realParent)
	for _, d := range []string{m.root, m.staging, m.backups, m.records} {
		if err := ensureDirNoSymlink(d); err != nil {
			return metaPaths{}, err
		}
	}
	return m, nil
}

func cleanStaleStaging(staging string, before time.Time) {
	ents, err := os.ReadDir(staging)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(before) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(staging, e.Name()))
	}
}

func sessionDir(m metaPaths, session string) (string, error) {
	if err := fearchive.SafeSession(session); err != nil {
		return "", err
	}
	return filepath.Join(m.staging, session), nil
}

func (o *Ops) pkgPath(realParent, session string) (string, metaPaths, error) {
	m, err := o.ensureMeta(realParent)
	if err != nil {
		return "", metaPaths{}, err
	}
	sd, err := sessionDir(m, session)
	if err != nil {
		return "", metaPaths{}, err
	}
	return filepath.Join(sd, "pkg.zip"), m, nil
}

// ── 分片上传临时 zip ─────────────────────────

// UploadOpen 建上传会话与临时 zip 文件。
func (o *Ops) UploadOpen(ctx context.Context, in proto.FeUploadOpenIn) (proto.FeUploadOpenOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realParent, target, err := o.resolveTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeUploadOpenOut{}, err
	}
	m, err := o.ensureMeta(realParent)
	if err != nil {
		return proto.FeUploadOpenOut{}, err
	}
	if err := checkBackupOwnership(m, in.Dir); err != nil {
		return proto.FeUploadOpenOut{}, err
	}
	targetExists := false
	if ti, err := os.Lstat(target); err == nil {
		if !ti.IsDir() || ti.Mode()&os.ModeSymlink != 0 {
			return proto.FeUploadOpenOut{}, errors.New("目标路径已存在且不是普通目录")
		}
		targetExists = true
	} else if !os.IsNotExist(err) {
		return proto.FeUploadOpenOut{}, fmt.Errorf("查目标目录失败: %w", err)
	}
	// 上传入口先强校验备份：目标已存在时，当天历史副本必须存在且通过校验，
	// 否则直接拒绝上传（前端上线与后端目录上线共用这条规则）。
	backupCreated := false
	if targetExists {
		_, created, berr := o.ensureBackup(m, target, in.Dir, in.Session)
		if berr != nil {
			return proto.FeUploadOpenOut{}, berr
		}
		backupCreated = created
	}
	pkg, _, err := o.pkgPath(realParent, in.Session)
	if err != nil {
		return proto.FeUploadOpenOut{}, err
	}
	sd, err := sessionDir(m, in.Session)
	if err != nil {
		return proto.FeUploadOpenOut{}, err
	}
	if err := os.MkdirAll(filepath.Dir(pkg), 0o700); err != nil {
		return proto.FeUploadOpenOut{}, fmt.Errorf("建上传会话目录失败: %w", err)
	}
	// 清理一天前的残留上传会话（CP 异常退出/离线时 abort 可能没执行）。
	cleanStaleStaging(filepath.Join(filepath.Dir(filepath.Dir(pkg))), time.Now().Add(-24*time.Hour))
	f, err := os.OpenFile(pkg, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return proto.FeUploadOpenOut{}, fmt.Errorf("建临时 zip 失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return proto.FeUploadOpenOut{}, fmt.Errorf("关闭临时 zip 失败: %w", err)
	}
	if backupCreated {
		backupName := fearchive.BackupName(in.Dir, time.Now())
		if err := os.WriteFile(filepath.Join(sd, "backup-created"), []byte(backupName), 0o600); err != nil {
			return proto.FeUploadOpenOut{}, fmt.Errorf("记录备份创建标记失败: %w", err)
		}
	}
	return proto.FeUploadOpenOut{}, nil
}

// UploadChunk 往临时 zip 的 offset 写入一段。
func (o *Ops) UploadChunk(ctx context.Context, in proto.FeUploadChunkIn) (proto.FeUploadChunkOut, error) {
	o.chunkMu.Lock()
	defer o.chunkMu.Unlock()
	realParent, _, err := o.resolveTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeUploadChunkOut{}, err
	}
	pkg, _, err := o.pkgPath(realParent, in.Session)
	if err != nil {
		return proto.FeUploadChunkOut{}, err
	}
	if in.Offset < 0 {
		return proto.FeUploadChunkOut{}, errors.New("offset 不能为负")
	}
	data, err := base64.StdEncoding.DecodeString(in.Data)
	if err != nil {
		return proto.FeUploadChunkOut{}, errors.New("data 不是合法 base64")
	}
	if len(data) > MaxChunk {
		return proto.FeUploadChunkOut{}, fmt.Errorf("单次写入上限 %d 字节，收到 %d", MaxChunk, len(data))
	}
	if in.Offset > fearchive.MaxZipBytes || int64(len(data)) > fearchive.MaxZipBytes-in.Offset {
		return proto.FeUploadChunkOut{}, fmt.Errorf("zip 超过上限 %d MiB", fearchive.MaxZipBytes>>20)
	}
	f, err := os.OpenFile(pkg, os.O_WRONLY, 0o600)
	if err != nil {
		return proto.FeUploadChunkOut{}, fmt.Errorf("打开临时 zip 失败: %w", err)
	}
	defer f.Close()
	n, err := f.WriteAt(data, in.Offset)
	if err != nil {
		return proto.FeUploadChunkOut{}, fmt.Errorf("写临时 zip 失败: %w", err)
	}
	return proto.FeUploadChunkOut{Written: int64(n)}, nil
}

// UploadAbort 丢弃上传会话。
func (o *Ops) UploadAbort(ctx context.Context, in proto.FeUploadAbortIn) (proto.FeUploadAbortOut, error) {
	realParent, _, err := o.resolveTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeUploadAbortOut{}, err
	}
	m, err := o.ensureMeta(realParent)
	if err != nil {
		return proto.FeUploadAbortOut{}, err
	}
	sd, err := sessionDir(m, in.Session)
	if err != nil {
		return proto.FeUploadAbortOut{}, err
	}
	if err := os.RemoveAll(sd); err != nil {
		return proto.FeUploadAbortOut{}, fmt.Errorf("清理上传会话失败: %w", err)
	}
	return proto.FeUploadAbortOut{}, nil
}

// ── 上线 ────────────────────────────────────

// Deploy 校验 zip 后完成：tar.gz 备份 → mv 旧目录到 _bak → 解压并重命名 → 切换 → 裁剪副本 → 记录。
func (o *Ops) Deploy(ctx context.Context, in proto.FeDeployIn) (proto.FeDeployOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realParent, target, err := o.resolveTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	pkg, m, err := o.pkgPath(realParent, in.Session)
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	sd, _ := sessionDir(m, in.Session)
	defer func() { _ = os.RemoveAll(sd) }()

	st, err := os.Stat(pkg)
	if err != nil {
		return proto.FeDeployOut{}, fmt.Errorf("读临时 zip 失败（上传会话不存在？）: %w", err)
	}
	if st.Size() > fearchive.MaxZipBytes {
		return proto.FeDeployOut{}, fmt.Errorf("zip 超过上限 %d MiB", fearchive.MaxZipBytes>>20)
	}
	if in.ZipSize > 0 && st.Size() != in.ZipSize {
		return proto.FeDeployOut{}, fmt.Errorf("zip 大小不一致：期望 %d，实际 %d", in.ZipSize, st.Size())
	}
	sum, err := fileSHA256(pkg)
	if err != nil {
		return proto.FeDeployOut{}, err
	}
	if !strings.EqualFold(sum, in.SHA256) {
		return proto.FeDeployOut{}, fmt.Errorf("zip sha256 不一致：期望 %s，实际 %s", in.SHA256, sum)
	}

	plan, err := fearchive.InspectZip(pkg, in.Dir)
	if err != nil {
		return proto.FeDeployOut{}, err
	}

	now := time.Now()
	targetExists := false
	if ti, err := os.Lstat(target); err == nil {
		if !ti.IsDir() || ti.Mode()&os.ModeSymlink != 0 {
			return proto.FeDeployOut{}, errors.New("目标路径已存在且不是普通目录")
		}
		targetExists = true
	} else if !os.IsNotExist(err) {
		return proto.FeDeployOut{}, fmt.Errorf("查目标目录失败: %w", err)
	}
	if err := checkBackupOwnership(m, in.Dir); err != nil {
		return proto.FeDeployOut{}, err
	}

	backupCreated := false
	backupOut := ""
	if targetExists {
		name, created, err := o.ensureBackup(m, target, in.Dir, in.Session)
		if err != nil {
			return proto.FeDeployOut{}, err
		}
		backupOut = name
		backupCreated = created
		if !backupCreated {
			if b, rerr := os.ReadFile(filepath.Join(sd, "backup-created")); rerr == nil && strings.TrimSpace(string(b)) == name {
				backupCreated = true
			}
		}
	}

	// 10c: mv 前端包目录 -> .paw-fe/backups/<目录名>_bak（双重保障）。
	bakDir := filepath.Join(m.backups, in.Dir+"_bak")
	movedOld := false
	if targetExists {
		if err := os.RemoveAll(bakDir); err != nil {
			return proto.FeDeployOut{}, fmt.Errorf("清理旧 _bak 目录失败: %w", err)
		}
		if err := os.Rename(target, bakDir); err != nil {
			return proto.FeDeployOut{}, fmt.Errorf("移走当前前端目录失败: %w", err)
		}
		movedOld = true
	}
	restoreOld := func() error {
		if !movedOld {
			return nil
		}
		if err := os.RemoveAll(target); err != nil {
			return err
		}
		if err := os.Rename(bakDir, target); err != nil {
			return err
		}
		movedOld = false
		return nil
	}
	failDeploy := func(err error) (proto.FeDeployOut, error) {
		if rerr := restoreOld(); rerr != nil {
			return proto.FeDeployOut{}, fmt.Errorf("%v；回滚到 _bak 失败（_bak 保留在 %s）: %w", err, bakDir, rerr)
		}
		return proto.FeDeployOut{}, err
	}

	// 10d: 解压 zip；目录名不等于目标目录名时重命名，再切换为正式目录。
	extractDir := filepath.Join(sd, "extract")
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return failDeploy(fmt.Errorf("建解压目录失败: %w", err))
	}
	if err := fearchive.ExtractZip(pkg, extractDir, plan); err != nil {
		return failDeploy(err)
	}
	extracted := filepath.Join(extractDir, plan.TopDir)
	newPath := extracted
	renamed := plan.TopDir != in.Dir
	if renamed {
		newPath = filepath.Join(extractDir, in.Dir)
		if err := os.Rename(extracted, newPath); err != nil {
			return failDeploy(fmt.Errorf("重命名解压目录失败: %w", err))
		}
	}
	if err := os.Rename(newPath, target); err != nil {
		return failDeploy(fmt.Errorf("切换前端目录失败: %w", err))
	}

	if err := pruneBackups(m.backups, in.Dir, fearchive.NormalizeKeep(in.Keep)); err != nil {
		return failDeploy(err)
	}
	list, err := listBackups(m.backups, in.Dir)
	if err != nil {
		return failDeploy(err)
	}

	at := now.UTC().Format(time.RFC3339)
	rec := proto.FeRecord{
		Time:          at,
		Action:        "deploy",
		Operator:      in.Operator,
		ZipName:       in.ZipName,
		ZipSize:       st.Size(),
		ZipSHA256:     sum,
		Backup:        backupOut,
		BackupCreated: backupCreated,
		Message:       "上线成功",
	}
	if err := o.ensureConfig(o.statePath, realParent, in.Dir, in.Mark); err != nil {
		return failDeploy(fmt.Errorf("自动加入配置清单失败: %w", err))
	}
	if err := appendRecord(m.records, in.Dir, rec, func(rs *releaseRecord) {
		rs.CurrentZipName = in.ZipName
		rs.CurrentZipSHA256 = sum
		rs.CurrentAt = at
	}); err != nil {
		return failDeploy(err)
	}

	removed := append([]string{}, plan.RemovedDirs...)
	removed = append(removed, plan.JunkFiles...)
	return proto.FeDeployOut{
		Target:        target,
		ZipName:       in.ZipName,
		ZipSHA256:     sum,
		ZipSize:       st.Size(),
		TopDir:        plan.TopDir,
		Renamed:       renamed,
		Removed:       removed,
		Backup:        backupOut,
		BackupCreated: backupCreated,
		Backups:       list,
		At:            at,
	}, nil
}

// ── 回退 ────────────────────────────────────

// Rollback 只用最新一份历史副本回退；只允许回退到上一个版本。
func (o *Ops) Rollback(ctx context.Context, in proto.FeRollbackIn) (proto.FeRollbackOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realParent, target, err := o.resolveTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	m, err := o.ensureMeta(realParent)
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	if in.Backup == "" || filepath.Base(in.Backup) != in.Backup || !fearchive.IsBackupOf(in.Backup, in.Dir) {
		return proto.FeRollbackOut{}, fmt.Errorf("副本名 %q 不是 %s 的历史副本", in.Backup, in.Dir)
	}
	list, err := listBackups(m.backups, in.Dir)
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	if len(list) == 0 {
		return proto.FeRollbackOut{}, errors.New("没有可回退的历史副本")
	}
	if !isGeneratedBackup(m, in.Dir, list[0].Name) {
		return proto.FeRollbackOut{}, fmt.Errorf("备份文件已存在（非mcp生成）: %s", list[0].Name)
	}
	if list[0].Name != in.Backup {
		return proto.FeRollbackOut{}, fmt.Errorf("只能回退到上一个版本，最新历史副本是 %s", list[0].Name)
	}
	backupPath := filepath.Join(m.backups, in.Backup)
	if _, err := fearchive.VerifyTarGz(backupPath, in.Dir); err != nil {
		return proto.FeRollbackOut{}, fmt.Errorf("历史副本校验失败，无法回退: %w", err)
	}

	session, err := newSession()
	if err != nil {
		return proto.FeRollbackOut{}, err
	}
	sd := filepath.Join(m.staging, session)
	extractDir := filepath.Join(sd, "extract")
	if err := os.MkdirAll(extractDir, 0o755); err != nil {
		return proto.FeRollbackOut{}, fmt.Errorf("建回退临时目录失败: %w", err)
	}
	defer func() { _ = os.RemoveAll(sd) }()

	targetExists := false
	if ti, err := os.Lstat(target); err == nil {
		if !ti.IsDir() || ti.Mode()&os.ModeSymlink != 0 {
			return proto.FeRollbackOut{}, errors.New("目标路径已存在且不是普通目录")
		}
		targetExists = true
	} else if !os.IsNotExist(err) {
		return proto.FeRollbackOut{}, fmt.Errorf("查目标目录失败: %w", err)
	}

	// 11b: mv 当前前端目录 -> .paw-fe/backups/<目录名>_rbak。
	rbDir := filepath.Join(m.backups, in.Dir+"_rbak")
	movedCurrent := false
	if targetExists {
		if err := os.RemoveAll(rbDir); err != nil {
			return proto.FeRollbackOut{}, fmt.Errorf("清理旧 _rbak 目录失败: %w", err)
		}
		if err := os.Rename(target, rbDir); err != nil {
			return proto.FeRollbackOut{}, fmt.Errorf("移走当前前端目录失败: %w", err)
		}
		movedCurrent = true
	}
	restoreCurrent := func() error {
		if !movedCurrent {
			return nil
		}
		if err := os.RemoveAll(target); err != nil {
			return err
		}
		if err := os.Rename(rbDir, target); err != nil {
			return err
		}
		movedCurrent = false
		return nil
	}
	failRollback := func(err error) (proto.FeRollbackOut, error) {
		if rerr := restoreCurrent(); rerr != nil {
			return proto.FeRollbackOut{}, fmt.Errorf("%v；回滚到 _rbak 失败（_rbak 保留在 %s）: %w", err, rbDir, rerr)
		}
		return proto.FeRollbackOut{}, err
	}

	// 11c: 由上一个版本的历史副本解压生成新的前端包目录。
	if _, err := fearchive.ExtractTarGz(backupPath, extractDir, in.Dir); err != nil {
		return failRollback(fmt.Errorf("解压历史副本失败: %w", err))
	}
	extracted := filepath.Join(extractDir, in.Dir)
	if err := os.Rename(extracted, target); err != nil {
		return failRollback(fmt.Errorf("切换回退目录失败: %w", err))
	}

	at := time.Now().UTC().Format(time.RFC3339)
	if err := appendRecord(m.records, in.Dir, proto.FeRecord{
		Time:     at,
		Action:   "rollback",
		Operator: in.Operator,
		Backup:   in.Backup,
		Message:  "回退到 " + in.Backup,
	}, func(rs *releaseRecord) {
		rs.CurrentZipName = ""
		rs.CurrentZipSHA256 = ""
		rs.CurrentAt = at
	}); err != nil {
		return failRollback(err)
	}
	list, err = listBackups(m.backups, in.Dir)
	if err != nil {
		return failRollback(err)
	}
	return proto.FeRollbackOut{Target: target, Backup: in.Backup, Backups: list, At: at}, nil
}

// ── 状态 ────────────────────────────────────

// State 返回当前版本、历史副本、保留数量与上线记录。
func (o *Ops) State(ctx context.Context, in proto.FeStateIn) (proto.FeStateOut, error) {
	realParent, target, err := o.resolveTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeStateOut{}, err
	}
	m := metaPathsAt(realParent)
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.FeStateOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	rs, err := loadRelease(m.records, in.Dir)
	if err != nil {
		return proto.FeStateOut{}, err
	}
	list, err := listBackups(m.backups, in.Dir)
	if err != nil {
		return proto.FeStateOut{}, err
	}
	cur := proto.FeCurrent{
		ZipName:   rs.CurrentZipName,
		ZipSHA256: rs.CurrentZipSHA256,
		At:        rs.CurrentAt,
	}
	if ti, err := os.Lstat(target); err == nil && ti.IsDir() && ti.Mode()&os.ModeSymlink == 0 {
		cur.Exists = true
	}
	latest := ""
	if len(list) > 0 {
		latest = list[0].Name
	}
	recs := rs.Records
	if recs == nil {
		recs = []proto.FeRecord{}
	}
	return proto.FeStateOut{
		Path:         realParent,
		Dir:          in.Dir,
		Target:       target,
		Current:      cur,
		Backups:      list,
		LatestBackup: latest,
		Keep:         fearchive.NormalizeKeep(o.keepOf(st)),
		Records:      recs,
	}, nil
}

// ── 保留数量设置 ────────────────────────────

// SettingsGet 读这台主机的历史副本保留数量。
func (o *Ops) SettingsGet(ctx context.Context, in proto.FeSettingsIn) (proto.FeSettingsOut, error) {
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.FeSettingsOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	return proto.FeSettingsOut{Keep: fearchive.NormalizeKeep(o.keepOf(st))}, nil
}

// SettingsSet 写回 agent.json 的 feBackupKeep（1~50）。
func (o *Ops) SettingsSet(ctx context.Context, in proto.FeSettingsSetIn) (proto.FeSettingsOut, error) {
	if in.Keep < 1 || in.Keep > fearchive.MaxKeep {
		return proto.FeSettingsOut{}, fmt.Errorf("保留数量必须在 1~%d 之间", fearchive.MaxKeep)
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.FeSettingsOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	o.setKeep(&st, in.Keep)
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.FeSettingsOut{}, fmt.Errorf("保存保留数量失败: %w", err)
	}
	return proto.FeSettingsOut{Keep: in.Keep}, nil
}

// ── 目标配置清单（存在主机 agent.json 的 feConfigs）──

// ConfigList 列出这台主机的目标配置。
func (o *Ops) ConfigList(ctx context.Context, in proto.FeConfigListIn) (proto.FeConfigListOut, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.FeConfigListOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	items := *o.configsPtr(&st)
	if items == nil {
		items = []proto.FeConfigItem{}
	}
	return proto.FeConfigListOut{Items: items}, nil
}

func normalizeMark(mark string, required bool) (string, error) {
	m := strings.TrimSpace(mark)
	if m == "" {
		if required {
			return "", errors.New("标识不能为空")
		}
		return "", nil
	}
	if len([]rune(m)) > 64 {
		return "", errors.New("标识不能超过 64 字")
	}
	return m, nil
}

func markConflict(items []proto.FeConfigItem, mark, excludeID string) bool {
	if mark == "" {
		return false
	}
	for i := range items {
		if items[i].ID != excludeID && items[i].Mark != "" && strings.EqualFold(items[i].Mark, mark) {
			return true
		}
	}
	return false
}

// ConfigPut 新增或修改一条配置；同一 path+dir 已存在时更新已有项。
// 显式新增/编辑要求标识非空；自动入清单场景允许空标识保留旧值。
func (o *Ops) ConfigPut(ctx context.Context, in proto.FeConfigPutIn) (proto.FeConfigPutOut, error) {
	cleanPath, dir, err := fearchive.CheckTarget(in.Path, in.Dir)
	if err != nil {
		return proto.FeConfigPutOut{}, err
	}
	if real, rerr := filepath.EvalSymlinks(cleanPath); rerr == nil {
		cleanPath = real
	}
	note := strings.TrimSpace(in.Note)
	if len([]rune(note)) > 500 {
		return proto.FeConfigPutOut{}, errors.New("备注不能超过 500 字")
	}
	mark, err := normalizeMark(in.Mark, false)
	if err != nil {
		return proto.FeConfigPutOut{}, err
	}

	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.FeConfigPutOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	items := o.configsPtr(&st)
	if in.ID == "" {
		for i := range *items {
			if (*items)[i].Path == cleanPath && (*items)[i].Dir == dir {
				if mark != "" && !strings.EqualFold(mark, (*items)[i].Mark) && markConflict(*items, mark, (*items)[i].ID) {
					return proto.FeConfigPutOut{}, errors.New("标识已存在")
				}
				changed := false
				if note != (*items)[i].Note {
					(*items)[i].Note = note
					changed = true
				}
				if mark != "" && !strings.EqualFold(mark, (*items)[i].Mark) {
					(*items)[i].Mark = mark
					changed = true
				}
				if changed {
					(*items)[i].UpdatedAt = now
					if err := poll.SaveState(o.statePath, st); err != nil {
						return proto.FeConfigPutOut{}, fmt.Errorf("保存配置失败: %w", err)
					}
				}
				return proto.FeConfigPutOut{Item: (*items)[i]}, nil
			}
		}
		if mark == "" {
			return proto.FeConfigPutOut{}, errors.New("标识不能为空")
		}
		if markConflict(*items, mark, "") {
			return proto.FeConfigPutOut{}, errors.New("标识已存在")
		}
		id, err := newConfigID()
		if err != nil {
			return proto.FeConfigPutOut{}, err
		}
		item := proto.FeConfigItem{ID: id, Mark: mark, Path: cleanPath, Dir: dir, Note: note, CreatedAt: now, UpdatedAt: now}
		*items = append(*items, item)
		if err := poll.SaveState(o.statePath, st); err != nil {
			return proto.FeConfigPutOut{}, fmt.Errorf("保存配置失败: %w", err)
		}
		return proto.FeConfigPutOut{Item: item}, nil
	}

	if mark == "" {
		return proto.FeConfigPutOut{}, errors.New("标识不能为空")
	}
	for i := range *items {
		if (*items)[i].ID != in.ID {
			continue
		}
		for j := range *items {
			if j != i && (*items)[j].Path == cleanPath && (*items)[j].Dir == dir {
				return proto.FeConfigPutOut{}, errors.New("相同目标父目录与目录名的配置已存在")
			}
		}
		if markConflict(*items, mark, in.ID) {
			return proto.FeConfigPutOut{}, errors.New("标识已存在")
		}
		(*items)[i].Path = cleanPath
		(*items)[i].Dir = dir
		(*items)[i].Mark = mark
		(*items)[i].Note = note
		(*items)[i].UpdatedAt = now
		if err := poll.SaveState(o.statePath, st); err != nil {
			return proto.FeConfigPutOut{}, fmt.Errorf("保存配置失败: %w", err)
		}
		return proto.FeConfigPutOut{Item: (*items)[i]}, nil
	}
	return proto.FeConfigPutOut{}, errors.New("配置不存在")
}

// ConfigDelete 删除一条配置。
func (o *Ops) ConfigDelete(ctx context.Context, in proto.FeConfigDeleteIn) (proto.FeConfigDeleteOut, error) {
	if strings.TrimSpace(in.ID) == "" {
		return proto.FeConfigDeleteOut{}, errors.New("缺少配置 id")
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.FeConfigDeleteOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	idx := -1
	for i := range *o.configsPtr(&st) {
		if (*o.configsPtr(&st))[i].ID == in.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return proto.FeConfigDeleteOut{}, errors.New("配置不存在")
	}
	(*o.configsPtr(&st)) = append((*o.configsPtr(&st))[:idx], (*o.configsPtr(&st))[idx+1:]...)
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.FeConfigDeleteOut{}, fmt.Errorf("保存配置失败: %w", err)
	}
	return proto.FeConfigDeleteOut{OK: true}, nil
}

// ensureConfig 上线成功后把目标默认加入配置清单（已存在则保留空标识或更新非空标识）。
func (o *Ops) ensureConfig(statePath, parent, dir, mark string) error {
	if statePath == "" {
		return nil
	}
	cleanPath, name, err := fearchive.CheckTarget(parent, dir)
	if err != nil {
		return err
	}
	mark, err = normalizeMark(mark, false)
	if err != nil {
		return err
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(statePath)
	if err != nil {
		return fmt.Errorf("读 agent 配置失败: %w", err)
	}
	items := o.configsPtr(&st)
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range *items {
		if (*items)[i].Path == cleanPath && (*items)[i].Dir == name {
			if mark != "" && !strings.EqualFold(mark, (*items)[i].Mark) {
				if markConflict(*items, mark, (*items)[i].ID) {
					return errors.New("标识已存在")
				}
				(*items)[i].Mark = mark
				(*items)[i].UpdatedAt = now
				if err := poll.SaveState(statePath, st); err != nil {
					return fmt.Errorf("保存配置失败: %w", err)
				}
			}
			return nil
		}
	}
	if mark != "" && markConflict(*items, mark, "") {
		return errors.New("标识已存在")
	}
	id, err := newConfigID()
	if err != nil {
		return err
	}
	*items = append(*items, proto.FeConfigItem{ID: id, Mark: mark, Path: cleanPath, Dir: name, CreatedAt: now, UpdatedAt: now})
	if err := poll.SaveState(statePath, st); err != nil {
		return fmt.Errorf("保存配置失败: %w", err)
	}
	return nil
}

func newConfigID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成配置 id 失败: %w", err)
	}
	return "cfg_" + hex.EncodeToString(b), nil
}

func newSession() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成会话 id 失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// checkBackupOwnership 拒绝备份目录里的非 MCP 生成文件（例如手工放入的未来日期
// 文件），避免它们占据“最新副本”或被 prune 误删。
func checkBackupOwnership(m metaPaths, dir string) error {
	existing, err := listBackups(m.backups, dir)
	if err != nil {
		return err
	}
	for _, b := range existing {
		if !isGeneratedBackup(m, dir, b.Name) {
			return fmt.Errorf("备份文件已存在（非mcp生成）: %s", b.Name)
		}
	}
	return nil
}

// ensureBackup 确保当天历史副本存在且通过校验；不存在时用 tar.gz 打包当前目录。
// 返回副本名与本次是否新建。调用方已确认 target 是普通目录。
func (o *Ops) ensureBackup(m metaPaths, target, dir, session string) (string, bool, error) {
	now := time.Now()
	backupName := fearchive.BackupName(dir, now)
	backupPath := filepath.Join(m.backups, backupName)
	if _, err := os.Lstat(backupPath); err == nil {
		// 当天副本已存在：不覆盖，但必须先确认它可读。
		n, err := fearchive.VerifyTarGz(backupPath, dir)
		if err != nil {
			return "", false, fmt.Errorf("当天历史副本 %s 校验失败，拒绝上线: %w", backupName, err)
		}
		if n == 0 {
			return "", false, fmt.Errorf("当天历史副本 %s 为空，拒绝上线", backupName)
		}
		return backupName, false, nil
	} else if !os.IsNotExist(err) {
		return "", false, fmt.Errorf("查历史副本失败: %w", err)
	}
	tmpBak := filepath.Join(m.backups, ".tmp-bak-"+session+".tar.gz")
	defer func() { _ = os.Remove(tmpBak) }()
	wantCount, err := fearchive.TarGzDir(target, tmpBak, dir)
	if err != nil {
		return "", false, fmt.Errorf("备份当前前端目录失败: %w", err)
	}
	gotCount, err := fearchive.VerifyTarGz(tmpBak, dir)
	if err != nil {
		return "", false, fmt.Errorf("历史副本校验失败: %w", err)
	}
	if gotCount != wantCount {
		return "", false, fmt.Errorf("历史副本条目数不符：打包 %d，校验 %d", wantCount, gotCount)
	}
	if err := os.Rename(tmpBak, backupPath); err != nil {
		return "", false, fmt.Errorf("落盘历史副本失败: %w", err)
	}
	if err := markBackupGenerated(m.backups, backupName); err != nil {
		_ = os.Remove(backupPath)
		return "", false, fmt.Errorf("记录历史副本生成信息失败: %w", err)
	}
	return backupName, true, nil
}

// ── 历史副本与记录 ──────────────────────────

func listBackups(backupsDir, dir string) ([]proto.FeBackup, error) {
	entries, err := os.ReadDir(backupsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []proto.FeBackup{}, nil
		}
		return nil, fmt.Errorf("列历史副本失败: %w", err)
	}
	out := []proto.FeBackup{}
	for _, e := range entries {
		name := e.Name()
		if !fearchive.IsBackupOf(name, dir) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, proto.FeBackup{
			Name:    name,
			Size:    info.Size(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

const backupManifestName = ".mcp-backups"

func loadGeneratedBackups(backupsDir string) map[string]bool {
	out := map[string]bool{}
	b, err := os.ReadFile(filepath.Join(backupsDir, backupManifestName))
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out[line] = true
		}
	}
	return out
}

func markBackupGenerated(backupsDir, name string) error {
	m := loadGeneratedBackups(backupsDir)
	m[name] = true
	return writeGeneratedBackups(backupsDir, m)
}

func writeGeneratedBackups(backupsDir string, m map[string]bool) error {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	tmp := filepath.Join(backupsDir, ".tmp-manifest-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	body := strings.Join(names, "\n")
	if body != "" {
		body += "\n"
	}
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(backupsDir, backupManifestName)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func isGeneratedBackup(m metaPaths, dir, name string) bool {
	if loadGeneratedBackups(m.backups)[name] {
		return true
	}
	// 兼容升级前已有的副本：上线/回退记录里出现过的备份名视为 MCP 生成。
	rs, err := loadRelease(m.records, dir)
	if err != nil {
		return false
	}
	for _, r := range rs.Records {
		if r.Backup == name {
			return true
		}
	}
	return false
}

func pruneBackups(backupsDir, dir string, keep int) error {
	list, err := listBackups(backupsDir, dir)
	if err != nil {
		return err
	}
	for i := keep; i < len(list); i++ {
		p := filepath.Join(backupsDir, list[i].Name)
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("清理旧历史副本失败: %w", err)
		}
	}
	// 清单只保留仍存在的副本名，避免长期运行后无限增长。
	if gen := loadGeneratedBackups(backupsDir); len(gen) > 0 {
		keepSet := make(map[string]bool, len(list))
		for _, b := range list[:minInt(keep, len(list))] {
			keepSet[b.Name] = true
		}
		changed := false
		for n := range gen {
			if !keepSet[n] {
				delete(gen, n)
				changed = true
			}
		}
		if changed {
			if err := writeGeneratedBackups(backupsDir, gen); err != nil {
				return fmt.Errorf("更新历史副本清单失败: %w", err)
			}
		}
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

type releaseRecord struct {
	CurrentZipName   string           `json:"currentZipName,omitempty"`
	CurrentZipSHA256 string           `json:"currentZipSha256,omitempty"`
	CurrentAt        string           `json:"currentAt,omitempty"`
	Records          []proto.FeRecord `json:"records,omitempty"`
}

func recordPath(recordsDir, dir string) string {
	return filepath.Join(recordsDir, dir+".json")
}

func loadRelease(recordsDir, dir string) (releaseRecord, error) {
	b, err := os.ReadFile(recordPath(recordsDir, dir))
	if os.IsNotExist(err) {
		return releaseRecord{}, nil
	}
	if err != nil {
		return releaseRecord{}, fmt.Errorf("读上线记录失败: %w", err)
	}
	var rs releaseRecord
	if err := json.Unmarshal(b, &rs); err != nil {
		return releaseRecord{}, fmt.Errorf("上线记录损坏: %w", err)
	}
	return rs, nil
}

func appendRecord(recordsDir, dir string, rec proto.FeRecord, update func(*releaseRecord)) error {
	rs, err := loadRelease(recordsDir, dir)
	if err != nil {
		return err
	}
	rs.Records = append([]proto.FeRecord{rec}, rs.Records...)
	if len(rs.Records) > 100 {
		rs.Records = rs.Records[:100]
	}
	if update != nil {
		update(&rs)
	}
	b, err := json.MarshalIndent(rs, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化上线记录失败: %w", err)
	}
	dirPath := filepath.Dir(recordPath(recordsDir, dir))
	tmp, err := os.CreateTemp(dirPath, ".fe-record-*.json")
	if err != nil {
		return fmt.Errorf("建记录临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("写上线记录失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("关闭上线记录失败: %w", err)
	}
	if err := os.Rename(tmpName, recordPath(recordsDir, dir)); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("落盘上线记录失败: %w", err)
	}
	return nil
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("打开 zip 失败: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("算 zip sha256 失败: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
