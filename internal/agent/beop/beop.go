// Package beop 是"后端上线"单文件模式的节点侧引擎：配置清单、停/启进程脚本、
// 历史备份（文件名_yyyymmdd）、大小波动校验、原子替换、回退与失败补偿。
//
// 配置清单与保留数量保存在 agent.json（beFileConfigs / beFileBackupKeep）；
// 上传暂存、备份生成清单与上线记录放在目标目录下的 .paw-be/；CP 不落库。
package beop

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
	"strings"
	"sync"
	"time"

	"paw/internal/agent/guard"
	"paw/internal/agent/poll"
	"paw/internal/agent/procscript"
	"paw/internal/module"
	"paw/internal/proto"
)

const (
	// MaxChunk 是单次写入临时文件的上限（base64 前的字节数）。
	MaxChunk = 1 << 20
	// MaxFileBytes 是单文件上传大小上限。
	MaxFileBytes = 256 << 20
	// DefaultKeep 是历史备份默认保留数量。
	DefaultKeep = 5
	// MaxKeep 是保留数量上限。
	MaxKeep = 50

	metaDirName = ".paw-be"
)

// AlertMarker 标记"二次启动仍失败"的重要告警，控制台据此在事件菜单标为重要。
const AlertMarker = "【重要告警】"

// Ops 用一份白名单与 agent.json 路径执行单文件上线操作。
type Ops struct {
	w         module.Whitelist
	statePath string
	mu        sync.Mutex
	chunkMu   sync.Mutex
	// runner 可在测试中注入；默认用 bash 执行相对脚本路径，工作目录为目标路径。
	runner func(ctx context.Context, dir, script string) (string, error)
}

// New 构造单文件上线 Ops。
func New(w module.Whitelist, statePath string) *Ops {
	return &Ops{w: w, statePath: statePath, runner: runBashScript}
}

var stateMu sync.Mutex

func normalizeKeep(k int) int {
	if k <= 0 {
		return DefaultKeep
	}
	if k > MaxKeep {
		return MaxKeep
	}
	return k
}

func newID(prefix string, n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("生成 %s 失败: %w", prefix, err)
	}
	return prefix + hex.EncodeToString(b), nil
}

func validateFileName(name string) error {
	if name == "" {
		return errors.New("文件名不能为空")
	}
	if name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return errors.New("文件名只能是单个文件名，不能带目录")
	}
	return nil
}

func cleanScriptName(s string) (string, error) {
	return procscript.CleanScriptName(s)
}

func (o *Ops) resolveDir(path string) (string, error) {
	g := guard.New(o.w)
	real, err := g.Resolve(path, guard.Write)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", fmt.Errorf("读目标路径失败: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("目标路径不是目录")
	}
	return real, nil
}

func (o *Ops) resolveTarget(path, fileName string) (string, string, error) {
	if err := validateFileName(fileName); err != nil {
		return "", "", err
	}
	realDir, err := o.resolveDir(path)
	if err != nil {
		return "", "", err
	}
	g := guard.New(o.w)
	target, err := g.ResolveForCreate(filepath.Join(realDir, fileName))
	if err != nil {
		return "", "", err
	}
	return realDir, target, nil
}

func checkWithin(dir, p string) error {
	return procscript.CheckWithin(dir, p)
}

func (o *Ops) checkScript(realDir, script string) (string, error) {
	clean, err := cleanScriptName(script)
	if err != nil {
		return "", err
	}
	full := filepath.Join(realDir, filepath.FromSlash(clean))
	if err := checkWithin(realDir, full); err != nil {
		return "", err
	}
	info, err := os.Lstat(full)
	if err != nil {
		return "", fmt.Errorf("脚本不存在或不可读: %s: %w", clean, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("脚本必须是目标路径下的普通文件: %s", clean)
	}
	real, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", fmt.Errorf("解析脚本路径失败: %w", err)
	}
	if err := checkWithin(realDir, real); err != nil {
		return "", fmt.Errorf("脚本真实路径跳出目标路径: %s", clean)
	}
	return clean, nil
}

// ── 脚本执行 ────────────────────────────────

func runBashScript(ctx context.Context, dir, script string) (string, error) {
	out, _, err := procscript.RunBash(ctx, dir, script)
	return out, err
}

// stopScriptBenign 判断停进程脚本的失败是否属于"进程不存在"。
func stopScriptBenign(output string, err error) bool {
	return procscript.StopScriptBenign(output, err)
}

func (o *Ops) runStop(ctx context.Context, dir, script string) (string, error) {
	out, err := o.runner(ctx, dir, script)
	if err == nil || stopScriptBenign(out, err) {
		return out, nil
	}
	return out, fmt.Errorf("停进程脚本失败: %v（输出：%s）", err, strings.TrimSpace(out))
}

func (o *Ops) runStart(ctx context.Context, dir, script string) (string, error) {
	out, err := o.runner(ctx, dir, script)
	if err != nil {
		return out, fmt.Errorf("启动进程脚本失败: %v（输出：%s）", err, strings.TrimSpace(out))
	}
	return out, nil
}

// ── 元数据路径 ──────────────────────────────

type metaPaths struct {
	root    string
	staging string
	records string
}

func metaPathsAt(realDir string) metaPaths {
	root := filepath.Join(realDir, metaDirName)
	return metaPaths{root: root, staging: filepath.Join(root, "staging"), records: filepath.Join(root, "records")}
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
	if err := os.MkdirAll(p, 0o700); err != nil {
		return fmt.Errorf("建目录 %s 失败: %w", p, err)
	}
	return nil
}

func (o *Ops) ensureMeta(realDir string) (metaPaths, error) {
	m := metaPathsAt(realDir)
	for _, d := range []string{m.root, m.staging, m.records} {
		if err := ensureDirNoSymlink(d); err != nil {
			return metaPaths{}, err
		}
	}
	return m, nil
}

func validateSession(s string) error {
	if s == "" || len(s) > 64 {
		return errors.New("非法上传会话 id")
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return errors.New("非法上传会话 id")
		}
	}
	return nil
}

func sessionDir(m metaPaths, session string) (string, error) {
	if err := validateSession(session); err != nil {
		return "", err
	}
	return filepath.Join(m.staging, session), nil
}

type sessionMeta struct {
	Session          string `json:"session"`
	Path             string `json:"path"`
	FileName         string `json:"fileName"`
	StopScript       string `json:"stopScript"`
	StartScript      string `json:"startScript"`
	ConfigID         string `json:"configId,omitempty"`
	Mark             string `json:"mark,omitempty"`
	ExpectedSize     int64  `json:"expectedSize"`
	OldExists        bool   `json:"oldExists"`
	OldSize          int64  `json:"oldSize"`
	OldMode          uint32 `json:"oldMode,omitempty"`
	BackupName       string `json:"backupName,omitempty"`
	BackupCreated    bool   `json:"backupCreated,omitempty"`
	OldMovedToBackup bool   `json:"oldMovedToBackup,omitempty"`
	OldMovedToBak    bool   `json:"oldMovedToBak,omitempty"`
	Stopped          bool   `json:"stopped,omitempty"`
}

func loadSessionMeta(sd string) (sessionMeta, error) {
	b, err := os.ReadFile(filepath.Join(sd, "meta.json"))
	if err != nil {
		return sessionMeta{}, fmt.Errorf("上传会话不存在或已失效: %w", err)
	}
	var sm sessionMeta
	if err := json.Unmarshal(b, &sm); err != nil {
		return sessionMeta{}, fmt.Errorf("上传会话元数据损坏: %w", err)
	}
	return sm, nil
}

func saveSessionMeta(sd string, sm sessionMeta) error {
	b, err := json.Marshal(sm)
	if err != nil {
		return err
	}
	tmp := filepath.Join(sd, "meta.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("写会话元数据失败: %w", err)
	}
	return os.Rename(tmp, filepath.Join(sd, "meta.json"))
}

// ── 备份生成清单与记录 ──────────────────────

type backupManifest struct {
	Generated []string `json:"generated"`
}

func manifestPath(recordsDir, fileName string) string {
	return filepath.Join(recordsDir, fileName+".backups.json")
}

func loadManifest(recordsDir, fileName string) (backupManifest, error) {
	b, err := os.ReadFile(manifestPath(recordsDir, fileName))
	if err != nil {
		if os.IsNotExist(err) {
			return backupManifest{}, nil
		}
		return backupManifest{}, fmt.Errorf("读备份清单失败: %w", err)
	}
	var m backupManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return backupManifest{}, fmt.Errorf("备份清单损坏: %w", err)
	}
	return m, nil
}

func saveManifest(recordsDir, fileName string, m backupManifest) error {
	if err := os.MkdirAll(recordsDir, 0o700); err != nil {
		return err
	}
	sort.Slice(m.Generated, func(i, j int) bool { return m.Generated[i] > m.Generated[j] })
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := manifestPath(recordsDir, fileName) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, manifestPath(recordsDir, fileName))
}

func isGeneratedBackup(m backupManifest, name string) bool {
	for _, n := range m.Generated {
		if n == name {
			return true
		}
	}
	return false
}

func markGenerated(recordsDir, fileName, backupName string) error {
	m, err := loadManifest(recordsDir, fileName)
	if err != nil {
		return err
	}
	if !isGeneratedBackup(m, backupName) {
		m.Generated = append(m.Generated, backupName)
	}
	return saveManifest(recordsDir, fileName, m)
}

func unmarkGenerated(recordsDir, fileName, backupName string) error {
	m, err := loadManifest(recordsDir, fileName)
	if err != nil {
		return err
	}
	out := m.Generated[:0]
	for _, n := range m.Generated {
		if n != backupName {
			out = append(out, n)
		}
	}
	m.Generated = out
	return saveManifest(recordsDir, fileName, m)
}

func backupNameFor(fileName string, now time.Time) string {
	return fileName + "_" + now.Format("20060102")
}

func listBackups(realDir string, m backupManifest) []proto.BeFileBackup {
	out := []proto.BeFileBackup{}
	for _, name := range m.Generated {
		if name == "" || strings.ContainsAny(name, `/\`) {
			continue
		}
		p := filepath.Join(realDir, name)
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, proto.BeFileBackup{
			Name:    name,
			Size:    info.Size(),
			ModTime: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out
}

func pruneBackups(realDir string, m *backupManifest, keep int) error {
	keep = normalizeKeep(keep)
	if len(m.Generated) <= keep {
		return nil
	}
	sort.Slice(m.Generated, func(i, j int) bool { return m.Generated[i] > m.Generated[j] })
	for _, name := range m.Generated[keep:] {
		if name != "" && !strings.ContainsAny(name, `/\`) {
			_ = os.Remove(filepath.Join(realDir, name))
		}
	}
	m.Generated = m.Generated[:keep]
	return nil
}

type fileRecord struct {
	CurrentSize int64                `json:"currentSize,omitempty"`
	CurrentMod  string               `json:"currentModTime,omitempty"`
	Records     []proto.BeFileRecord `json:"records,omitempty"`
}

func recordPath(recordsDir, fileName string) string {
	return filepath.Join(recordsDir, fileName+".json")
}

func loadRecord(recordsDir, fileName string) (fileRecord, error) {
	b, err := os.ReadFile(recordPath(recordsDir, fileName))
	if err != nil {
		if os.IsNotExist(err) {
			return fileRecord{}, nil
		}
		return fileRecord{}, fmt.Errorf("读上线记录失败: %w", err)
	}
	var r fileRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return fileRecord{}, fmt.Errorf("上线记录损坏: %w", err)
	}
	return r, nil
}

func saveRecord(recordsDir, fileName string, r fileRecord) error {
	if len(r.Records) > 100 {
		r.Records = r.Records[:100]
	}
	if err := os.MkdirAll(recordsDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := recordPath(recordsDir, fileName) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, recordPath(recordsDir, fileName))
}

func appendRecord(recordsDir, fileName string, rec proto.BeFileRecord, size int64, mod string) error {
	r, err := loadRecord(recordsDir, fileName)
	if err != nil {
		return err
	}
	r.Records = append([]proto.BeFileRecord{rec}, r.Records...)
	r.CurrentSize = size
	r.CurrentMod = mod
	return saveRecord(recordsDir, fileName, r)
}

// ── 文件工具 ────────────────────────────────

func statRegular(p string) (bool, int64, time.Time, error) {
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return false, 0, time.Time{}, nil
		}
		return false, 0, time.Time{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, 0, time.Time{}, errors.New("目标是符号链接，拒绝操作")
	}
	if !info.Mode().IsRegular() {
		return false, 0, time.Time{}, errors.New("目标不是普通文件")
	}
	return true, info.Size(), info.ModTime(), nil
}

func copyFile(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("源文件不是普通文件: %s", src)
	}
	if di, err := os.Lstat(dst); err == nil {
		if di.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("目标文件是符号链接，拒绝写入: %s", dst)
		}
		if di.IsDir() {
			return fmt.Errorf("目标路径是目录: %s", dst)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, info.Mode().Perm())
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func removeIfExists(p string) error {
	info, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s 是符号链接，拒绝覆盖", p)
	}
	if info.IsDir() {
		return fmt.Errorf("%s 是目录，拒绝覆盖", p)
	}
	return os.Remove(p)
}

func checkSizeDelta(oldSize, newSize int64) error {
	if oldSize < 0 || newSize < 0 {
		return errors.New("文件大小不能为负")
	}
	if oldSize == 0 {
		if newSize == 0 {
			return nil
		}
		return fmt.Errorf("原文件大小为 0，新文件 %d 字节，无法通过 30%% 波动校验", newSize)
	}
	diff := newSize - oldSize
	if diff < 0 {
		diff = -diff
	}
	if diff*100 > oldSize*30 {
		return fmt.Errorf("文件大小波动超过 30%%：原 %d 字节，新 %d 字节", oldSize, newSize)
	}
	return nil
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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

func markConflict(items []proto.BeFileConfig, mark, excludeID string) bool {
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

func (o *Ops) validateConfigInput(path, fileName, stopScript, startScript, note string) (realDir, cleanStop, cleanStart, cleanNote string, err error) {
	if err := validateFileName(fileName); err != nil {
		return "", "", "", "", err
	}
	realDir, err = o.resolveDir(path)
	if err != nil {
		return "", "", "", "", err
	}
	if cleanStop, err = cleanScriptName(stopScript); err != nil {
		return "", "", "", "", fmt.Errorf("停进程脚本：%w", err)
	}
	if cleanStart, err = cleanScriptName(startScript); err != nil {
		return "", "", "", "", fmt.Errorf("启动进程脚本：%w", err)
	}
	cleanNote = strings.TrimSpace(note)
	if len([]rune(cleanNote)) > 500 {
		return "", "", "", "", errors.New("备注不能超过 500 字")
	}
	return realDir, cleanStop, cleanStart, cleanNote, nil
}

func (o *Ops) ConfigList(ctx context.Context, in proto.BeFileConfigListIn) (proto.BeFileConfigListOut, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileConfigListOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	items := st.BeFileConfigs
	if items == nil {
		items = []proto.BeFileConfig{}
	}
	return proto.BeFileConfigListOut{Items: items}, nil
}

func (o *Ops) ConfigPut(ctx context.Context, in proto.BeFileConfigPutIn) (proto.BeFileConfigPutOut, error) {
	realDir, stop, start, note, err := o.validateConfigInput(in.Path, in.FileName, in.StopScript, in.StartScript, in.Note)
	if err != nil {
		return proto.BeFileConfigPutOut{}, err
	}
	mark, err := normalizeMark(in.Mark, true)
	if err != nil {
		return proto.BeFileConfigPutOut{}, err
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileConfigPutOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	item, err := upsertConfig(&st, in.ID, realDir, strings.TrimSpace(in.FileName), stop, start, note, mark)
	if err != nil {
		return proto.BeFileConfigPutOut{}, err
	}
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.BeFileConfigPutOut{}, fmt.Errorf("保存配置失败: %w", err)
	}
	return proto.BeFileConfigPutOut{Item: item}, nil
}

// upsertConfig 在已持锁的状态上新增或修改单文件配置；空标识保留已有值。
func upsertConfig(st *poll.State, id, path, fileName, stop, start, note, mark string) (proto.BeFileConfig, error) {
	mark, err := normalizeMark(mark, false)
	if err != nil {
		return proto.BeFileConfig{}, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if id == "" {
		for i := range st.BeFileConfigs {
			if st.BeFileConfigs[i].Path == path && st.BeFileConfigs[i].FileName == fileName {
				if mark != "" && !strings.EqualFold(mark, st.BeFileConfigs[i].Mark) && markConflict(st.BeFileConfigs, mark, st.BeFileConfigs[i].ID) {
					return proto.BeFileConfig{}, errors.New("标识已存在")
				}
				if mark != "" {
					st.BeFileConfigs[i].Mark = mark
				}
				st.BeFileConfigs[i].StopScript = stop
				st.BeFileConfigs[i].StartScript = start
				st.BeFileConfigs[i].Note = note
				st.BeFileConfigs[i].UpdatedAt = now
				return st.BeFileConfigs[i], nil
			}
		}
		if mark != "" && markConflict(st.BeFileConfigs, mark, "") {
			return proto.BeFileConfig{}, errors.New("标识已存在")
		}
		nid, err := newID("bcfg_", 8)
		if err != nil {
			return proto.BeFileConfig{}, err
		}
		item := proto.BeFileConfig{
			ID: nid, Mark: mark, Path: path, FileName: fileName, StopScript: stop, StartScript: start,
			Note: note, CreatedAt: now, UpdatedAt: now,
		}
		st.BeFileConfigs = append(st.BeFileConfigs, item)
		return item, nil
	}
	for i := range st.BeFileConfigs {
		if st.BeFileConfigs[i].ID != id {
			continue
		}
		for j := range st.BeFileConfigs {
			if j != i && st.BeFileConfigs[j].Path == path && st.BeFileConfigs[j].FileName == fileName {
				return proto.BeFileConfig{}, errors.New("相同路径与文件名的配置已存在")
			}
		}
		if mark != "" && !strings.EqualFold(mark, st.BeFileConfigs[i].Mark) && markConflict(st.BeFileConfigs, mark, id) {
			return proto.BeFileConfig{}, errors.New("标识已存在")
		}
		if mark != "" {
			st.BeFileConfigs[i].Mark = mark
		}
		st.BeFileConfigs[i].Path = path
		st.BeFileConfigs[i].FileName = fileName
		st.BeFileConfigs[i].StopScript = stop
		st.BeFileConfigs[i].StartScript = start
		st.BeFileConfigs[i].Note = note
		st.BeFileConfigs[i].UpdatedAt = now
		return st.BeFileConfigs[i], nil
	}
	return proto.BeFileConfig{}, errors.New("配置不存在")
}

func (o *Ops) ConfigDelete(ctx context.Context, in proto.BeFileConfigDeleteIn) (proto.BeFileConfigDeleteOut, error) {
	if strings.TrimSpace(in.ID) == "" {
		return proto.BeFileConfigDeleteOut{}, errors.New("缺少配置 id")
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileConfigDeleteOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	idx := -1
	for i := range st.BeFileConfigs {
		if st.BeFileConfigs[i].ID == in.ID {
			idx = i
			break
		}
	}
	if idx < 0 {
		return proto.BeFileConfigDeleteOut{}, errors.New("配置不存在")
	}
	st.BeFileConfigs = append(st.BeFileConfigs[:idx], st.BeFileConfigs[idx+1:]...)
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.BeFileConfigDeleteOut{}, fmt.Errorf("保存配置失败: %w", err)
	}
	return proto.BeFileConfigDeleteOut{OK: true}, nil
}

func (o *Ops) findConfig(path, fileName string) (proto.BeFileConfig, bool, error) {
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileConfig{}, false, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	for _, c := range st.BeFileConfigs {
		if c.Path == path && c.FileName == fileName {
			return c, true, nil
		}
	}
	return proto.BeFileConfig{}, false, nil
}

func (o *Ops) SettingsGet(ctx context.Context, in proto.BeFileSettingsIn) (proto.BeFileSettingsOut, error) {
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileSettingsOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	return proto.BeFileSettingsOut{Keep: normalizeKeep(st.BeFileBackupKeep)}, nil
}

func (o *Ops) SettingsSet(ctx context.Context, in proto.BeFileSettingsSetIn) (proto.BeFileSettingsOut, error) {
	if in.Keep < 1 || in.Keep > MaxKeep {
		return proto.BeFileSettingsOut{}, fmt.Errorf("保留数量必须在 1~%d 之间", MaxKeep)
	}
	stateMu.Lock()
	defer stateMu.Unlock()
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileSettingsOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	st.BeFileBackupKeep = in.Keep
	if err := poll.SaveState(o.statePath, st); err != nil {
		return proto.BeFileSettingsOut{}, fmt.Errorf("保存保留数量失败: %w", err)
	}
	return proto.BeFileSettingsOut{Keep: in.Keep}, nil
}

// ── 状态 ────────────────────────────────────

func (o *Ops) State(ctx context.Context, in proto.BeFileStateIn) (proto.BeFileStateOut, error) {
	realDir, target, err := o.resolveTarget(in.Path, in.FileName)
	if err != nil {
		return proto.BeFileStateOut{}, err
	}
	m := metaPathsAt(realDir)
	manifest, err := loadManifest(m.records, in.FileName)
	if err != nil {
		return proto.BeFileStateOut{}, err
	}
	rec, err := loadRecord(m.records, in.FileName)
	if err != nil {
		return proto.BeFileStateOut{}, err
	}
	st, err := poll.LoadState(o.statePath)
	if err != nil {
		return proto.BeFileStateOut{}, fmt.Errorf("读 agent 配置失败: %w", err)
	}
	list := listBackups(realDir, manifest)
	latest := ""
	if len(list) > 0 {
		latest = list[0].Name
	}
	cur := proto.BeFileCurrent{}
	if ok, size, mod, serr := statRegular(target); serr == nil && ok {
		cur.Exists = true
		cur.Size = size
		cur.ModTime = mod.UTC().Format(time.RFC3339)
	}
	recs := rec.Records
	if recs == nil {
		recs = []proto.BeFileRecord{}
	}
	return proto.BeFileStateOut{
		Path:         realDir,
		FileName:     in.FileName,
		Target:       target,
		Current:      cur,
		Backups:      list,
		LatestBackup: latest,
		Keep:         normalizeKeep(st.BeFileBackupKeep),
		Records:      recs,
	}, nil
}

// ── 备份恢复补偿 ────────────────────────────

func (o *Ops) restoreOld(ctx context.Context, realDir string, sm *sessionMeta) (string, error) {
	if !sm.OldExists {
		return "", nil
	}
	target := filepath.Join(realDir, sm.FileName)
	backupPath := filepath.Join(realDir, sm.BackupName)
	bakPath := filepath.Join(realDir, sm.FileName+"_bak")
	switch {
	case sm.OldMovedToBackup:
		if err := removeIfExists(target); err != nil {
			return "", err
		}
		if err := copyFile(backupPath, target); err != nil {
			return "", fmt.Errorf("从历史备份恢复旧文件失败: %w", err)
		}
		sm.OldMovedToBackup = false
	case sm.OldMovedToBak:
		if err := removeIfExists(target); err != nil {
			return "", err
		}
		if err := os.Rename(bakPath, target); err != nil {
			return "", fmt.Errorf("从 _bak 恢复旧文件失败: %w", err)
		}
		sm.OldMovedToBak = false
	}
	// 备份本身保留；恢复后把进程拉起来。
	out, err := o.runStart(ctx, realDir, sm.StartScript)
	if err != nil {
		return out, fmt.Errorf("%s%s", AlertMarker, err.Error())
	}
	return out, nil
}

func (o *Ops) failUploadOpen(ctx context.Context, realDir string, sm *sessionMeta, cause error) (proto.BeFileUploadOpenOut, error) {
	if sm.Stopped && sm.OldExists {
		if _, rerr := o.restoreOld(ctx, realDir, sm); rerr != nil {
			return proto.BeFileUploadOpenOut{}, fmt.Errorf("%v；%v", cause, rerr)
		}
	} else if sm.Stopped && !sm.OldExists {
		// 首次上线失败没有旧文件可回滚；不主动启动不存在的旧进程。
	}
	return proto.BeFileUploadOpenOut{}, cause
}

// ── 单文件上传 ──────────────────────────────

func (o *Ops) UploadOpen(ctx context.Context, in proto.BeFileUploadOpenIn) (proto.BeFileUploadOpenOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realDir, target, err := o.resolveTarget(in.Path, in.FileName)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, err
	}
	if in.Size < 0 || in.Size > MaxFileBytes {
		return proto.BeFileUploadOpenOut{}, fmt.Errorf("文件超过上限 %d MiB", MaxFileBytes>>20)
	}
	stopScript, err := o.checkScript(realDir, in.StopScript)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, fmt.Errorf("停进程脚本：%w", err)
	}
	startScript, err := o.checkScript(realDir, in.StartScript)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, fmt.Errorf("启动进程脚本：%w", err)
	}
	oldExists, oldSize, _, err := statRegular(target)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, err
	}
	oldMode := uint32(0)
	if oldExists {
		if info, lerr := os.Lstat(target); lerr == nil {
			oldMode = uint32(info.Mode().Perm())
		}
	}
	if oldExists {
		if err := checkSizeDelta(oldSize, in.Size); err != nil {
			return proto.BeFileUploadOpenOut{}, err
		}
	}
	m, err := o.ensureMeta(realDir)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, err
	}
	sd, err := sessionDir(m, in.Session)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, err
	}
	if _, err := os.Lstat(sd); err == nil {
		return proto.BeFileUploadOpenOut{}, errors.New("上传会话已存在")
	} else if !os.IsNotExist(err) {
		return proto.BeFileUploadOpenOut{}, err
	}
	if err := os.MkdirAll(sd, 0o700); err != nil {
		return proto.BeFileUploadOpenOut{}, fmt.Errorf("建上传会话失败: %w", err)
	}
	mark, err := normalizeMark(in.Mark, false)
	if err != nil {
		return proto.BeFileUploadOpenOut{}, err
	}
	sm := sessionMeta{
		Session: in.Session, Path: realDir, FileName: in.FileName,
		StopScript: stopScript, StartScript: startScript, ConfigID: in.ConfigID, Mark: mark,
		ExpectedSize: in.Size, OldExists: oldExists, OldSize: oldSize, OldMode: oldMode,
	}
	// 步骤 1：停进程脚本。进程不存在导致的失败视为成功。
	if _, err := o.runStop(ctx, realDir, stopScript); err != nil {
		// 尝试启动脚本恢复服务；启动也失败时返回重要告警。
		if _, serr := o.runStart(ctx, realDir, startScript); serr != nil {
			return proto.BeFileUploadOpenOut{}, fmt.Errorf("%v；%s%s", err, AlertMarker, serr.Error())
		}
		return proto.BeFileUploadOpenOut{}, err
	}
	sm.Stopped = true
	// 步骤 2：创建/强校验历史备份；目标存在时备份不存在禁止上传。
	if oldExists {
		backupName := backupNameFor(in.FileName, time.Now())
		backupPath := filepath.Join(realDir, backupName)
		if err := checkWithin(realDir, backupPath); err != nil {
			return o.failUploadOpen(ctx, realDir, &sm, err)
		}
		manifest, merr := loadManifest(m.records, in.FileName)
		if merr != nil {
			return o.failUploadOpen(ctx, realDir, &sm, merr)
		}
		bakPath := filepath.Join(realDir, in.FileName+"_bak")
		if _, err := os.Lstat(backupPath); err == nil {
			if !isGeneratedBackup(manifest, backupName) {
				return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("备份文件已存在（非本功能生成）: %s", backupName))
			}
			if ok, _, _, serr := statRegular(backupPath); serr != nil || !ok {
				return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("历史备份 %s 不可用: %v", backupName, serr))
			}
			sm.BackupName = backupName
			sm.BackupCreated = false
			// 当天已有备份：不覆盖备份，把当前文件移到 _bak 以支持失败回滚。
			if err := removeIfExists(bakPath); err != nil {
				return o.failUploadOpen(ctx, realDir, &sm, err)
			}
			if err := os.Rename(target, bakPath); err != nil {
				return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("保存当前文件到 _bak 失败: %w", err))
			}
			sm.OldMovedToBak = true
		} else if !os.IsNotExist(err) {
			return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("查历史备份失败: %w", err))
		} else {
			// 当天第一次上线：mv 文件名 文件名_yyyymmdd。
			if err := os.Rename(target, backupPath); err != nil {
				return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("创建历史备份失败: %w", err))
			}
			if err := markGenerated(m.records, in.FileName, backupName); err != nil {
				_ = os.Rename(backupPath, target)
				return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("记录历史备份生成信息失败: %w", err))
			}
			sm.BackupName = backupName
			sm.BackupCreated = true
			sm.OldMovedToBackup = true
		}
		// 上传前强校验：备份必须存在且是普通文件。
		if ok, _, _, serr := statRegular(filepath.Join(realDir, sm.BackupName)); serr != nil || !ok {
			return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("强校验历史备份失败，禁止上传: %s", sm.BackupName))
		}
	}
	if err := saveSessionMeta(sd, sm); err != nil {
		return o.failUploadOpen(ctx, realDir, &sm, err)
	}
	// 创建空的临时文件。
	partPath := filepath.Join(sd, "file.part")
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("建临时文件失败: %w", err))
	}
	if err := f.Close(); err != nil {
		return o.failUploadOpen(ctx, realDir, &sm, fmt.Errorf("关闭临时文件失败: %w", err))
	}
	return proto.BeFileUploadOpenOut{
		Backup: sm.BackupName, BackupCreated: sm.BackupCreated, OldExists: oldExists,
	}, nil
}

func (o *Ops) UploadChunk(ctx context.Context, in proto.BeFileUploadChunkIn) (proto.BeFileUploadChunkOut, error) {
	o.chunkMu.Lock()
	defer o.chunkMu.Unlock()
	realDir, _, err := o.resolveTarget(in.Path, in.FileName)
	if err != nil {
		return proto.BeFileUploadChunkOut{}, err
	}
	m := metaPathsAt(realDir)
	sd, err := sessionDir(m, in.Session)
	if err != nil {
		return proto.BeFileUploadChunkOut{}, err
	}
	sm, err := loadSessionMeta(sd)
	if err != nil {
		return proto.BeFileUploadChunkOut{}, err
	}
	if sm.Path != realDir || sm.FileName != in.FileName {
		return proto.BeFileUploadChunkOut{}, errors.New("上传会话与目标不匹配")
	}
	if in.Offset < 0 {
		return proto.BeFileUploadChunkOut{}, errors.New("offset 不能为负")
	}
	data, err := base64.StdEncoding.DecodeString(in.Data)
	if err != nil {
		return proto.BeFileUploadChunkOut{}, errors.New("data 不是合法 base64")
	}
	if len(data) > MaxChunk {
		return proto.BeFileUploadChunkOut{}, fmt.Errorf("单次写入上限 %d 字节，收到 %d", MaxChunk, len(data))
	}
	if in.Offset > MaxFileBytes || int64(len(data)) > MaxFileBytes-in.Offset {
		return proto.BeFileUploadChunkOut{}, fmt.Errorf("文件超过上限 %d MiB", MaxFileBytes>>20)
	}
	partPath := filepath.Join(sd, "file.part")
	f, err := os.OpenFile(partPath, os.O_WRONLY, 0o600)
	if err != nil {
		return proto.BeFileUploadChunkOut{}, fmt.Errorf("打开临时文件失败: %w", err)
	}
	defer f.Close()
	n, err := f.WriteAt(data, in.Offset)
	if err != nil {
		return proto.BeFileUploadChunkOut{}, fmt.Errorf("写临时文件失败: %w", err)
	}
	return proto.BeFileUploadChunkOut{Written: int64(n)}, nil
}

func (o *Ops) UploadAbort(ctx context.Context, in proto.BeFileUploadAbortIn) (proto.BeFileUploadAbortOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realDir, _, err := o.resolveTarget(in.Path, in.FileName)
	if err != nil {
		return proto.BeFileUploadAbortOut{}, err
	}
	m := metaPathsAt(realDir)
	sd, err := sessionDir(m, in.Session)
	if err != nil {
		return proto.BeFileUploadAbortOut{}, err
	}
	sm, err := loadSessionMeta(sd)
	if err != nil {
		_ = os.RemoveAll(sd)
		return proto.BeFileUploadAbortOut{}, nil
	}
	if sm.Path != realDir || sm.FileName != in.FileName {
		return proto.BeFileUploadAbortOut{}, errors.New("上传会话与目标不匹配")
	}
	_, rerr := o.restoreOld(ctx, realDir, &sm)
	_ = os.RemoveAll(sd)
	if rerr != nil {
		return proto.BeFileUploadAbortOut{Restored: true, Message: "已恢复旧文件，但启动进程失败"}, rerr
	}
	return proto.BeFileUploadAbortOut{Restored: true, Message: "已取消上传并恢复旧文件"}, nil
}

// ── 单文件上线 ──────────────────────────────

func (o *Ops) Deploy(ctx context.Context, in proto.BeFileDeployIn) (proto.BeFileDeployOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realDir, target, err := o.resolveTarget(in.Path, in.FileName)
	if err != nil {
		return proto.BeFileDeployOut{}, err
	}
	m := metaPathsAt(realDir)
	sd, err := sessionDir(m, in.Session)
	if err != nil {
		return proto.BeFileDeployOut{}, err
	}
	sm, err := loadSessionMeta(sd)
	if err != nil {
		return proto.BeFileDeployOut{}, err
	}
	if sm.Path != realDir || sm.FileName != in.FileName {
		return proto.BeFileDeployOut{}, errors.New("上传会话与目标不匹配")
	}
	partPath := filepath.Join(sd, "file.part")
	ok, size, _, serr := statRegular(partPath)
	if serr != nil || !ok {
		return proto.BeFileDeployOut{}, fmt.Errorf("临时上传文件不存在: %v", serr)
	}
	if in.Size >= 0 && size != in.Size {
		return proto.BeFileDeployOut{}, fmt.Errorf("文件大小不一致：期望 %d，实际 %d", in.Size, size)
	}
	if sm.ExpectedSize >= 0 && size != sm.ExpectedSize {
		return proto.BeFileDeployOut{}, fmt.Errorf("文件大小不一致：期望 %d，实际 %d", sm.ExpectedSize, size)
	}
	sum, err := fileSHA256(partPath)
	if err != nil {
		return proto.BeFileDeployOut{}, err
	}
	if !strings.EqualFold(sum, in.SHA256) {
		return proto.BeFileDeployOut{}, fmt.Errorf("文件 sha256 不一致：期望 %s，实际 %s", in.SHA256, sum)
	}
	if sm.OldExists {
		if err := checkSizeDelta(sm.OldSize, size); err != nil {
			// 校验失败也要恢复旧文件并拉起进程。
			_, _ = o.restoreOld(ctx, realDir, &sm)
			_ = os.RemoveAll(sd)
			return proto.BeFileDeployOut{}, err
		}
	}
	// 上传前强校验备份：目标原本存在时，备份必须存在且通过校验。
	if sm.OldExists {
		if sm.BackupName == "" {
			_, _ = o.restoreOld(ctx, realDir, &sm)
			_ = os.RemoveAll(sd)
			return proto.BeFileDeployOut{}, errors.New("历史备份不存在，禁止上线")
		}
		if ok, _, _, serr := statRegular(filepath.Join(realDir, sm.BackupName)); serr != nil || !ok {
			_, _ = o.restoreOld(ctx, realDir, &sm)
			_ = os.RemoveAll(sd)
			return proto.BeFileDeployOut{}, fmt.Errorf("历史备份不存在，禁止上线: %s", sm.BackupName)
		}
	}
	if err := removeIfExists(target); err != nil {
		return proto.BeFileDeployOut{}, err
	}
	if err := os.Rename(partPath, target); err != nil {
		_, _ = o.restoreOld(ctx, realDir, &sm)
		_ = os.RemoveAll(sd)
		return proto.BeFileDeployOut{}, fmt.Errorf("替换目标文件失败: %w", err)
	}
	// 保留原文件权限；首次上线默认 0644。
	mode := os.FileMode(0o644)
	if sm.OldExists && sm.OldMode != 0 {
		mode = os.FileMode(sm.OldMode)
	}
	_ = os.Chmod(target, mode)
	// 步骤 4：启动进程脚本。失败时回滚旧文件并再次尝试启动。
	if _, err := o.runStart(ctx, realDir, sm.StartScript); err != nil {
		// 回滚：恢复旧文件。
		restoreErr := o.restoreOldFilesOnly(realDir, &sm)
		if restoreErr != nil {
			_ = os.RemoveAll(sd)
			return proto.BeFileDeployOut{}, fmt.Errorf("%s%v；回滚旧文件失败: %w", AlertMarker, err, restoreErr)
		}
		// 二次启动：只有存在旧版本时才尝试拉起旧进程。
		var secondErr error
		if sm.OldExists {
			_, secondErr = o.runStart(ctx, realDir, sm.StartScript)
		} else {
			secondErr = errors.New("首次上线失败且无旧版本可回滚")
		}
		_ = os.RemoveAll(sd)
		if secondErr != nil {
			return proto.BeFileDeployOut{}, fmt.Errorf("%s启动进程失败：%v；回滚后二次启动仍失败：%v", AlertMarker, err, secondErr)
		}
		return proto.BeFileDeployOut{}, fmt.Errorf("%v；已回滚旧版本并恢复旧进程", err)
	}
	// 成功：裁剪备份、记录、upsert 配置、清理上传会话（含临时文件）。
	manifest, merr := loadManifest(m.records, in.FileName)
	if merr != nil {
		manifest = backupManifest{}
	}
	keep := DefaultKeep
	if st, lerr := poll.LoadState(o.statePath); lerr == nil {
		keep = normalizeKeep(st.BeFileBackupKeep)
	}
	_ = pruneBackups(realDir, &manifest, keep)
	_ = saveManifest(m.records, in.FileName, manifest)
	at := time.Now().UTC().Format(time.RFC3339)
	rec := proto.BeFileRecord{
		Time: at, Action: "deploy", Operator: in.Operator, FileName: in.FileName,
		Size: size, SHA256: sum, Backup: sm.BackupName, BackupCreated: sm.BackupCreated,
		Message: "上线成功",
	}
	_ = appendRecord(m.records, in.FileName, rec, size, time.Now().UTC().Format(time.RFC3339))
	_ = os.RemoveAll(sd)

	// 上线成功后 upsert 配置清单（已存在则更新）。
	cfg := proto.BeFileConfig{}
	mark := strings.TrimSpace(in.Mark)
	if mark == "" {
		mark = sm.Mark
	}
	stateMu.Lock()
	st, lerr := poll.LoadState(o.statePath)
	if lerr == nil {
		if item, uerr := upsertConfig(&st, sm.ConfigID, realDir, in.FileName, sm.StopScript, sm.StartScript, strings.TrimSpace(in.Note), mark); uerr == nil {
			if serr := poll.SaveState(o.statePath, st); serr == nil {
				cfg = item
			}
		}
	}
	stateMu.Unlock()

	backups := listBackups(realDir, manifest)
	return proto.BeFileDeployOut{
		Target: target, FileName: in.FileName, Size: size, SHA256: sum,
		Backup: sm.BackupName, BackupCreated: sm.BackupCreated, Backups: backups,
		At: at, Message: "上线成功", Config: cfg,
	}, nil
}

// restoreOldFilesOnly 只恢复旧文件，不启动进程；用于启动失败后的补偿。
func (o *Ops) restoreOldFilesOnly(realDir string, sm *sessionMeta) error {
	if !sm.OldExists {
		_ = removeIfExists(filepath.Join(realDir, sm.FileName))
		return nil
	}
	target := filepath.Join(realDir, sm.FileName)
	backupPath := filepath.Join(realDir, sm.BackupName)
	bakPath := filepath.Join(realDir, sm.FileName+"_bak")
	switch {
	case sm.OldMovedToBackup:
		if err := removeIfExists(target); err != nil {
			return err
		}
		if err := copyFile(backupPath, target); err != nil {
			return fmt.Errorf("从历史备份恢复旧文件失败: %w", err)
		}
		sm.OldMovedToBackup = false
	case sm.OldMovedToBak:
		if err := removeIfExists(target); err != nil {
			return err
		}
		if err := os.Rename(bakPath, target); err != nil {
			return fmt.Errorf("从 _bak 恢复旧文件失败: %w", err)
		}
		sm.OldMovedToBak = false
	}
	return nil
}

// ── 单文件回退 ──────────────────────────────

func (o *Ops) Rollback(ctx context.Context, in proto.BeFileRollbackIn) (proto.BeFileRollbackOut, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	realDir, target, err := o.resolveTarget(in.Path, in.FileName)
	if err != nil {
		return proto.BeFileRollbackOut{}, err
	}
	m, err := o.ensureMeta(realDir)
	if err != nil {
		return proto.BeFileRollbackOut{}, err
	}
	stopInput, startInput := in.StopScript, in.StartScript
	if strings.TrimSpace(stopInput) == "" || strings.TrimSpace(startInput) == "" {
		if cfg, ok, cerr := o.findConfig(realDir, in.FileName); cerr == nil && ok {
			if strings.TrimSpace(stopInput) == "" {
				stopInput = cfg.StopScript
			}
			if strings.TrimSpace(startInput) == "" {
				startInput = cfg.StartScript
			}
		}
	}
	stopScript, err := o.checkScript(realDir, stopInput)
	if err != nil {
		return proto.BeFileRollbackOut{}, fmt.Errorf("停进程脚本：%w", err)
	}
	startScript, err := o.checkScript(realDir, startInput)
	if err != nil {
		return proto.BeFileRollbackOut{}, fmt.Errorf("启动进程脚本：%w", err)
	}
	manifest, err := loadManifest(m.records, in.FileName)
	if err != nil {
		return proto.BeFileRollbackOut{}, err
	}
	list := listBackups(realDir, manifest)
	if len(list) == 0 {
		return proto.BeFileRollbackOut{}, errors.New("告警：没有可回退的历史备份，已中断回退")
	}
	latest := list[0].Name
	if in.Backup == "" {
		return proto.BeFileRollbackOut{}, errors.New("告警：未指定备份，已中断回退")
	}
	if strings.ContainsAny(in.Backup, `/\`) || filepath.Base(in.Backup) != in.Backup {
		return proto.BeFileRollbackOut{}, errors.New("备份名只能是文件名，不能带目录")
	}
	if in.Backup != latest {
		return proto.BeFileRollbackOut{}, fmt.Errorf("只能回退到上一个版本，最新历史备份是 %s", latest)
	}
	backupPath := filepath.Join(realDir, in.Backup)
	ok, _, _, serr := statRegular(backupPath)
	if serr != nil || !ok {
		return proto.BeFileRollbackOut{}, fmt.Errorf("告警：历史备份不存在或不可用，已中断回退: %s", in.Backup)
	}
	// 回退前检查：备份不存在直接中断，不执行停进程脚本（上面已检查）。

	// 步骤 1：停进程脚本。
	if _, err := o.runStop(ctx, realDir, stopScript); err != nil {
		if _, serr := o.runStart(ctx, realDir, startScript); serr != nil {
			return proto.BeFileRollbackOut{}, fmt.Errorf("%v；%s%s", err, AlertMarker, serr.Error())
		}
		return proto.BeFileRollbackOut{}, err
	}
	// 步骤 2：mv 文件名 文件名_bak && mv 文件名_yyyymmdd 文件名。
	bakPath := filepath.Join(realDir, in.FileName+"_bak")
	movedCurrent := false
	if exists, _, _, lerr := statRegular(target); lerr != nil {
		// 目标若为符号链接/目录等异常，恢复进程后中断。
		if _, serr := o.runStart(ctx, realDir, startScript); serr != nil {
			return proto.BeFileRollbackOut{}, fmt.Errorf("%s%s", AlertMarker, serr.Error())
		}
		return proto.BeFileRollbackOut{}, lerr
	} else if exists {
		if err := removeIfExists(bakPath); err != nil {
			if _, serr := o.runStart(ctx, realDir, startScript); serr != nil {
				return proto.BeFileRollbackOut{}, fmt.Errorf("%v；%s%s", err, AlertMarker, serr.Error())
			}
			return proto.BeFileRollbackOut{}, err
		}
		if err := os.Rename(target, bakPath); err != nil {
			if _, serr := o.runStart(ctx, realDir, startScript); serr != nil {
				return proto.BeFileRollbackOut{}, fmt.Errorf("保存当前文件到 _bak 失败: %w；%s%s", err, AlertMarker, serr.Error())
			}
			return proto.BeFileRollbackOut{}, fmt.Errorf("保存当前文件到 _bak 失败: %w", err)
		}
		movedCurrent = true
	}
	if err := os.Rename(backupPath, target); err != nil {
		// 恢复回退前状态。
		restoreErr := error(nil)
		if movedCurrent {
			_ = removeIfExists(target)
			restoreErr = os.Rename(bakPath, target)
		}
		startErr := error(nil)
		if _, serr := o.runStart(ctx, realDir, startScript); serr != nil {
			startErr = serr
		}
		if restoreErr != nil || startErr != nil {
			return proto.BeFileRollbackOut{}, fmt.Errorf("%s恢复备份到目标失败: %v；恢复原文件失败: %v；启动进程失败: %v", AlertMarker, err, restoreErr, startErr)
		}
		return proto.BeFileRollbackOut{}, fmt.Errorf("恢复历史备份到目标失败: %w", err)
	}
	// 步骤 3：启动进程脚本。失败时回滚到回退前版本。
	if _, err := o.runStart(ctx, realDir, startScript); err != nil {
		// 把刚恢复的旧版本移回备份位置，恢复 _bak 为新版本。
		restoreBackupErr := error(nil)
		if movedCurrent {
			_ = removeIfExists(backupPath)
			if rerr := os.Rename(target, backupPath); rerr != nil {
				restoreBackupErr = rerr
			}
			if restoreBackupErr == nil {
				restoreBackupErr = os.Rename(bakPath, target)
			}
		} else {
			// 回退前目标不存在：把刚从备份恢复出来的旧文件移回备份位置，
			// 保持回退前状态（目标不存在、备份仍在）。
			if rerr := os.Rename(target, backupPath); rerr != nil {
				restoreBackupErr = rerr
			} else {
				restoreBackupErr = errors.New("回退前目标文件不存在，无法恢复原版本")
			}
		}
		var secondErr error
		if restoreBackupErr == nil {
			_, secondErr = o.runStart(ctx, realDir, startScript)
		} else {
			secondErr = restoreBackupErr
		}
		if secondErr != nil {
			return proto.BeFileRollbackOut{}, fmt.Errorf("%s回退启动失败：%v；恢复回退前版本后二次启动仍失败：%v", AlertMarker, err, secondErr)
		}
		return proto.BeFileRollbackOut{}, fmt.Errorf("%v；已回滚到回退前版本并恢复原进程", err)
	}
	// 成功：备份已被消费，移出生成清单并记录。
	_ = unmarkGenerated(m.records, in.FileName, in.Backup)
	at := time.Now().UTC().Format(time.RFC3339)
	_ = appendRecord(m.records, in.FileName, proto.BeFileRecord{
		Time: at, Action: "rollback", Operator: in.Operator, FileName: in.FileName,
		Backup: in.Backup, Message: "回退到 " + in.Backup,
	}, 0, "")
	list = listBackups(realDir, manifest)
	return proto.BeFileRollbackOut{
		Target: target, FileName: in.FileName, Backup: in.Backup,
		Backups: list, At: at, Message: "回退到 " + in.Backup,
	}, nil
}
