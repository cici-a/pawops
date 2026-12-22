// Package fearchive 是"前端包上线"共用的归档与目标校验：
// zip 结构校验/解压、tar.gz 历史副本打包/校验/解压，以及目标路径、副本命名、
// 保留数量等两侧都要用同一套规则的判定。
//
// 只用 Go 标准库（archive/zip、archive/tar、compress/gzip），不依赖目标机上
// 的 unzip/tar/mv，避免不同发行版命令差异；非 UTF-8 文件名按 GB18030 解码
// 以兼容 Windows 中文环境打的 zip。
package fearchive

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

const (
	// MaxZipBytes 是 zip 上传包大小上限。
	MaxZipBytes = 256 << 20
	// MaxEntries 是 zip 条目数上限，防 zip bomb。
	MaxEntries = 100000
	// MaxUncompressed 是 zip 解压后总大小上限。
	MaxUncompressed = 2 << 30
	// DefaultKeep 是历史副本保留数量默认值。
	DefaultKeep = 5
	// MaxKeep 是保留数量上限。
	MaxKeep = 50
)

// MetaDirName 是目标父目录下存放临时文件、历史副本、上线记录的隐藏目录名。
const MetaDirName = ".paw-fe"

// CheckTarget 校验并规范化目标父目录与前端包目录名。
func CheckTarget(parent, dir string) (string, string, error) {
	if parent == "" || (!filepath.IsAbs(parent) && !strings.HasPrefix(parent, "/")) {
		return "", "", errors.New("目标父目录必须是绝对路径")
	}
	slash := filepath.ToSlash(parent)
	for _, seg := range strings.Split(slash, "/") {
		if seg == ".." {
			return "", "", errors.New(`目标父目录不能含 ".."`)
		}
	}
	clean := filepath.Clean(parent)
	if clean == "/" || clean == string(filepath.Separator) {
		return "", "", errors.New("目标父目录不能是根目录")
	}
	if dir == "" {
		return "", "", errors.New("前端包目录名不能为空")
	}
	if len(dir) > 200 {
		return "", "", errors.New("前端包目录名过长")
	}
	if dir == "." || dir == ".." || dir == MetaDirName {
		return "", "", fmt.Errorf("前端包目录名 %q 不合法", dir)
	}
	if strings.ContainsAny(dir, `/\`) || strings.ContainsRune(dir, 0) {
		return "", "", errors.New("前端包目录名只能是单个目录名，不能含路径分隔符")
	}
	for _, r := range dir {
		if r < 0x20 || r == 0x7f {
			return "", "", errors.New("前端包目录名含控制字符")
		}
	}
	return clean, dir, nil
}

// SafeSession 校验上传会话 id，只允许字母数字与 -_。
func SafeSession(s string) error {
	if s == "" || len(s) > 64 {
		return errors.New("session 不合法")
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '-' || r == '_') {
			return errors.New("session 只允许字母数字与 -_")
		}
	}
	return nil
}

// BackupName 是历史副本的命名：bak_<目录名>_<yyyymmdd>.tar.gz。
func BackupName(dir string, now time.Time) string {
	return "bak_" + dir + "_" + now.Format("20060102") + ".tar.gz"
}

// IsBackupOf 判断 name 是不是 dir 的历史副本名。
func IsBackupOf(name, dir string) bool {
	pfx := "bak_" + dir + "_"
	if !strings.HasPrefix(name, pfx) || !strings.HasSuffix(name, ".tar.gz") {
		return false
	}
	mid := strings.TrimSuffix(strings.TrimPrefix(name, pfx), ".tar.gz")
	if len(mid) != 8 {
		return false
	}
	for _, r := range mid {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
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

// ── zip 校验与解压 ───────────────────────────

// ZipPlan 是一次 zip 校验的结果。Entries 只保存选中的前端包目录下的条目。
type ZipPlan struct {
	TopDir       string // zip 里选中的顶级目录名（解压后可能重命名为目标目录名）
	RemovedDirs  []string
	JunkFiles    []string
	Files        int
	Dirs         int
	Uncompressed int64

	entries []zipEntry
}

type zipEntry struct {
	index int
	rel   string // 相对 TopDir 的路径；顶层目录本身为 ""
	isDir bool
	mode  os.FileMode
}

// InspectZip 校验 zip 并确定前端包目录。
//
// 规则：
//   - 必须含且只能确定一个前端包目录；根目录直接散落文件一律拒绝
//   - 目标目录名与某个顶级目录同名时选它，否则只有唯一非垃圾顶级目录时选它
//   - 其他顶级目录（如 __MACOSX）不参与解压，并在 RemovedDirs 里报告
//   - 拒绝加密、符号链接/设备文件、绝对路径、..、超量条目/解压大小
func InspectZip(zipPath, targetDir string) (*ZipPlan, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("不是合法的 zip 文件: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > MaxEntries {
		return nil, fmt.Errorf("zip 条目数 %d 超过上限 %d", len(zr.File), MaxEntries)
	}

	type parsed struct {
		index int
		segs  []string
		isDir bool
		mode  os.FileMode
		size  int64
	}
	var all []parsed
	var rootFiles []string
	var junkFiles []string
	junkDirs := map[string]bool{}
	var total uint64

	for i, f := range zr.File {
		if f.Flags&0x1 != 0 {
			return nil, fmt.Errorf("不支持加密的 zip 条目: %s", f.Name)
		}
		rawName, err := decodeZipName(f)
		if err != nil {
			return nil, fmt.Errorf("zip 条目文件名编码无法识别: %s", f.Name)
		}
		rawName = strings.ReplaceAll(rawName, "\\", "/")
		if strings.HasPrefix(rawName, "/") || hasDrivePrefix(rawName) {
			return nil, fmt.Errorf("zip 条目使用绝对路径，拒绝: %s", rawName)
		}
		segs, err := splitZipPath(rawName)
		if err != nil {
			return nil, err
		}
		if len(segs) == 0 {
			continue
		}
		mode := f.Mode()
		isDir := strings.HasSuffix(rawName, "/") || mode.IsDir()
		if mode&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("zip 含符号链接条目，拒绝: %s", rawName)
		}
		if !isDir && mode&os.ModeType != 0 {
			return nil, fmt.Errorf("zip 含特殊文件条目，拒绝: %s", rawName)
		}

		p := strings.Join(segs, "/")
		base := segs[len(segs)-1]
		if isJunkFile(base) {
			junkFiles = append(junkFiles, p)
			continue
		}
		if len(segs) == 1 && !isDir {
			rootFiles = append(rootFiles, p)
			continue
		}
		if strings.EqualFold(segs[0], "__MACOSX") {
			junkDirs["__MACOSX"] = true
			continue
		}

		total += f.UncompressedSize64
		if total > MaxUncompressed {
			return nil, fmt.Errorf("zip 解压后总大小超过上限 %d MiB", MaxUncompressed>>20)
		}
		all = append(all, parsed{index: i, segs: segs, isDir: isDir, mode: mode, size: int64(f.UncompressedSize64)})
	}

	if len(rootFiles) > 0 {
		sort.Strings(rootFiles)
		return nil, fmt.Errorf("zip 根目录直接包含文件（%s），禁止上传：必须把前端包目录整体打包", strings.Join(limitList(rootFiles, 5), "、"))
	}

	candSet := map[string]bool{}
	for _, p := range all {
		candSet[p.segs[0]] = true
	}
	if len(candSet) == 0 {
		return nil, errors.New("zip 内没有前端包目录：顶层必须是一个目录（如 dist/）")
	}
	var candidates []string
	for c := range candSet {
		candidates = append(candidates, c)
	}
	sort.Strings(candidates)

	selected := ""
	if candSet[targetDir] {
		selected = targetDir
	} else if len(candidates) == 1 {
		selected = candidates[0]
	} else {
		return nil, fmt.Errorf("zip 内含多个顶级目录（%s），且没有与目标目录名 %q 同名的目录，无法确定前端包目录",
			strings.Join(limitList(candidates, 8), "、"), targetDir)
	}

	removedSet := map[string]bool{}
	for d := range junkDirs {
		removedSet[d] = true
	}
	plan := &ZipPlan{TopDir: selected, JunkFiles: junkFiles}
	for _, p := range all {
		if p.segs[0] != selected {
			removedSet[p.segs[0]] = true
			continue
		}
		rel := strings.Join(p.segs[1:], "/")
		plan.entries = append(plan.entries, zipEntry{index: p.index, rel: rel, isDir: p.isDir, mode: p.mode})
		if p.isDir {
			plan.Dirs++
		} else {
			plan.Files++
			plan.Uncompressed += p.size
		}
	}
	for d := range removedSet {
		plan.RemovedDirs = append(plan.RemovedDirs, d)
	}
	if plan.Files == 0 {
		return nil, errors.New("zip 内没有文件：前端包目录不能为空")
	}
	sort.Strings(plan.RemovedDirs)
	sort.Strings(plan.JunkFiles)
	return plan, nil
}

// ExtractZip 按 InspectZip 的结果把选中的前端包目录解压到 destDir/<TopDir>。
func ExtractZip(zipPath, destDir string, plan *ZipPlan) error {
	if plan == nil || plan.TopDir == "" {
		return errors.New("zip 校验结果为空")
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("打开 zip 失败: %w", err)
	}
	defer zr.Close()

	topPath := filepath.Join(destDir, plan.TopDir)
	if err := os.MkdirAll(topPath, 0o755); err != nil {
		return fmt.Errorf("建解压目录失败: %w", err)
	}
	for _, e := range plan.entries {
		if e.index < 0 || e.index >= len(zr.File) {
			return errors.New("zip 条目索引越界")
		}
		f := zr.File[e.index]
		target := topPath
		if e.rel != "" {
			target = filepath.Join(topPath, filepath.FromSlash(e.rel))
		}
		if err := ensureWithin(destDir, target); err != nil {
			return err
		}
		if e.isDir {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("建目录失败: %w", err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return fmt.Errorf("建目录失败: %w", err)
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("读 zip 条目 %s 失败: %w", f.Name, err)
		}
		perm := os.FileMode(0o644)
		if e.mode&0o111 != 0 {
			perm = 0o755
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
		if err != nil {
			_ = rc.Close()
			return fmt.Errorf("写解压文件失败: %w", err)
		}
		n, err := io.Copy(out, io.LimitReader(rc, int64(f.UncompressedSize64)+1))
		cerr := out.Close()
		rerr := rc.Close()
		if err != nil {
			return fmt.Errorf("解压 %s 失败: %w", f.Name, err)
		}
		if cerr != nil {
			return fmt.Errorf("关闭解压文件失败: %w", cerr)
		}
		if rerr != nil {
			return fmt.Errorf("关闭 zip 条目失败: %w", rerr)
		}
		if n != int64(f.UncompressedSize64) {
			return fmt.Errorf("解压 %s 大小不符：期望 %d，实际 %d", f.Name, f.UncompressedSize64, n)
		}
	}
	return nil
}

func decodeZipName(f *zip.File) (string, error) {
	name := f.Name
	if utf8.ValidString(name) {
		return name, nil
	}
	// Windows 中文环境打的 zip 可能是 GBK/GB18030 且未置 UTF-8 标志。
	dec, err := simplifiedchinese.GB18030.NewDecoder().String(name)
	if err != nil || !utf8.ValidString(dec) {
		return "", errors.New("非 UTF-8 文件名且无法按 GB18030 解码")
	}
	return dec, nil
}

func hasDrivePrefix(p string) bool {
	if len(p) < 2 {
		return false
	}
	c := p[0]
	return (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') && p[1] == ':'
}

func splitZipPath(p string) ([]string, error) {
	parts := strings.Split(p, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return nil, fmt.Errorf("zip 条目含上跳路径，拒绝: %s", p)
		}
		if strings.ContainsRune(seg, 0) {
			return nil, fmt.Errorf("zip 条目含 NUL，拒绝: %s", p)
		}
		out = append(out, seg)
	}
	return out, nil
}

func isJunkFile(base string) bool {
	switch strings.ToLower(base) {
	case ".ds_store", "thumbs.db", "desktop.ini":
		return true
	}
	return false
}

func limitList(list []string, n int) []string {
	if len(list) <= n {
		return list
	}
	return append(append([]string{}, list[:n]...), "…")
}

func ensureWithin(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return fmt.Errorf("路径越出目标目录: %s", target)
	}
	return nil
}

// ── tar.gz 历史副本 ──────────────────────────

// CountTree 统计目录下的条目数（含根目录本身），并拒绝符号链接/特殊文件。
func CountTree(srcDir string) (int, error) {
	count := 0
	err := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("目录含符号链接，拒绝处理: %s", p)
		}
		if d.IsDir() {
			count++
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("目录含特殊文件，拒绝处理: %s", p)
		}
		count++
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// TarGzDir 把 srcDir 打包成 dstFile（顶层条目名为 topName/），返回条目数。
func TarGzDir(srcDir, dstFile, topName string) (int, error) {
	f, err := openWriteNoFollow(dstFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("建历史副本临时文件失败: %w", err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	count := 0
	walkErr := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("目录含符号链接，拒绝备份: %s", p)
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		name := topName + "/"
		if rel != "." {
			name = topName + "/" + filepath.ToSlash(rel)
		}
		if d.IsDir() {
			if !strings.HasSuffix(name, "/") {
				name += "/"
			}
			h := &tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755, ModTime: info.ModTime()}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			count++
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("目录含特殊文件，拒绝备份: %s", p)
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o644
		}
		h := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: int64(perm), Size: info.Size(), ModTime: info.ModTime()}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		in, err := openNoFollow(p)
		if err != nil {
			return err
		}
		if fi, serr := in.Stat(); serr != nil || !fi.Mode().IsRegular() {
			_ = in.Close()
			return fmt.Errorf("备份源不是普通文件: %s", p)
		}
		_, cerr := io.Copy(tw, in)
		rerr := in.Close()
		if cerr != nil {
			return cerr
		}
		if rerr != nil {
			return rerr
		}
		count++
		return nil
	})
	if walkErr != nil {
		_ = tw.Close()
		_ = gz.Close()
		_ = f.Close()
		return 0, walkErr
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return 0, fmt.Errorf("收尾 tar 失败: %w", err)
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return 0, fmt.Errorf("收尾 gzip 失败: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, fmt.Errorf("关闭历史副本失败: %w", err)
	}
	return count, nil
}

// VerifyTarGz 完整读一遍历史副本，确认可解压、条目路径安全、顶层目录正确。
func VerifyTarGz(file, topName string) (int, error) {
	f, err := openNoFollow(file)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		return 0, errors.New("历史副本不是普通文件")
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("历史副本不是合法 gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	total := int64(0)
	topSeen := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("历史副本 tar 损坏: %w", err)
		}
		if count >= MaxEntries {
			return 0, fmt.Errorf("历史副本条目数超过上限 %d", MaxEntries)
		}
		name, err := cleanTarName(h.Name)
		if err != nil {
			return 0, err
		}
		if name == topName || strings.HasPrefix(name, topName+"/") {
			topSeen = true
		} else {
			return 0, fmt.Errorf("历史副本条目不在顶层目录 %s 下: %s", topName, h.Name)
		}
		switch h.Typeflag {
		case tar.TypeDir:
			count++
		case tar.TypeReg:
			if h.Size < 0 || h.Size > MaxUncompressed-total {
				return 0, fmt.Errorf("历史副本解压后总大小超过上限 %d MiB", MaxUncompressed>>20)
			}
			n, err := io.Copy(io.Discard, io.LimitReader(tr, MaxUncompressed-total+1))
			if err != nil {
				return 0, fmt.Errorf("历史副本内容损坏: %w", err)
			}
			total += n
			if total > MaxUncompressed {
				return 0, fmt.Errorf("历史副本解压后总大小超过上限 %d MiB", MaxUncompressed>>20)
			}
			count++
		default:
			return 0, fmt.Errorf("历史副本含不支持的条目类型: %s", h.Name)
		}
	}
	if !topSeen {
		return 0, errors.New("历史副本缺少顶层目录")
	}
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return 0, fmt.Errorf("历史副本 gzip 校验失败: %w", err)
	}
	return count, nil
}

// ExtractTarGz 把历史副本解压到 destDir，要求所有条目都在 expectTop 下。
func ExtractTarGz(file, destDir, expectTop string) (string, error) {
	f, err := openNoFollow(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("历史副本不是合法 gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	count := 0
	total := int64(0)

	topPath := filepath.Join(destDir, expectTop)
	if err := os.MkdirAll(topPath, 0o755); err != nil {
		return "", fmt.Errorf("建回退目录失败: %w", err)
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", fmt.Errorf("历史副本 tar 损坏: %w", err)
		}
		if count >= MaxEntries {
			return "", fmt.Errorf("历史副本条目数超过上限 %d", MaxEntries)
		}
		name, err := cleanTarName(h.Name)
		if err != nil {
			return "", err
		}
		segs := strings.Split(name, "/")
		if len(segs) == 0 || segs[0] != expectTop {
			return "", fmt.Errorf("历史副本条目不在顶层目录 %s 下: %s", expectTop, h.Name)
		}
		target := filepath.Join(destDir, filepath.FromSlash(name))
		if err := ensureWithin(destDir, target); err != nil {
			return "", err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			count++
			if err := os.MkdirAll(target, 0o755); err != nil {
				return "", fmt.Errorf("建回退目录失败: %w", err)
			}
		case tar.TypeReg:
			if h.Size < 0 || h.Size > MaxUncompressed-total {
				return "", fmt.Errorf("历史副本解压后总大小超过上限 %d MiB", MaxUncompressed>>20)
			}
			count++
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return "", fmt.Errorf("建回退目录失败: %w", err)
			}
			perm := os.FileMode(h.Mode) & 0o777
			if perm == 0 {
				perm = 0o644
			}
			out, err := openWriteNoFollow(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
			if err != nil {
				return "", fmt.Errorf("写回退文件失败: %w", err)
			}
			n, cerr := io.Copy(out, io.LimitReader(tr, MaxUncompressed-total+1))
			total += n
			errClose := out.Close()
			if cerr != nil {
				return "", fmt.Errorf("解压历史副本失败: %w", cerr)
			}
			if total > MaxUncompressed {
				return "", fmt.Errorf("历史副本解压后总大小超过上限 %d MiB", MaxUncompressed>>20)
			}
			if errClose != nil {
				return "", fmt.Errorf("关闭回退文件失败: %w", errClose)
			}
		default:
			return "", fmt.Errorf("历史副本含不支持的条目类型: %s", h.Name)
		}
	}
	return topPath, nil
}

func cleanTarName(name string) (string, error) {
	p := strings.ReplaceAll(name, "\\", "/")
	if p == "" || strings.HasPrefix(p, "/") || hasDrivePrefix(p) {
		return "", fmt.Errorf("历史副本条目路径不合法: %s", name)
	}
	segs := make([]string, 0)
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", fmt.Errorf("历史副本条目含上跳路径: %s", name)
		}
		segs = append(segs, seg)
	}
	if len(segs) == 0 {
		return "", fmt.Errorf("历史副本条目路径为空: %s", name)
	}
	return strings.Join(segs, "/"), nil
}
