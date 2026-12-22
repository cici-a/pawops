// Package fsop 是 fs 六个能力在节点上的实现。
//
// 所有入口都先过 guard.Resolve 拿到真实路径，再用真实路径打开——校验和打开
// 用同一个路径，否则在两者之间换掉符号链接就能读到白名单外的内容（TOCTOU）。
package fsop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"paw/internal/agent/guard"
	"paw/internal/module"
	"paw/internal/proto"
)

const (
	// DefaultMaxBytes 是未指定 maxBytes 时的单次读取量。
	DefaultMaxBytes = 32 << 10
	// DefaultEntries 是未指定 maxEntries 时的目录条数。
	DefaultEntries = 200
	// MaxEntries 是目录条数上限。
	MaxEntries = 2000
	// DefaultLines 是未指定 lines 时的尾部行数。
	DefaultLines = 200
	// MaxLines 是尾部行数上限。
	MaxLines = 5000
	// DefaultMatches 是未指定 maxMatches 时的命中上限。
	DefaultMatches = 100
	// MaxMatches 是命中上限。
	MaxMatches = 2000
	// MaxContext 是 grep 上下文行数上限。
	MaxContext = 20

	// lineCountLimit 超过它就不在 stat 里数行：数一个 1 GB 日志要读 1 GB，
	// 而 stat 是用来"快速看一眼"的。
	lineCountLimit = 8 << 20
	// maxLineBytes 是单行保留上限。超长的行仍然被完整消费，只是不完整保留，
	// 并在文本末尾标出来——静默截断会让调用方以为读全了。
	maxLineBytes = 1 << 20
	// maxTailScan 是 tail 向前回溯的上限，防止极端长行把内存吃光。
	maxTailScan = 8 << 20
)

// Ops 用一份白名单执行文件操作。
type Ops struct {
	w module.Whitelist
}

// New 构造 Ops。
func New(w module.Whitelist) *Ops { return &Ops{w: w} }

func (o *Ops) resolve(p string, mode guard.Mode) (string, error) {
	return guard.New(o.w).Resolve(p, mode)
}

// ── stat ──────────────────────────────────

// Stat 返回文件元信息。
func (o *Ops) Stat(ctx context.Context, in proto.StatIn) (proto.StatOut, error) {
	real, err := o.resolve(in.Path, guard.Read)
	if err != nil {
		return proto.StatOut{}, err
	}

	info, err := os.Stat(real)
	if err != nil {
		return proto.StatOut{}, fmt.Errorf("stat %s 失败: %w", in.Path, err)
	}

	out := proto.StatOut{
		Type:  typeOf(info),
		Size:  info.Size(),
		Mode:  info.Mode().String(),
		Mtime: info.ModTime().UTC().Format(time.RFC3339),
	}

	if info.Mode().IsRegular() && info.Size() <= lineCountLimit {
		n, err := countLines(real)
		if err != nil {
			return proto.StatOut{}, err
		}
		out.LineCount = &n
	}

	return out, nil
}

// ── list ──────────────────────────────────

// List 列出目录内容，按名字排序，用 cursor 翻页。
func (o *Ops) List(ctx context.Context, in proto.ListIn) (module.Page[proto.Entry], error) {
	real, err := o.resolve(in.Path, guard.Read)
	if err != nil {
		return module.Page[proto.Entry]{}, err
	}

	limit, err := clamp(in.MaxEntries, DefaultEntries, MaxEntries, "maxEntries")
	if err != nil {
		return module.Page[proto.Entry]{}, err
	}

	entries, err := os.ReadDir(real)
	if err != nil {
		return module.Page[proto.Entry]{}, fmt.Errorf("列目录 %s 失败: %w", in.Path, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	start := 0
	if in.Cursor != "" {
		after, err := decodeCursor(in.Cursor)
		if err != nil {
			return module.Page[proto.Entry]{}, err
		}
		// 游标是"上一页最后一个 name"，所以从第一个严格大于它的条目开始。
		start = sort.Search(len(entries), func(i int) bool { return entries[i].Name() > after })
	}

	end := start + limit
	if end > len(entries) {
		end = len(entries)
	}

	items := make([]proto.Entry, 0, end-start)
	for _, e := range entries[start:end] {
		items = append(items, entryOf(real, e))
	}

	page := module.Page[proto.Entry]{Items: items}
	if end < len(entries) && len(items) > 0 {
		page.Truncated = true
		page.NextCursor = encodeCursor(items[len(items)-1].Name)
	}
	return page, nil
}

func entryOf(dir string, e os.DirEntry) proto.Entry {
	out := proto.Entry{Name: e.Name(), Type: "other"}

	info, err := e.Info()
	if err != nil {
		return out
	}

	out.Type = typeOf(info)
	out.Size = info.Size()
	out.Mode = info.Mode().String()
	out.Mtime = info.ModTime().UTC().Format(time.RFC3339)

	if info.Mode()&os.ModeSymlink != 0 {
		if target, err := os.Readlink(filepath.Join(dir, e.Name())); err == nil {
			out.Target = target
		}
	}
	return out
}

// ── read ──────────────────────────────────

// Read 从 offsetBytes 起读一段文本，按 UTF-8 边界收尾。
func (o *Ops) Read(ctx context.Context, in proto.ReadIn) (module.Page[proto.Chunk], error) {
	real, err := o.resolve(in.Path, guard.Read)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}
	if in.OffsetBytes < 0 {
		return module.Page[proto.Chunk]{}, errors.New("offsetBytes 不能为负")
	}
	maxBytes, err := clampMaxBytes(in.MaxBytes)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}

	f, size, err := openRegular(real, in.Path)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}
	defer f.Close()

	if in.OffsetBytes >= size {
		// 已经读到末尾。返回空页而不是错误：调用方按 cursor 一直读到底，
		// 到底了收到错误会把"读完"当成"失败"。
		return module.Page[proto.Chunk]{}, nil
	}

	buf, err := readAt(f, in.OffsetBytes, maxBytes)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}

	buf = trimToRuneBoundary(buf)
	if len(buf) == 0 {
		return module.Page[proto.Chunk]{}, fmt.Errorf(
			"在偏移 %d 处切不出完整的 UTF-8 字符，maxBytes=%d 太小", in.OffsetBytes, maxBytes)
	}

	next := in.OffsetBytes + int64(len(buf))
	page := module.Page[proto.Chunk]{Items: []proto.Chunk{{
		Offset: in.OffsetBytes,
		Bytes:  len(buf),
		Text:   string(buf),
	}}}
	if next < size {
		page.Truncated = true
		page.NextCursor = strconv.FormatInt(next, 10)
	}
	return page, nil
}

// ── range ─────────────────────────────────

// Range 按字节原样返回一段内容，不按 UTF-8 收尾。
//
// 和 Read 的差别是实质性的：Read 给人看，切在字符边界上；Range 给"拼回一个
// 文件"用，切在哪就是哪，非 UTF-8 的内容走 Base64 而不是替换字符。
func (o *Ops) Range(ctx context.Context, in proto.RangeIn) (module.Page[proto.Chunk], error) {
	real, err := o.resolve(in.Path, guard.Read)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}
	if in.StartByte < 0 {
		return module.Page[proto.Chunk]{}, errors.New("startByte 不能为负")
	}
	maxBytes, err := clampMaxBytes(in.MaxBytes)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}

	f, size, err := openRegular(real, in.Path)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}
	defer f.Close()

	if in.StartByte >= size {
		return module.Page[proto.Chunk]{}, nil
	}

	buf, err := readAt(f, in.StartByte, maxBytes)
	if err != nil {
		return module.Page[proto.Chunk]{}, err
	}

	chunk := proto.Chunk{Offset: in.StartByte, Bytes: len(buf)}
	if utf8.Valid(buf) {
		chunk.Text = string(buf)
	} else {
		chunk.Base64 = base64.StdEncoding.EncodeToString(buf)
	}

	next := in.StartByte + int64(len(buf))
	page := module.Page[proto.Chunk]{Items: []proto.Chunk{chunk}}
	if next < size {
		page.Truncated = true
		page.NextCursor = strconv.FormatInt(next, 10)
	}
	return page, nil
}

// ── tail ──────────────────────────────────

// Tail 返回文件末尾若干行。
func (o *Ops) Tail(ctx context.Context, in proto.TailIn) (proto.TailOut, error) {
	real, err := o.resolve(in.Path, guard.Read)
	if err != nil {
		return proto.TailOut{}, err
	}

	lines, err := clamp(in.Lines, DefaultLines, MaxLines, "lines")
	if err != nil {
		return proto.TailOut{}, err
	}

	f, size, err := openRegular(real, in.Path)
	if err != nil {
		return proto.TailOut{}, err
	}
	defer f.Close()

	if size == 0 {
		return proto.TailOut{}, nil
	}

	// 从尾部向前读，凑够行数就停。整读一个 10 GB 的日志只为看最后 200 行
	// 是不可接受的。
	const chunk = 64 << 10
	var (
		data []byte
		nl   int
		pos  = size
	)
	for pos > 0 && nl <= lines && len(data) < maxTailScan {
		n := int64(chunk)
		if pos < n {
			n = pos
		}
		pos -= n

		b := make([]byte, n)
		if _, err := f.ReadAt(b, pos); err != nil && !errors.Is(err, io.EOF) {
			return proto.TailOut{}, fmt.Errorf("读 %s 失败: %w", in.Path, err)
		}
		nl += bytes.Count(b, []byte{'\n'})
		data = append(b, data...)
	}

	start := lastLinesStart(data, lines)
	text := string(data[start:])

	return proto.TailOut{
		Text:       text,
		ByteOffset: pos + int64(start),
		Lines:      strings.Count(text, "\n"),
	}, nil
}

// ── grep ──────────────────────────────────

// Grep 按 RE2 正则扫描文件，返回命中行与上下文。
func (o *Ops) Grep(ctx context.Context, in proto.GrepIn) (module.Page[proto.Match], error) {
	real, err := o.resolve(in.Path, guard.Read)
	if err != nil {
		return module.Page[proto.Match]{}, err
	}
	if in.Pattern == "" {
		return module.Page[proto.Match]{}, errors.New("pattern 不能为空")
	}
	if in.OffsetBytes < 0 {
		return module.Page[proto.Match]{}, errors.New("offsetBytes 不能为负")
	}

	re, err := regexp.Compile(in.Pattern)
	if err != nil {
		return module.Page[proto.Match]{}, fmt.Errorf("pattern 不是合法正则（RE2）: %w", err)
	}

	maxMatches, err := clamp(in.MaxMatches, DefaultMatches, MaxMatches, "maxMatches")
	if err != nil {
		return module.Page[proto.Match]{}, err
	}
	contextLines, err := clamp(in.ContextLines, 0, MaxContext, "contextLines")
	if err != nil {
		return module.Page[proto.Match]{}, err
	}

	f, size, err := openRegular(real, in.Path)
	if err != nil {
		return module.Page[proto.Match]{}, err
	}
	defer f.Close()

	if in.OffsetBytes >= size {
		return module.Page[proto.Match]{}, nil
	}
	if _, err := f.Seek(in.OffsetBytes, io.SeekStart); err != nil {
		return module.Page[proto.Match]{}, fmt.Errorf("定位失败: %w", err)
	}

	r := bufio.NewReaderSize(f, 64<<10)

	var (
		items   []proto.Match
		history []proto.Match
		hits    int
		lineNo  int64
		off     = in.OffsetBytes
		pending int
		lastOff int64 = -1
	)

	for {
		raw, consumed, over, rerr := readLineCapped(r, maxLineBytes)
		if consumed == 0 && rerr != nil {
			break
		}

		lineStart := off
		off += int64(consumed)
		lineNo++

		text := strings.TrimRight(string(raw), "\r\n")
		if over {
			text += "…（本行超过 1 MiB，已截断显示）"
		}

		hit := re.MatchString(text)
		m := proto.Match{Offset: lineStart, Line: lineNo, Text: text, Hit: hit}

		if hit {
			if hits >= maxMatches {
				// 到上限了。游标指向这一行，下次从它继续——不是从下一行，
				// 否则这一行就永远读不到了。
				return module.Page[proto.Match]{
					Items:      items,
					Truncated:  true,
					NextCursor: strconv.FormatInt(lineStart, 10),
				}, nil
			}
			hits++

			// 前置上下文：history 里还没发过的那些。
			for _, h := range history {
				if h.Offset > lastOff {
					items = append(items, h)
					lastOff = h.Offset
				}
			}
			if lineStart > lastOff {
				items = append(items, m)
				lastOff = lineStart
			}
			pending = contextLines
		} else if pending > 0 {
			if lineStart > lastOff {
				items = append(items, m)
				lastOff = lineStart
			}
			pending--
		}

		if contextLines > 0 {
			history = append(history, m)
			if len(history) > contextLines {
				history = history[1:]
			}
		}

		if rerr != nil {
			break
		}
	}

	return module.Page[proto.Match]{Items: items}, nil
}

// ── 辅助 ──────────────────────────────────

func openRegular(path, shown string) (*os.File, int64, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, 0, fmt.Errorf("打开 %s 失败: %w", shown, err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, fmt.Errorf("读 %s 元信息失败: %w", shown, err)
	}
	if info.IsDir() {
		f.Close()
		return nil, 0, fmt.Errorf("%s 是目录，用 fs.list", shown)
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, 0, fmt.Errorf("%s 不是普通文件", shown)
	}
	return f, info.Size(), nil
}

func readAt(f *os.File, offset int64, max int) ([]byte, error) {
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("定位到 %d 失败: %w", offset, err)
	}
	buf := make([]byte, max)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("读失败: %w", err)
	}
	return buf[:n], nil
}

// trimToRuneBoundary 砍掉末尾不完整的 UTF-8 字符。
//
// 不砍的话，半个汉字会被 json 编码成替换字符——调用方看到的是被悄悄改坏的
// 数据，而它完全无法察觉。
func trimToRuneBoundary(b []byte) []byte {
	for len(b) > 0 {
		if utf8.Valid(b) {
			return b
		}
		// 从尾部回退到上一个合法起点。
		i := len(b) - 1
		for i > 0 && !utf8.RuneStart(b[i]) {
			i--
		}
		if i == 0 {
			return nil
		}
		b = b[:i]
	}
	return b
}

func countLines(path string) (int64, error) {
	f, err := openNoFollow(path)
	if err != nil {
		return 0, fmt.Errorf("数行数时打开 %s 失败: %w", path, err)
	}
	defer f.Close()

	r := bufio.NewReaderSize(f, 64<<10)
	var n int64
	for {
		_, consumed, _, err := readLineCapped(r, maxLineBytes)
		if consumed > 0 {
			n++
		}
		if err != nil {
			break
		}
	}
	return n, nil
}

// readLineCapped 读一行，保留前 max 字节，但**完整消费**整行。
//
// 返回 consumed 是真实消费的字节数（含换行），所以调用方可以准确推进偏移——
// 用 len(line) 推进的话，超长行会让后续所有偏移都错位。
func readLineCapped(r *bufio.Reader, max int) (line []byte, consumed int, over bool, err error) {
	for {
		chunk, e := r.ReadSlice('\n')
		consumed += len(chunk)

		if len(line) < max {
			take := max - len(line)
			if take > len(chunk) {
				take = len(chunk)
			}
			line = append(line, chunk[:take]...)
			if take < len(chunk) {
				over = true
			}
		} else if len(chunk) > 0 {
			over = true
		}

		if e == bufio.ErrBufferFull {
			continue
		}
		return line, consumed, over, e
	}
}

// lastLinesStart 返回最后 lines 行的起始下标。
func lastLinesStart(data []byte, lines int) int {
	if lines <= 0 {
		return len(data)
	}

	end := len(data)
	if end > 0 && data[end-1] == '\n' {
		end-- // 末尾的换行不算多出一行
	}

	count := 0
	for i := end - 1; i >= 0; i-- {
		if data[i] == '\n' {
			count++
			if count == lines {
				return i + 1
			}
		}
	}
	return 0
}

func typeOf(info os.FileInfo) string {
	switch {
	case info.IsDir():
		return "dir"
	case info.Mode()&os.ModeSymlink != 0:
		return "symlink"
	case info.Mode().IsRegular():
		return "file"
	default:
		return "other"
	}
}

// clampMaxBytes 校验单次读取量。超过上限**报错**，不静默裁剪——
// 静默裁剪让人以为看全了，其实没看全。
func clampMaxBytes(v int) (int, error) {
	if v == 0 {
		return DefaultMaxBytes, nil
	}
	if v < 0 {
		return 0, errors.New("maxBytes 不能为负")
	}
	if v > module.MaxTextBytes {
		return 0, fmt.Errorf("maxBytes 上限 %d，收到 %d；超出的部分请用 cursor 续读",
			module.MaxTextBytes, v)
	}
	return v, nil
}

func clamp(v, def, max int, name string) (int, error) {
	if v == 0 {
		return def, nil
	}
	if v < 0 {
		return 0, fmt.Errorf("%s 不能为负", name)
	}
	if v > max {
		return 0, fmt.Errorf("%s 上限 %d，收到 %d", name, max, v)
	}
	return v, nil
}

func encodeCursor(name string) string {
	return base64.StdEncoding.EncodeToString([]byte(name))
}

func decodeCursor(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", fmt.Errorf("cursor 不合法: %w", err)
	}
	return string(b), nil
}
