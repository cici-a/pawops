// Package scriptop 是节点侧的脚本落盘与执行。
//
// 脚本写到 managedScriptDir/<scriptId>，权限 0700。执行前**再算一次 sha256**
// 并与 CP 给的比对：不一致就拒绝执行。CP 与节点内容不一致时，跑起来的是
// 另一份东西——那比不跑更糟。
//
// 日志落在 managedScriptDir/logs/<scriptId>.log，执行后保留。不留日志的话
// "上次跑出什么"就只剩 CP 响应里那一段。
package scriptop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"paw/internal/agent/guard"
	"paw/internal/module"
	"paw/internal/proto"
)

// MaxOutput 是 stdout / stderr 各自保留的上限。
const MaxOutput = 64 << 10

// DefaultTimeout 是默认执行超时（小于 CP 的任务超时）。
const DefaultTimeout = 8 * time.Second

// Ops 用一份白名单执行脚本操作。
type Ops struct {
	w module.Whitelist
}

// New 构造 Ops。
func New(w module.Whitelist) *Ops { return &Ops{w: w} }

// scriptPath 返回 managedScriptDir 下的脚本文件路径。
func (o *Ops) scriptPath(id string) (string, error) {
	if o.w.ScriptDir == "" {
		return "", errors.New("未配置 managedScriptDir：节点不知道该把脚本放哪")
	}
	if id == "" || len(id) > 64 {
		return "", errors.New("scriptId 不合法")
	}
	for _, r := range id {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-'
		if !ok {
			return "", fmt.Errorf("scriptId 含非法字符 %q", r)
		}
	}
	return filepath.Join(o.w.ScriptDir, id), nil
}

// Put 把脚本正文写到 managedScriptDir/<scriptId>。
func (o *Ops) Put(ctx context.Context, in proto.ScriptPutIn) (proto.ScriptPutOut, error) {
	path, err := o.scriptPath(in.ScriptID)
	if err != nil {
		return proto.ScriptPutOut{}, err
	}

	got := sha256Hex([]byte(in.Content))
	if in.SHA256 != "" && got != in.SHA256 {
		return proto.ScriptPutOut{}, fmt.Errorf("sha256 不一致：CP 说 %s，实际 %s", in.SHA256, got)
	}

	if err := os.MkdirAll(o.w.ScriptDir, 0o700); err != nil {
		return proto.ScriptPutOut{}, fmt.Errorf("建脚本目录失败: %w", err)
	}
	if err := os.WriteFile(path, []byte(in.Content), 0o700); err != nil {
		return proto.ScriptPutOut{}, fmt.Errorf("写脚本失败: %w", err)
	}

	return proto.ScriptPutOut{Path: path, SHA256: got, Bytes: len(in.Content)}, nil
}

// Execute 校验 sha256 后执行脚本。
func (o *Ops) Execute(ctx context.Context, in proto.ScriptExecuteIn) (proto.ScriptExecuteOut, error) {
	path, err := o.scriptPath(in.ScriptID)
	if err != nil {
		return proto.ScriptExecuteOut{}, err
	}

	body, err := os.ReadFile(path)
	if err != nil {
		return proto.ScriptExecuteOut{}, fmt.Errorf("读脚本失败（先 put 再 execute）: %w", err)
	}
	got := sha256Hex(body)
	if in.SHA256 != "" && got != in.SHA256 {
		return proto.ScriptExecuteOut{}, fmt.Errorf("节点上的脚本与 CP 不一致：期望 %s，实际 %s", in.SHA256, got)
	}

	runCtx, cancel := context.WithTimeout(ctx, DefaultTimeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, shellPath(), path)
	cmd.Env = os.Environ()

	var stdout, stderr limitedBuffer
	stdout.limit = MaxOutput
	stderr.limit = MaxOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)

	out := proto.ScriptExecuteOut{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		Truncated:  stdout.truncated || stderr.truncated,
		TimedOut:   runCtx.Err() == context.DeadlineExceeded,
		DurationMs: duration.Milliseconds(),
	}
	if cmd.ProcessState != nil {
		out.ExitCode = cmd.ProcessState.ExitCode()
	}
	if runErr != nil && out.ExitCode == 0 && !out.TimedOut {
		return proto.ScriptExecuteOut{}, fmt.Errorf("启动脚本失败: %w", runErr)
	}
	if out.TimedOut {
		out.ExitCode = -1
	}

	// 日志落盘，执行后保留。
	logPath := filepath.Join(o.w.ScriptDir, "logs", in.ScriptID+".log")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err == nil {
		entry := fmt.Sprintf("--- %s exit=%d duration=%dms\n%s%s\n",
			time.Now().Format(time.RFC3339), out.ExitCode, out.DurationMs,
			out.Stdout, out.Stderr)
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.WriteString(entry)
			_ = f.Close()
			out.LogPath = logPath
		}
	}

	return out, nil
}

// Read 读一个脚本文件的正文（adopt 用）。
func (o *Ops) Read(ctx context.Context, in proto.ScriptReadIn) (proto.ScriptReadOut, error) {
	real, err := guard.New(o.w).Resolve(in.Path, guard.Read)
	if err != nil {
		return proto.ScriptReadOut{}, err
	}

	body, err := os.ReadFile(real)
	if err != nil {
		return proto.ScriptReadOut{}, fmt.Errorf("读 %s 失败: %w", in.Path, err)
	}
	return proto.ScriptReadOut{
		Content: string(body),
		SHA256:  sha256Hex(body),
		Bytes:   len(body),
	}, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func shellPath() string {
	if runtime.GOOS == "windows" {
		return "cmd.exe"
	}
	return "/bin/sh"
}

// limitedBuffer 是带上限的字节缓冲（与 execop 同形，各自独立以免跨模块依赖）。
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	room := b.limit - b.buf.Len()
	if room <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		b.buf.Write(p[:room])
		b.truncated = true
		return len(p), nil
	}
	b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }
