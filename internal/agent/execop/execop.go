// Package execop 是节点侧的受控执行。
//
// 三条硬纪律：
//
//  1. os/exec 逐元素传参，**shell 永远不参与**。argv 里的 "; rm -rf /" 就是
//     一个普通字符串参数，不会变成命令。
//  2. 超时杀整个进程组，不是只杀父进程——否则子进程会变成孤儿继续跑。
//  3. exit code 非零**不是错误**。工具调用的成功与否看"程序有没有跑起来"，
//     不看程序自己返回什么。调用方要读 exitCode。
package execop

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"time"

	"paw/internal/agent/guard"
	"paw/internal/core/querycmd"
	"paw/internal/module"
	"paw/internal/proto"
)

const (
	// MaxOutput 是 stdout / stderr 各自保留的上限。
	MaxOutput = 64 << 10
	// DefaultTimeout 是默认超时。
	//
	// 8 秒不是随便定的：CP 的任务超时默认 10 秒，执行必须比它短，否则 CP
	// 那边先超时、结果永远回不来，调用方只会看到一个含糊的"节点超时"。
	DefaultTimeout = 8 * time.Second
	// MaxTimeout 是 timeoutSeconds 的上限。
	MaxTimeout = 8 * time.Second
)

// Ops 用一份白名单执行程序。
type Ops struct {
	w module.Whitelist
}

// New 构造 Ops。
func New(w module.Whitelist) *Ops { return &Ops{w: w} }

// resolveExec 先走 execDirs/execFiles 白名单；查询命令则允许走与 CP 一致的
// 安全查询通道（不要求 execDirs 覆盖 /usr/bin/df 等），但危险命令仍被拒。
func (o *Ops) resolveExec(entry string) (string, error) {
	g := guard.New(o.w)
	real, err := g.Resolve(entry, guard.Exec)
	if err == nil {
		return real, nil
	}
	if !isSystemBin(entry) || !querycmd.SafeToRun(path.Base(entry)) {
		return "", err
	}
	realQ, qerr := filepath.EvalSymlinks(filepath.Clean(entry))
	if qerr != nil {
		return "", err
	}
	if path.Base(filepath.ToSlash(realQ)) != path.Base(entry) || !isSystemBin(filepath.ToSlash(realQ)) {
		return "", err
	}
	for _, d := range o.w.Deny {
		if module.MatchesDeny(d, filepath.ToSlash(entry)) || module.MatchesDeny(d, filepath.ToSlash(realQ)) {
			return "", err
		}
	}
	info, serr := os.Stat(realQ)
	if serr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", err
	}
	return realQ, nil
}

var systemBinDirs = map[string]bool{
	"/bin": true, "/usr/bin": true, "/sbin": true, "/usr/sbin": true,
	"/usr/local/bin": true, "/usr/local/sbin": true,
}

func isSystemBin(p string) bool {
	clean := path.Clean(filepath.ToSlash(p))
	return path.IsAbs(clean) && systemBinDirs[path.Dir(clean)]
}

// Run 执行一个白名单内的程序。
func (o *Ops) Run(ctx context.Context, in proto.ExecIn) (proto.ExecOut, error) {
	if in.ExecEntry == "" {
		return proto.ExecOut{}, errors.New("execEntry 不能为空")
	}

	real, err := o.resolveExec(in.ExecEntry)
	if err != nil {
		return proto.ExecOut{}, err
	}

	timeout := DefaultTimeout
	if in.TimeoutSeconds > 0 {
		timeout = time.Duration(in.TimeoutSeconds) * time.Second
		if timeout > MaxTimeout {
			timeout = MaxTimeout
		}
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, real, in.Argv...)
	// 独立的进程组：超时要杀整组，不然子进程会活下来。
	// 非 Unix 平台上这是空操作。
	setProcGroup(cmd)
	cmd.Cancel = func() error { return killGroup(cmd) }

	var stdout, stderr limitedBuffer
	stdout.limit = MaxOutput
	stderr.limit = MaxOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	runErr := cmd.Run()
	duration := time.Since(start)

	out := proto.ExecOut{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		Truncated:  stdout.truncated || stderr.truncated,
		TimedOut:   runCtx.Err() == context.DeadlineExceeded,
		DurationMs: duration.Milliseconds(),
	}

	if cmd.ProcessState != nil {
		out.ExitCode = cmd.ProcessState.ExitCode()
	}

	// 非零退出码不是工具失败：程序跑起来了，只是它自己返回了非零。
	// 只有"没能启动"才是错误。
	if runErr != nil && out.ExitCode == 0 && !out.TimedOut {
		return proto.ExecOut{}, fmt.Errorf("启动 %s 失败: %w", in.ExecEntry, runErr)
	}
	if out.TimedOut {
		out.ExitCode = -1
	}

	return out, nil
}

// limitedBuffer 是带上限的字节缓冲。
//
// 超过上限后继续接收但不保留——直接截断读会导致子进程写管道阻塞，命令
// 永远跑不完。Truncated 必须显式标出来：静默截断会让调用方以为输出完整。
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
