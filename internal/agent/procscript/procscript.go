// Package procscript 是节点侧启停进程脚本的共享校验与执行逻辑。
//
// 后端上线单文件模式与进程管理共用同一套规则：脚本只能是目标目录下的
// 相对路径普通文件，禁止符号链接和跳出目录；bash 执行、60 秒超时、
// 64 KiB 输出上限，截断由调用方显式标记。
package procscript

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// Timeout 是单个启停脚本的执行超时。
	Timeout = 60 * time.Second
	// MaxOutputBytes 是脚本输出保留上限。
	MaxOutputBytes = 64 << 10
)

// CleanScriptName 校验脚本是目标目录下的相对路径，返回斜杠分隔的干净路径。
func CleanScriptName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("停/启进程脚本不能为空")
	}
	if filepath.IsAbs(s) || strings.HasPrefix(s, "/") || filepath.VolumeName(s) != "" || strings.Contains(s, `\`) {
		return "", errors.New("停/启进程脚本必须使用目标路径下的相对路径")
	}
	clean := filepath.Clean(filepath.FromSlash(s))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", errors.New("停/启进程脚本不能跳出目标路径")
	}
	return filepath.ToSlash(clean), nil
}

// CheckWithin 校验 p 不跳出 dir。
func CheckWithin(dir, p string) error {
	rel, err := filepath.Rel(dir, p)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("路径跳出目标目录")
	}
	return nil
}

// CheckScript 校验脚本是目标目录内真实存在的普通文件，且真实路径不跳出目录。
func CheckScript(realDir, script string) (string, error) {
	clean, err := CleanScriptName(script)
	if err != nil {
		return "", err
	}
	full := filepath.Join(realDir, filepath.FromSlash(clean))
	if err := CheckWithin(realDir, full); err != nil {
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
	if err := CheckWithin(realDir, real); err != nil {
		return "", fmt.Errorf("脚本真实路径跳出目标路径: %s", clean)
	}
	return clean, nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 {
		return len(p), nil
	}
	if b.buf.Len() >= b.max {
		if len(p) > 0 {
			b.truncated = true
		}
		return len(p), nil
	}
	rem := b.max - b.buf.Len()
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.truncated = true
	} else {
		b.buf.Write(p)
	}
	return len(p), nil
}

// RunBash 在 dir 下用 bash 执行 script，返回输出与是否被截断。
func RunBash(ctx context.Context, dir, script string) (string, bool, error) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		bash = "/bin/bash"
	}
	cctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bash, script)
	cmd.Dir = dir
	var out limitedBuffer
	out.max = MaxOutputBytes
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	if cctx.Err() == context.DeadlineExceeded {
		return out.buf.String(), out.truncated, fmt.Errorf("脚本执行超时（%s）", Timeout)
	}
	return out.buf.String(), out.truncated, err
}

// StopScriptBenign 判断停进程脚本的失败是否属于"进程不存在"。
func StopScriptBenign(output string, err error) bool {
	if err == nil {
		return true
	}
	low := strings.ToLower(output + " " + err.Error())
	for _, p := range []string{
		"no such process", "no process", "no matching process", "not running",
		"进程不存在", "没有找到进程", "未找到进程", "没有运行", "未运行", "进程未运行",
	} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}
