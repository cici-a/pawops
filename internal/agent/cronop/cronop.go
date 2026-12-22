// Package cronop 在节点上采集定时任务。
//
// 三个来源尽量都读，读不到就跳过：普通用户读不到 /etc/cron.d 是常态，
// 不该让整次采集失败。
package cronop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"paw/internal/cronparse"
	"paw/internal/proto"
)

// Collect 采集本机的定时任务，返回可直接上报的清单。
//
// 读不到任何来源时返回空清单而不是错误：一台机没有任何定时任务是正常状态。
func Collect(ctx context.Context) (proto.CronReport, error) {
	var all []proto.CronEntry
	unreadable := false

	text, readable, ok := userCrontab(ctx)
	if !readable {
		unreadable = true
	} else if ok {
		all = append(all, convert(text, cronparse.SourceUserCrontab, "")...)
	}

	if text, ok, readable := readText("/etc/crontab"); !readable {
		unreadable = true
	} else if ok {
		all = append(all, convert(text, cronparse.SourceEtcCrontab, "/etc/crontab")...)
	}

	// /etc/cron.d/* 每个文件一份，文件名进 source_file。
	ents, err := os.ReadDir("/etc/cron.d")
	if err != nil {
		if !os.IsNotExist(err) {
			unreadable = true
		}
	} else {
		for _, e := range ents {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !cronDFileName(e.Name()) {
				continue
			}
			p := filepath.Join("/etc/cron.d", e.Name())
			if text, ok, readable := readText(p); !readable {
				unreadable = true
			} else if ok {
				all = append(all, convert(text, cronparse.SourceCronD, p)...)
			}
		}
	}

	all = appendSpoolCrontabs(all, currentUsername())

	// 任一来源因权限/IO 错误读不到时直接失败，CP 不会收到空清单去覆盖旧脚本。
	// 来源不存在（如 Windows 没有 /etc/cron.d）不算失败。
	if unreadable {
		return proto.CronReport{}, errors.New("有定时任务来源不可读，保留上次采集结果")
	}
	return proto.CronReport{
		Entries:     all,
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// appendSpoolCrontabs 在 root 运行时补读系统 spool 里的其他用户 crontab。
// 非 root 读不到 spool 是常态，按 best-effort 忽略错误；当前用户已由
// `crontab -l` 采集，按用户名去重。
func appendSpoolCrontabs(all []proto.CronEntry, current string) []proto.CronEntry {
	seen := map[string]bool{}
	if current != "" {
		seen[current] = true
	}
	for _, dir := range []string{"/var/spool/cron/crontabs", "/var/spool/cron"} {
		ents, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			name := e.Name()
			if e.IsDir() || strings.HasPrefix(name, ".") || seen[name] {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() {
				continue
			}
			p := filepath.Join(dir, name)
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			entries := convert(string(b), cronparse.SourceUserCrontab, p)
			for i := range entries {
				entries[i].RunAs = name
			}
			all = append(all, entries...)
			seen[name] = true
		}
	}
	return all
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		name := u.Username
		if i := strings.LastIndexAny(name, `\/`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return os.Getenv("USER")
}

// cronDFileName 只接受 cron 守护进程会读取的文件名；备份文件/临时文件不上报。
func cronDFileName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// userCrontab 跑 `crontab -l` 读当前用户的定时任务。
//
// 退出码非 0 不一定是故障：没有 crontab 的用户，crontab 会返回 1 并打印
// "no crontab for xxx"。那是"没有任务"，不是"采集失败"。
// userCrontab 返回 (文本, 来源是否可读, 是否有内容)。crontab 命令不存在或
// 明确提示 no crontab 视为“可读但为空”；权限/其他错误视为不可读。
func userCrontab(ctx context.Context) (string, bool, bool) {
	out, err := exec.CommandContext(ctx, "crontab", "-l").Output()
	if err == nil {
		return string(out), true, true
	}

	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if strings.Contains(strings.ToLower(string(ee.Stderr)), "no crontab") {
			return "", true, false
		}
		return "", false, false
	}
	// 命令不存在（如 Windows 测试机）等同于该来源不存在。
	if errors.Is(err, exec.ErrNotFound) {
		return "", true, false
	}
	return "", false, false
}

func readText(path string) (string, bool, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "", false, true
		}
		return "", false, false
	}
	return string(b), true, true
}

// convert 把解析结果转成上报格式。
//
// 标签注释与空行不上报：它们不是任务，留着只会让 CP 侧多出几百条噪音。
func convert(text string, source cronparse.Source, file string) []proto.CronEntry {
	parsed, _ := cronparse.Parse(text, source)

	out := make([]proto.CronEntry, 0, len(parsed))
	for _, e := range parsed {
		if e.Kind != cronparse.KindActive && e.Kind != cronparse.KindDisabled {
			continue
		}
		out = append(out, proto.CronEntry{
			Source:      string(e.Source),
			SourceFile:  file,
			RunAs:       e.RunAs,
			Schedule:    e.Schedule,
			Command:     e.Command,
			ScriptPath:  e.ScriptPath,
			LogPath:     e.LogPath,
			Args:        e.Args,
			Description: e.Description,
			Enabled:     e.Kind == cronparse.KindActive,
			Raw:         e.Raw,
			RawHash:     hashLine(e.Raw),
			LineNo:      e.LineNo,
			Notes:       e.Notes,
		})
	}
	return out
}

func hashLine(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
