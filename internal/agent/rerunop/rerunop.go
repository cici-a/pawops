// Package rerunop 是节点侧的"重跑脚本"。
//
// 控制台脚本列表上点"运行"时下发。重跑按固定模板落日志：
//
//	cd <脚本目录> && bash <脚本名> <传参> >> ./log/<脚本名>_<yyyymmdd>.log
//
// 实现上不用 shell：cmd.Dir 就是 cd，日志由节点自己打开文件重定向。这样
// 脚本名与参数里的任何 shell 元字符都只是普通字符。
//
// 脚本在后台跑，启动后立刻返回——生产上的调度脚本动辄几分钟，等它跑完
// 只会让控制台请求超时。
package rerunop

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"paw/internal/proto"
)

// Run 启动一次重跑。
func Run(in proto.ScriptRerunIn) (proto.ScriptRerunOut, error) {
	if in.RunAs != "" {
		cur, err := user.Current()
		if err != nil {
			return proto.ScriptRerunOut{}, fmt.Errorf("查当前运行用户失败: %w", err)
		}
		if in.RunAs != cur.Username {
			return proto.ScriptRerunOut{}, fmt.Errorf("当前 agent 用户 %s 无权以 %s 身份重跑脚本", cur.Username, in.RunAs)
		}
	}
	dir, err := checkDir(in.Dir)
	if err != nil {
		return proto.ScriptRerunOut{}, err
	}
	if err := checkScript(in.Script); err != nil {
		return proto.ScriptRerunOut{}, err
	}

	scriptPath := filepath.Join(dir, in.Script)
	if fi, serr := os.Lstat(scriptPath); serr != nil || !fi.Mode().IsRegular() {
		return proto.ScriptRerunOut{}, fmt.Errorf("脚本不存在或不是普通文件: %q", in.Script)
	}

	logDir := filepath.Join(dir, "log")
	if fi, lerr := os.Lstat(logDir); lerr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return proto.ScriptRerunOut{}, fmt.Errorf("日志目录 %q 不是普通目录", logDir)
		}
	} else if !os.IsNotExist(lerr) {
		return proto.ScriptRerunOut{}, fmt.Errorf("查日志目录失败: %w", lerr)
	} else if err := os.MkdirAll(logDir, 0o755); err != nil {
		return proto.ScriptRerunOut{}, fmt.Errorf("建日志目录失败: %w", err)
	}
	logPath := filepath.Join(logDir, fmt.Sprintf("%s_%s.log", in.Script, time.Now().Format("20060102")))

	f, err := openNoFollow(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return proto.ScriptRerunOut{}, fmt.Errorf("打开日志文件失败: %w", err)
	}
	if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return proto.ScriptRerunOut{}, fmt.Errorf("日志文件不是普通文件: %q", logPath)
	}

	argv := append([]string{in.Script}, in.Args...)
	bash, err := bashPath()
	if err != nil {
		_ = f.Close()
		return proto.ScriptRerunOut{}, err
	}
	cmd := exec.Command(bash, argv...)
	cmd.Dir = dir
	cmd.Stdout = f
	cmd.Stderr = f
	detach(cmd)

	if err := cmd.Start(); err != nil {
		f.Close()
		return proto.ScriptRerunOut{}, fmt.Errorf("启动脚本失败: %w", err)
	}

	// 后台等它结束再关日志文件，不然 fd 会一直开着；不阻塞调用方。
	go func() {
		_ = cmd.Wait()
		_ = f.Close()
	}()

	line := "cd " + dir + " && bash " + strings.Join(argv, " ")
	return proto.ScriptRerunOut{
		Command: line,
		LogPath: logPath,
		PID:     cmd.Process.Pid,
	}, nil
}

func bashPath() (string, error) {
	for _, p := range []string{"/bin/bash", "/usr/bin/bash"} {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("找不到 /bin/bash 或 /usr/bin/bash")
}

// checkDir 只接受绝对路径，且必须是目录。
func checkDir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("脚本目录不能为空")
	}
	clean := filepath.Clean(dir)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("脚本目录必须是绝对路径: %q", dir)
	}
	st, err := os.Stat(clean)
	if err != nil {
		return "", fmt.Errorf("脚本目录不可用: %w", err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("不是目录: %q", clean)
	}
	return clean, nil
}

// checkScript 只接受纯文件名：不允许带目录，也不允许以 - 开头（会被 bash 当选项）。
func checkScript(name string) error {
	if name == "" {
		return errors.New("脚本名不能为空")
	}
	if strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return fmt.Errorf("脚本名不能带目录: %q", name)
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("脚本名不能以 - 开头: %q", name)
	}
	return nil
}
