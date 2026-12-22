// Package agentpkg 现场生成 agent 部署包：枚举网卡、算证书指纹、打 tar.gz。
//
// 包是**按请求现打**的，不是预先做好的成品：每份包里带一条一次性注册凭据，
// 预先做好就意味着一份包能被重复使用。打包时把 CP 地址、证书指纹、凭据都写进
// start.sh，agent 端只靠指纹固定 CP，不做任何"跳过验证"。
package agentpkg

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Iface 是一块可用于纳管的网卡地址。
type Iface struct {
	Name string `json:"name"`
	IP   string `json:"ip"`
}

// Interfaces 枚举本机可用于纳管的网卡地址：
// 过滤 loopback、FlagUp==0、非 IPv4、以及链路本地地址(169.254.0.0/16)。
// 按网卡名排序，同一网卡多个 IPv4 时都列出。
//
// 链路本地地址必须滤掉：169.254/16 是"没拿到 DHCP"时的自动地址，写进部署包
// 只会得到一个连不上的 CP 地址。
func Interfaces() ([]Iface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("agentpkg: 枚举网卡: %w", err)
	}

	var out []Iface
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			// 单块网卡读不到地址不该让整个页面挂掉——还有别的网卡能用。
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || ip4.IsLinkLocalUnicast() {
				continue
			}
			out = append(out, Iface{Name: ifc.Name, IP: ip4.String()})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].IP < out[j].IP
	})
	return out, nil
}

// Fingerprint 从 PEM 证书文件算 SHA-256 指纹，返回 "sha256:<64位小写十六进制>"。
//
// 指纹是 agent 端唯一的信任锚，所以必须算在证书原文上（cert.Raw），
// 不能算在 PEM 文本上——重新编码一下 PEM 换行就变了。
func Fingerprint(certPath string) (string, error) {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return "", fmt.Errorf("agentpkg: 读证书 %s: %w", certPath, err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", fmt.Errorf("agentpkg: %s 不是 PEM 格式的证书", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("agentpkg: 解析证书 %s: %w", certPath, err)
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Available 判断指定架构的 pawd 二进制是否已经放进 packages 目录。
//
// 部署页用它提前把缺失的架构置灰，而不是等用户点了下载才在响应流中途报错。
func Available(packagesDir, arch string) bool {
	if arch != "amd64" && arch != "arm64" {
		return false
	}
	st, err := os.Stat(filepath.Join(packagesDir, "pawd-linux-"+arch))
	return err == nil && !st.IsDir()
}

// Request 是一次打包请求。
type Request struct {
	PackagesDir   string // pawd 二进制所在目录，如 "./packages"
	Arch          string // "amd64" 或 "arm64"，其它值报错
	CPURL         string // 形如 "https://192.0.2.11:8443"
	CAFingerprint string // 形如 "sha256:ab12..."
	EnrollToken   string // 一次性凭据明文
	MachineID     string // 空字符串表示不绑定，由 agent 首次使用时自报
	UseSystemd    bool   // 默认 false：由 start.sh/stop.sh 直接管理进程；true 才安装 systemd 服务
}

// Build 把 pawd、start.sh 与 stop.sh 打成 tar.gz 写入 w，返回写入的字节数。
//
// 顺序是"先全部校验、再开始写"：调用方一旦往响应体写了字节就改不了状态码，
// 所以读不到二进制这种能提前发现的问题必须在第一个字节之前报出来。
func Build(ctx context.Context, req Request, w io.Writer) (int64, error) {
	script, err := startScript(req)
	if err != nil {
		return 0, err
	}
	stop := stopScript(req)
	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("agentpkg: %w", err)
	}

	binPath := filepath.Join(req.PackagesDir, "pawd-linux-"+req.Arch)
	f, err := os.Open(binPath)
	if err != nil {
		return 0, fmt.Errorf("agentpkg: 读不到 %s: %w（先跑 make packages 生成各架构的 pawd）", binPath, err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return 0, fmt.Errorf("agentpkg: 取 %s 的信息: %w", binPath, err)
	}
	if st.IsDir() {
		return 0, fmt.Errorf("agentpkg: %s 是目录，不是 pawd 二进制（先跑 make packages）", binPath)
	}

	cw := &countingWriter{w: w}
	gz := gzip.NewWriter(cw)
	tw := tar.NewWriter(gz)
	now := time.Now()

	// 顶层目录显式写一项：解压时不必依赖 tar 自己补目录，权限也更明确。
	if err := tw.WriteHeader(&tar.Header{
		Name: "paw/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: now,
	}); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 paw/ 头: %w", err)
	}

	// Mode 必须显式写：tar 头里不给权限位，解压出来是 0644，脚本不可执行。
	if err := tw.WriteHeader(&tar.Header{
		Name: "paw/start.sh", Typeflag: tar.TypeReg, Mode: 0o755,
		Size: int64(len(script)), ModTime: now,
	}); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 start.sh 头: %w", err)
	}
	if _, err := io.WriteString(tw, script); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 start.sh: %w", err)
	}

	if err := tw.WriteHeader(&tar.Header{
		Name: "paw/stop.sh", Typeflag: tar.TypeReg, Mode: 0o755,
		Size: int64(len(stop)), ModTime: now,
	}); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 stop.sh 头: %w", err)
	}
	if _, err := io.WriteString(tw, stop); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 stop.sh: %w", err)
	}

	if err := tw.WriteHeader(&tar.Header{
		Name: "paw/pawd", Typeflag: tar.TypeReg, Mode: 0o755,
		Size: st.Size(), ModTime: now,
	}); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 pawd 头: %w", err)
	}
	if _, err := io.Copy(tw, f); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 写 pawd: %w", err)
	}

	if err := tw.Close(); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 收尾 tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return cw.n, fmt.Errorf("agentpkg: 收尾 gzip: %w", err)
	}
	return cw.n, nil
}

// countingWriter 记录已经写出去的字节数：Build 中途失败时调用方靠它判断
// 状态码还能不能改。
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// startScript 生成 start.sh。参数里出现会破坏脚本或 JSON 的字符直接报错：
// shell 单引号内无法转义，JSON 里的引号反斜杠同理，而合法值（base32 凭据、
// 十六进制指纹、https URL）一个都碰不上，拒掉比悄悄改写安全。
func startScript(req Request) (string, error) {
	if req.Arch != "amd64" && req.Arch != "arm64" {
		return "", fmt.Errorf("agentpkg: 架构 %q 不支持，只支持 amd64 / arm64", req.Arch)
	}
	if !strings.HasPrefix(req.CPURL, "https://") {
		return "", fmt.Errorf("agentpkg: CP 地址 %q 必须是 https:// 开头", req.CPURL)
	}
	for _, f := range []struct{ name, val string }{
		{"CPURL", req.CPURL},
		{"CAFingerprint", req.CAFingerprint},
		{"EnrollToken", req.EnrollToken},
		{"MachineID", req.MachineID},
	} {
		if err := checkValue(f.name, f.val); err != nil {
			return "", err
		}
	}

	systemd := "0"
	if req.UseSystemd {
		systemd = "1"
	}
	return strings.NewReplacer(
		"@@CP@@", req.CPURL,
		"@@FP@@", req.CAFingerprint,
		"@@ENROLL@@", req.EnrollToken,
		"@@MID@@", req.MachineID,
		"@@ARCH@@", req.Arch,
		"@@SYSTEMD@@", systemd,
	).Replace(startScriptTemplate), nil
}

func checkValue(name, v string) error {
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("agentpkg: %s 含控制字符", name)
		}
	}
	if strings.ContainsAny(v, "'\"\\$`") {
		return fmt.Errorf("agentpkg: %s 含引号、反斜杠或 $，会破坏生成的脚本与 JSON", name)
	}
	return nil
}

// startScriptTemplate 是 start.sh 的正文。占位符由 startScript 填。
//
// 设计要点：
//   - 架构不符时一个字节都不落盘，避免"装了一半"的机器
//   - 已有有效 agent.json 一律保留；既无 secret 又无 enrollToken 的损坏配置用本次凭据重写
//   - 注册成功后自删凭据行：一次性凭据留在磁盘上等于把它变成常驻后门
const startScriptTemplate = `#!/bin/sh
set -eu
PAW_CP='@@CP@@'
PAW_CA_FP='@@FP@@'
PAW_ENROLL='@@ENROLL@@'
PAW_MACHINE_ID='@@MID@@'
PAW_ARCH='@@ARCH@@'
PAW_USE_SYSTEMD='@@SYSTEMD@@'

PAW_DIR=$(cd "$(dirname "$0")" && pwd)
CFG="$PAW_DIR/etc/agent.json"

say() { printf '%s\n' "$*"; }
die() { printf '错误: %s\n' "$*" >&2; exit 1; }

# 1. 架构检查：包和机器不符就什么都不做，别装一半
machine=$(uname -m)
case "$machine" in
  x86_64) machine_arch=amd64 ;;
  aarch64|arm64) machine_arch=arm64 ;;
  *) die "无法识别的机器架构: $machine" ;;
esac
if [ "$machine_arch" != "$PAW_ARCH" ]; then
  die "这个包是 $PAW_ARCH 的，本机是 $machine"
fi

# 2. 目录
mkdir -p "$PAW_DIR/bin" "$PAW_DIR/etc" "$PAW_DIR/log"

# 3. 二进制：包所在目录就是 PAW_DIR
cp "$PAW_DIR/pawd" "$PAW_DIR/bin/pawd"
chmod 755 "$PAW_DIR/bin/pawd"

# 4. 配置：已有有效配置就保留，重跑部署不能把已有 secret 冲掉；
#    既没有 secret 也没有 enrollToken 的损坏配置则用本次凭据重写。
write_cfg=0
if [ -f "$CFG" ]; then
  if grep -q '"secret": *"[^"]' "$CFG" || grep -q '"enrollToken": *"[^"]' "$CFG"; then
    say "保留已有配置: $CFG"
  else
    say "已有配置缺少 secret/enrollToken，重写: $CFG"
    write_cfg=1
  fi
else
  write_cfg=1
fi
if [ "$write_cfg" -eq 1 ]; then
  cat > "$CFG" <<EOF
{
  "cp": "$PAW_CP",
  "caFingerprint": "$PAW_CA_FP",
  "machineId": "$PAW_MACHINE_ID",
  "secret": "",
  "enrollToken": "$PAW_ENROLL"
}
EOF
  chmod 600 "$CFG"
fi

# 5. 启动：默认由脚本直接管理进程（nohup + pid）；只有勾选 systemd 才安装服务
if [ "$PAW_USE_SYSTEMD" = "1" ]; then
  if command -v systemctl >/dev/null 2>&1; then
    cat > /etc/systemd/system/pawd.service <<EOF
[Unit]
Description=paw agent
After=network-online.target

[Service]
Type=simple
ExecStart=$PAW_DIR/bin/pawd -config $PAW_DIR/etc/agent.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
    if systemctl daemon-reload && systemctl enable --now pawd; then
      started='systemd（pawd.service）'
    else
      started='systemd（启动失败，看 journalctl -u pawd）'
    fi
  else
    started='systemd（未找到 systemctl，未启动）'
  fi
else
  oldpid=''
  if [ -f "$PAW_DIR/pawd.pid" ]; then
    oldpid=$(cat "$PAW_DIR/pawd.pid" 2>/dev/null || true)
  fi
  if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
    started="脚本模式（已在运行，pid $oldpid）"
  else
    nohup "$PAW_DIR/bin/pawd" -config "$CFG" >> "$PAW_DIR/log/pawd.log" 2>&1 &
    echo $! > "$PAW_DIR/pawd.pid"
    started="脚本模式（pid 写在 $PAW_DIR/pawd.pid）"
  fi
fi

# 6. 装到哪、怎么起的、去哪看
say "已安装到: $PAW_DIR"
say "启动方式: $started"
if [ "$PAW_USE_SYSTEMD" = "1" ]; then
  say "日志: journalctl -u pawd"
else
  say "日志: $PAW_DIR/log/pawd.log"
fi
if [ -n "$PAW_MACHINE_ID" ]; then
  say "machine.list 里看 machineId=$PAW_MACHINE_ID"
else
  say "machine.list 里看新出现的那台（machineId 由 agent 首次注册时自报）"
fi

# 7. 注册成功后删掉自己的凭据段：一次性凭据不该留在磁盘上
say "等待注册完成（最多 60 秒）"
i=0
while [ "$i" -lt 60 ]; do
  if [ -f "$CFG" ] && grep -q '"secret": *"[^"]' "$CFG"; then
    sed -i '/^PAW_ENROLL=/d' "$0" 2>/dev/null || true
    chmod 600 "$CFG"
    say "注册成功，已抹掉本脚本里的 PAW_ENROLL 行"
    break
  fi
  i=$((i + 1))
  sleep 1
done
`

// stopScriptTemplate 是包内的 stop.sh。默认只停 start.sh 记录的 pid；
// 只有生成时勾选 systemd 才调用 systemctl。
const stopScriptTemplate = `#!/bin/sh
set -eu
PAW_USE_SYSTEMD='@@SYSTEMD@@'
PAW_DIR=$(cd "$(dirname "$0")" && pwd)
PID_FILE="$PAW_DIR/pawd.pid"

say() { printf '%s\n' "$*"; }
stopped=0

if [ "$PAW_USE_SYSTEMD" = "1" ] && command -v systemctl >/dev/null 2>&1; then
  if systemctl stop pawd 2>/dev/null; then
    say "已停止 systemd 服务 pawd.service"
    stopped=1
  fi
fi

if [ -f "$PID_FILE" ]; then
  pid=$(cat "$PID_FILE" 2>/dev/null || true)
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    say "已停止进程 $pid"
    stopped=1
  fi
  rm -f "$PID_FILE"
fi

if [ "$stopped" -eq 0 ]; then
  say "pawd 未在运行或已停止"
fi
`

func stopScript(req Request) string {
	systemd := "0"
	if req.UseSystemd {
		systemd = "1"
	}
	return strings.NewReplacer("@@SYSTEMD@@", systemd).Replace(stopScriptTemplate)
}
