// Package web 是 CP 的管理端：客户端部署包生成、控制台接口与页面。
//
// 部署包会签发一条一次性注册凭据，因此只允许内置管理员在控制台会话里操作，
// 不走 MCP，也不进入角色权限分配（硬规则 3）。
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"paw/internal/core/agentpkg"
	"paw/internal/core/enroll"
)

// Config 是客户端部署服务的依赖。
type Config struct {
	Enroll      *enroll.Issuer
	Port        string // 只读显示，来自 config.Config.Port()
	TLSEnabled  bool   // false 时拒绝生成包
	CertPath    string // 用于算证书指纹
	PackagesDir string
	Version     string
	// PublicURL 非空时用它当 agent 的回连地址（反代终止 TLS 的情形）。
	PublicURL string
}

// Deploy 是部署包生成服务。页面与认证在控制台，这里只负责校验与打包。
type Deploy struct {
	cfg Config
}

// NewDeploy 构造 Deploy。缺 Enroll 直接报错：没有签发凭据的能力，
// 这个服务唯一的功能就是不存在的。
func NewDeploy(cfg Config) (*Deploy, error) {
	if cfg.Enroll == nil {
		return nil, errors.New("web: 缺 Enroll，无法签发注册凭据")
	}
	return &Deploy{cfg: cfg}, nil
}

// DeployArch 是一种目标架构的包可用状态。
type DeployArch struct {
	Arch      string `json:"arch"`
	Available bool   `json:"available"`
}

// DeployMeta 是部署页的只读元数据。
type DeployMeta struct {
	TLSEnabled   bool             `json:"tlsEnabled"`
	Port         string           `json:"port"`
	PublicURL    string           `json:"publicUrl"`
	EffectiveURL string           `json:"effectiveUrl"`
	Version      string           `json:"version"`
	Interfaces   []agentpkg.Iface `json:"interfaces"`
	Archs        []DeployArch     `json:"archs"`
}

// PackageRequest 是生成部署包的请求体。
type PackageRequest struct {
	Arch       string `json:"arch"`
	IP         string `json:"ip"`
	MachineID  string `json:"machineId"`
	UseSystemd bool   `json:"useSystemd"`
}

// deployError 携带可返回给调用方的 HTTP 状态码。
type deployError struct {
	code int
	msg  string
}

func (e *deployError) Error() string { return e.msg }

func deployErr(code int, format string, args ...any) error {
	return &deployError{code: code, msg: fmt.Sprintf(format, args...)}
}

// Meta 返回网卡、架构可用性与当前 CP 地址。
func (d *Deploy) Meta() (DeployMeta, error) {
	ifaces, err := agentpkg.Interfaces()
	if err != nil {
		return DeployMeta{}, err
	}
	if ifaces == nil {
		ifaces = []agentpkg.Iface{}
	}
	meta := DeployMeta{
		TLSEnabled: d.cfg.TLSEnabled,
		Port:       d.cfg.Port,
		PublicURL:  d.cfg.PublicURL,
		Version:    d.cfg.Version,
		Interfaces: ifaces,
		Archs: []DeployArch{
			{Arch: "amd64", Available: agentpkg.Available(d.cfg.PackagesDir, "amd64")},
			{Arch: "arm64", Available: agentpkg.Available(d.cfg.PackagesDir, "arm64")},
		},
	}
	if d.cfg.PublicURL != "" {
		meta.EffectiveURL = d.cfg.PublicURL
	} else if len(ifaces) > 0 {
		meta.EffectiveURL = d.cpURL(ifaces[0].IP)
	}
	return meta, nil
}

type packagePlan struct {
	Arch          string
	CPURL         string
	CAFingerprint string
	MachineID     string
	UseSystemd    bool
}

// prepare 做所有不签发凭据的校验。校验失败时不写任何字节、不消耗一次性凭据。
func (d *Deploy) prepare(in PackageRequest) (packagePlan, error) {
	if !d.cfg.TLSEnabled {
		return packagePlan{}, deployErr(http.StatusBadRequest,
			"TLS 未启用：部署包里有一次性注册凭据，明文传输等于把凭据摊在网上；请先配置 tls.cert 与 tls.key")
	}
	if in.Arch != "amd64" && in.Arch != "arm64" {
		return packagePlan{}, deployErr(http.StatusBadRequest, "架构 %q 不支持，只支持 amd64 / arm64", in.Arch)
	}
	ip := strings.TrimSpace(in.IP)
	if d.cfg.PublicURL == "" {
		ifaces, err := agentpkg.Interfaces()
		if err != nil {
			log.Printf("web: 枚举网卡失败: %v", err)
			return packagePlan{}, deployErr(http.StatusInternalServerError, "枚举本机网卡失败")
		}
		found := false
		for _, i := range ifaces {
			if i.IP == ip {
				found = true
				break
			}
		}
		if !found {
			return packagePlan{}, deployErr(http.StatusBadRequest, "IP %q 不在本机网卡列表里", ip)
		}
	}
	if !agentpkg.Available(d.cfg.PackagesDir, in.Arch) {
		return packagePlan{}, deployErr(http.StatusBadRequest,
			"架构 %s 的 pawd 二进制不存在，请先在 CP 上执行 make packages 生成 packages/pawd-linux-%s", in.Arch, in.Arch)
	}
	fingerprint, err := agentpkg.Fingerprint(d.cfg.CertPath)
	if err != nil {
		log.Printf("web: 算证书指纹失败: %v", err)
		return packagePlan{}, deployErr(http.StatusInternalServerError, "算证书指纹失败，检查 tls.cert 是否可读")
	}
	return packagePlan{
		Arch:          in.Arch,
		CPURL:         d.cpURL(ip),
		CAFingerprint: fingerprint,
		MachineID:     strings.TrimSpace(in.MachineID),
		UseSystemd:    in.UseSystemd,
	}, nil
}

// Package 校验、签发一次性凭据并现场打包。beforeIssue 在签发前调用，
// 控制台用它写 started 审计：写失败就不签发凭据。
func (d *Deploy) Package(ctx context.Context, in PackageRequest, w io.Writer, beforeIssue func() error) (int64, error) {
	p, err := d.prepare(in)
	if err != nil {
		return 0, err
	}
	if beforeIssue != nil {
		if err := beforeIssue(); err != nil {
			return 0, err
		}
	}
	return d.issueAndBuild(ctx, p, w)
}

func (d *Deploy) issueAndBuild(ctx context.Context, p packagePlan, w io.Writer) (int64, error) {
	issued, err := d.cfg.Enroll.Issue(ctx, p.MachineID, 30*time.Minute)
	if err != nil {
		log.Printf("web: 签发注册凭据失败: %v", err)
		return 0, fmt.Errorf("web: 签发注册凭据失败: %w", err)
	}
	req := agentpkg.Request{
		PackagesDir:   d.cfg.PackagesDir,
		Arch:          p.Arch,
		CPURL:         p.CPURL,
		CAFingerprint: p.CAFingerprint,
		EnrollToken:   issued.Plain,
		MachineID:     p.MachineID,
		UseSystemd:    p.UseSystemd,
	}
	n, err := agentpkg.Build(ctx, req, w)
	if err != nil {
		log.Printf("web: 打包失败（已写出 %d 字节）: %v", n, err)
		return n, fmt.Errorf("web: 打包失败: %w", err)
	}
	return n, nil
}

// cpURL 是部署包里写进 agent.json 的 CP 地址。
//
// 有 public.url 就用它：nginx 终止 TLS 时，agent 连的是 nginx，不是 CP 自己
// 监听的 127.0.0.1；此时选中的网卡 IP 只作为页面展示，不改变回连地址。
func (d *Deploy) cpURL(ip string) string {
	if d.cfg.PublicURL != "" {
		return d.cfg.PublicURL
	}
	return "https://" + net.JoinHostPort(ip, d.cfg.Port)
}

// handleDeployMeta 返回部署页元数据。仅管理员可访问，由控制台路由层保证。
func (c *Console) handleDeployMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		consoleMethodNotAllowed(w, http.MethodGet)
		return
	}
	if c.deploy == nil {
		writeJSONError(w, http.StatusInternalServerError, "部署服务未配置")
		return
	}
	meta, err := c.deploy.Meta()
	if err != nil {
		log.Printf("web: 读取部署元数据失败: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "枚举本机网卡失败")
		return
	}
	writeJSON(w, http.StatusOK, meta)
}

// handleDeployPackage 生成并下载部署包。仅管理员可访问，且必须先通过 started 审计。
func (c *Console) handleDeployPackage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	if c.deploy == nil {
		writeJSONError(w, http.StatusInternalServerError, "部署服务未配置")
		return
	}
	var in PackageRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	plan, err := c.deploy.prepare(in)
	if err != nil {
		var de *deployError
		if errors.As(err, &de) {
			writeJSONError(w, de.code, de.msg)
			return
		}
		log.Printf("web: 部署包准备失败: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "准备部署包失败")
		return
	}
	mid := plan.MachineID
	if mid == "" {
		mid = "未绑定"
	}
	mode := "脚本"
	if plan.UseSystemd {
		mode = "systemd"
	}
	summary := fmt.Sprintf("生成部署包：架构 %s，启动方式 %s，machineId %s，CP 地址 %s", plan.Arch, mode, mid, plan.CPURL)
	if err := c.auditWrite(r.Context(), "deploy.package", "", summary, "started"); err != nil {
		log.Printf("web: 写部署审计失败: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "写审计失败，已中止生成部署包")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="paw-agent-linux-`+plan.Arch+`.tar.gz"`)
	// 包里有一条一次性凭据，任何缓存都可能把它留在中间层。
	w.Header().Set("Cache-Control", "no-store")

	n, err := c.deploy.issueAndBuild(r.Context(), plan, w)
	if err != nil {
		if n == 0 {
			// 一个字节都没写出去，状态码还改得动。
			w.Header().Del("Content-Type")
			w.Header().Del("Content-Disposition")
			_ = c.auditWrite(r.Context(), "deploy.package", "", summary, "error")
			writeJSONError(w, http.StatusInternalServerError, "打包失败，检查 packages 目录里有没有 pawd 二进制")
			return
		}
		log.Printf("web: 打包中途失败（已写出 %d 字节，响应体不完整）: %v", n, err)
		_ = c.auditWrite(r.Context(), "deploy.package", "", summary, "error")
		return
	}
	if err := c.auditWrite(r.Context(), "deploy.package", "", summary, "ok"); err != nil {
		log.Printf("web: 写部署审计失败: %v", err)
	}
}

// methodNotAllowed 是控制台静态页面/资源的 405 响应。
func methodNotAllowed(w http.ResponseWriter) {
	w.Header().Set("Allow", http.MethodGet)
	http.Error(w, "只支持 GET", http.StatusMethodNotAllowed)
}

// hexDecode32 把 64 位十六进制解成 32 字节。长度或字符不对都算配置错误，
// 这时认证一律失败——坏配置不该变成"谁都能进"。
func hexDecode32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 64 {
		return out, fmt.Errorf("web: 口令 SHA-256 必须是 64 位十六进制，实际 %d 位", len(s))
	}
	for i := 0; i < 32; i++ {
		hi, ok1 := hexVal(s[i*2])
		lo, ok2 := hexVal(s[i*2+1])
		if !ok1 || !ok2 {
			return out, fmt.Errorf("web: 口令 SHA-256 含非十六进制字符")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
