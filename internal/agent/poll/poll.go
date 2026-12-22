// Package poll 是节点侧的 agent 客户端：注册、长轮询、执行、回报、心跳。
//
// 它不碰权限判断——那是 CP 的事。节点只做二次校验（白名单），而且校验用的
// 是 CP 下发的白名单，不是自己拍脑袋的规则。
package poll

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"paw/internal/module"
	"paw/internal/proto"
)

// State 是 agent.json 的内容。
//
// EnrollToken 只在首次注册时存在：注册成功后会被清空并写回，避免一次性凭据
// 与长期 secret 一起躺在磁盘上。
type State struct {
	CP            string `json:"cp"`
	CAFingerprint string `json:"caFingerprint"`
	MachineID     string `json:"machineId"`
	Secret        string `json:"secret"`
	EnrollToken   string `json:"enrollToken,omitempty"`

	// Features 按模块名开关功能点，未列出的视为启用。
	//
	// 与 CP 的 features 是两套独立的开关：CP 关掉一个模块，那台机的工具就
	// 调不到；节点关掉一个模块，它就不上报那个能力、也不执行对应任务。
	// 开发期两边都能单独验证。
	Features map[string]bool `json:"features,omitempty"`

	// FileBackupKeep 是控制台"上传下载"页的历史副本保留数量（1~50，默认 5）。
	//
	// 属于这台主机的配置，权威来源就是这份文件；CP 不落库、不另存副本，只通过
	// 节点工具 file.settings.get 读它。没写或写错时按 5 处理。
	FileBackupKeep int `json:"fileBackupKeep,omitempty"`

	// FeBackupKeep 是控制台"前端上线"的历史副本保留数量（1~50，默认 5）。
	// FeConfigs 是这台主机上的前端上线目标配置清单（增删改查都落在本文件）。
	FeBackupKeep int                  `json:"feBackupKeep,omitempty"`
	FeConfigs    []proto.FeConfigItem `json:"feConfigs,omitempty"`

	// 后端上线：目录模式复用 fe 引擎但使用独立配置清单与保留数量；
	// 单文件模式使用 BeFileConfig 清单与独立保留数量。全部保存在客户端主机。
	BeDirBackupKeep  int                  `json:"beDirBackupKeep,omitempty"`
	BeDirConfigs     []proto.FeConfigItem `json:"beDirConfigs,omitempty"`
	BeFileBackupKeep int                  `json:"beFileBackupKeep,omitempty"`
	BeFileConfigs    []proto.BeFileConfig `json:"beFileConfigs,omitempty"`

	// 进程管理配置清单：同样保存在被管主机，CP 不落库。
	ProcessConfigs []proto.ProcessConfig `json:"processConfigs,omitempty"`
}

// Handler 执行一类任务。
//
// 白名单由 agent 逐次传进来，而不是让 handler 自己持有：白名单会被心跳更新，
// handler 在启动时抓一份快照的话，之后下发的收紧规则就永远不生效——那是
// "看起来在管，实际管不住"。
type Handler func(ctx context.Context, w module.Whitelist, payload json.RawMessage) (any, error)

// Config 是 agent 的配置。
type Config struct {
	StatePath    string
	AgentVersion string
	Capabilities []string
	Handlers     map[string]Handler
	PollWait     time.Duration
	Heartbeat    time.Duration
	// HTTPClient 可空，空则按 CAFingerprint 构造。
	HTTPClient *http.Client
	Logf       func(format string, args ...any)
}

// Agent 是节点侧的常驻循环。
type Agent struct {
	cfg   Config
	state State
	http  *http.Client
	// ready 在注册完成（拿到 secret）后关闭，供其它上报任务等待。
	ready chan struct{}

	// localIP 是本机到 CP 的源地址，启动时算一次。CP 地址在运行期不变，
	// 没必要每次心跳都做一次路由选择。
	localIP string

	mu        sync.RWMutex
	whitelist module.Whitelist
	applied   int
	// tags 由容器探测循环通过 SetTags 写入，下一次心跳上报给 CP。
	// tagsSet=false 表示还没探测过，心跳里不带 tags 字段（老版本兼容语义）。
	tags    []proto.MachineTag
	tagsSet bool
}

// New 读状态文件并准备客户端。不发起网络请求。
func New(cfg Config) (*Agent, error) {
	if cfg.StatePath == "" {
		return nil, errors.New("poll: 缺 StatePath")
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.PollWait <= 0 {
		cfg.PollWait = 25 * time.Second
	}
	if cfg.Heartbeat <= 0 {
		cfg.Heartbeat = 30 * time.Second
	}

	st, err := LoadState(cfg.StatePath)
	if err != nil {
		return nil, err
	}
	if st.CP == "" {
		return nil, errors.New("poll: 状态文件里没有 cp 地址")
	}
	if err := validateCPURL(st.CP); err != nil {
		return nil, err
	}

	client := cfg.HTTPClient
	if client == nil {
		client, err = pinnedClient(st.CAFingerprint)
		if err != nil {
			return nil, err
		}
	}

	return &Agent{cfg: cfg, state: st, http: client, ready: make(chan struct{}),
		localIP: localIP(st.CP)}, nil
}

// Run 进入主循环，直到 ctx 取消。
func (a *Agent) Run(ctx context.Context) error {
	if a.state.Secret == "" {
		if err := a.enroll(ctx); err != nil {
			return err
		}
	}
	close(a.ready)

	go a.heartbeatLoop(ctx)

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		got, err := a.pollOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			a.cfg.Logf("轮询失败，%s 后重试: %v", backoff, err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(backoff):
			}
			backoff = minDuration(backoff*2, 30*time.Second)
			continue
		}

		backoff = time.Second
		if got {
			continue // 立刻再轮询，可能还有任务
		}
	}
}

// Ready 返回一个在注册完成（已拿到 secret）后关闭的通道。
//
// 其它上报任务（定时任务采集等）要等它关闭后才能发请求，否则第一个请求会
// 因为还没有 secret 被 CP 判 401。
func (a *Agent) Ready() <-chan struct{} { return a.ready }

// Post 用 agent 身份向 CP 的任意端点上报数据。
func (a *Agent) Post(ctx context.Context, path string, body any) error {
	return a.postJSON(ctx, path, a.state.Secret, body, nil)
}

// Whitelist 返回当前生效的白名单，供节点侧二次校验使用。
func (a *Agent) Whitelist() module.Whitelist {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.whitelist
}

func (a *Agent) AppliedVersion() int {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.applied
}

// SetTags 更新本机标签，下一次心跳上报。tags 为空也会显式上报空数组，
// 让 CP 清掉旧标签（探测失败/权限不足时不能保留过期标签）。
func (a *Agent) SetTags(tags []proto.MachineTag) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.tags = append([]proto.MachineTag(nil), tags...)
	a.tagsSet = true
}

// ── 注册 ──────────────────────────────────

func (a *Agent) enroll(ctx context.Context) error {
	if a.state.EnrollToken == "" {
		return errors.New("poll: 既没有 secret 也没有注册凭据，无法注册")
	}

	machineID := a.state.MachineID
	if machineID == "" {
		machineID = defaultMachineID()
	}

	req := proto.EnrollRequest{
		EnrollToken:  a.state.EnrollToken,
		MachineID:    machineID,
		Platform:     platform(),
		AgentVersion: a.cfg.AgentVersion,
		Capabilities: a.cfg.Capabilities,
	}

	var resp proto.EnrollResponse
	if err := a.postJSON(ctx, proto.PathEnroll, "", req, &resp); err != nil {
		return fmt.Errorf("poll: 注册失败: %w", err)
	}

	a.state.Secret = resp.Secret
	a.state.MachineID = resp.MachineID
	a.state.EnrollToken = "" // 一次性凭据用完立刻从磁盘上抹掉

	if err := SaveState(a.cfg.StatePath, a.state); err != nil {
		return err
	}

	a.cfg.Logf("注册成功，machineId=%s", resp.MachineID)
	return nil
}

// ── 轮询与执行 ────────────────────────────

func (a *Agent) pollOnce(ctx context.Context) (bool, error) {
	path := fmt.Sprintf("%s?wait=%s", proto.PathPoll, a.cfg.PollWait.String())

	body, code, err := a.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return false, err
	}
	if code == http.StatusNoContent {
		return false, nil
	}
	if code != http.StatusOK {
		return false, fmt.Errorf("轮询返回 %d: %s", code, snippet(body))
	}

	var resp proto.PollResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return false, fmt.Errorf("轮询响应不是合法 JSON: %w", err)
	}
	if resp.Task == nil {
		return false, nil
	}

	res := a.execute(ctx, *resp.Task)

	if err := a.postJSON(ctx, proto.PathResult, a.state.Secret, res, nil); err != nil {
		return false, fmt.Errorf("回报结果失败: %w", err)
	}
	return true, nil
}

func (a *Agent) execute(ctx context.Context, t proto.Task) proto.ResultRequest {
	h, ok := a.cfg.Handlers[t.Kind]
	if !ok {
		return proto.ResultRequest{
			TaskID: t.ID,
			State:  proto.TaskFailed,
			Error:  "节点不支持工具 " + t.Kind,
		}
	}

	out, err := h(ctx, a.Whitelist(), t.Payload)
	if err != nil {
		return proto.ResultRequest{TaskID: t.ID, State: proto.TaskFailed, Error: err.Error()}
	}

	raw, err := json.Marshal(out)
	if err != nil {
		return proto.ResultRequest{TaskID: t.ID, State: proto.TaskFailed, Error: "结果序列化失败"}
	}

	res := proto.ResultRequest{TaskID: t.ID, State: proto.TaskDone, Result: raw}
	if p, ok := out.(module.Paged); ok {
		res.NextCursor, res.Truncated = p.PageInfo()
	}
	return res
}

// ── 心跳与白名单 ──────────────────────────

func (a *Agent) heartbeatLoop(ctx context.Context) {
	t := time.NewTicker(a.cfg.Heartbeat)
	defer t.Stop()

	for {
		if err := a.heartbeatOnce(ctx); err != nil && ctx.Err() == nil {
			a.cfg.Logf("心跳失败: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (a *Agent) heartbeatOnce(ctx context.Context) error {
	req := proto.HeartbeatRequest{
		AgentVersion:   a.cfg.AgentVersion,
		Capabilities:   a.cfg.Capabilities,
		AppliedVersion: a.AppliedVersion(),
		HostIP:         a.localIP,
	}
	a.mu.RLock()
	if a.tagsSet {
		tags := append([]proto.MachineTag(nil), a.tags...)
		req.Tags = &tags
	}
	a.mu.RUnlock()

	var resp proto.HeartbeatResponse
	if err := a.postJSON(ctx, proto.PathHeartbeat, a.state.Secret, req, &resp); err != nil {
		return err
	}

	if resp.Whitelist != nil {
		a.applyWhitelist(*resp.Whitelist)
		a.cfg.Logf("白名单已更新到 v%d", resp.Whitelist.Version)
	}
	return nil
}

// applyWhitelist 应用 CP 下发的白名单。
//
// 只在版本更大时覆盖：迟到的旧响应不能把新配置退回去。
func (a *Agent) applyWhitelist(w proto.WhitelistEnvelope) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if w.Version <= a.applied {
		return
	}

	a.whitelist = module.Whitelist{
		Read:      w.Read,
		Write:     w.Write,
		Exec:      w.Exec,
		Deny:      w.Deny,
		ScriptDir: w.Script,
	}
	a.applied = w.Version
}

// ── HTTP ──────────────────────────────────

func (a *Agent) postJSON(ctx context.Context, path, secret string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}

	raw, code, err := a.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("%s 返回 %d: %s", path, code, snippet(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (a *Agent) do(ctx context.Context, method, path string, body []byte) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}

	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.state.CP, "/")+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.state.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+a.state.Secret)
	}
	if a.state.MachineID != "" {
		req.Header.Set("X-Machine-Id", a.state.MachineID)
	}

	resp, err := a.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return raw, resp.StatusCode, nil
}

// ── 证书固定 ──────────────────────────────

// validateCPURL 拒绝向非回环地址发送明文 HTTP：长期 secret 与任务载荷都会
// 裸奔。回环地址上的明文只用于本机联调/反代到本机。
func validateCPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("poll: cp 地址不合法: %q", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return nil
		}
		return fmt.Errorf("poll: cp=%s 使用明文 http 且不是回环地址，拒绝发送凭据", raw)
	default:
		return fmt.Errorf("poll: cp 地址只支持 http(s): %q", raw)
	}
}

// pinnedClient 用证书指纹固定 CP，而不是跳过验证。
//
// InsecureSkipVerify 在这里是**关掉默认的 CA 链校验**，随后由
// VerifyPeerCertificate 自己做指纹比对——这是证书固定的标准写法。跳过验证
// （什么都不校验）是另一回事，那等于把中间人攻击当成默认配置。
func pinnedClient(fingerprint string) (*http.Client, error) {
	if fingerprint == "" {
		return &http.Client{Timeout: 60 * time.Second}, nil
	}

	want, err := parseFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}

	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("对端没有提供证书")
			}
			sum := sha256.Sum256(rawCerts[0])
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return fmt.Errorf("证书指纹不符，期望 %s", fingerprint)
			}
			return nil
		},
	}

	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			DialContext:       (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			ForceAttemptHTTP2: true,
		},
	}, nil
}

func parseFingerprint(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "sha256:")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("poll: 证书指纹必须形如 sha256:<64 位十六进制>")
	}
	return b, nil
}

// ── 状态文件 ──────────────────────────────

// LoadState 读 agent.json。文件不存在返回零值，不算错误——首次部署就是没有。
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, fmt.Errorf("poll: 读 %s 失败: %w", path, err)
	}

	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, fmt.Errorf("poll: %s 不是合法 JSON: %w", path, err)
	}
	return st, nil
}

// SaveState 原子写回 agent.json，权限 0600。
//
// 先写临时文件再 rename：直接覆写的话，写到一半断电会留下一个损坏的状态文件，
// 那台机器就再也起不来了。
func SaveState(path string, st State) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("poll: 序列化状态失败: %w", err)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("poll: 建目录 %s 失败: %w", dir, err)
	}

	tmp, err := os.CreateTemp(dir, ".agent-*.json")
	if err != nil {
		return fmt.Errorf("poll: 建临时文件失败: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("poll: 设置权限失败: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return fmt.Errorf("poll: 写状态失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("poll: 落盘失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("poll: 关闭临时文件失败: %w", err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("poll: 替换 %s 失败: %w", path, err)
	}
	return nil
}

// ── 小工具 ────────────────────────────────

func defaultMachineID() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "unknown"
}

// platform 上报平台，CP 用它判断能力（arm64 / amd64 的脚本与二进制不同）。
func platform() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

func snippet(b []byte) string {
	const max = 200
	if len(b) > max {
		return string(b[:max]) + "…"
	}
	return string(b)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// localIP 返回本机与 CP 通信时用的源地址。
//
// 做法是让内核做一次路由选择（UDP "连接" 不发包）：多网卡时选中的就是实际
// 出口那块网卡的主地址，而不是随便第一块网卡；keepalived 那类绑在网卡上的
// VIP 是副地址，路由不会优先选它，所以不会被显示成机器 IP。
//
// CP 地址是本机（127.0.0.1）或路由失败时，退回到第一块非回环、非虚拟网卡。
func localIP(cpURL string) string {
	u, err := url.Parse(cpURL)
	if err == nil && u.Host != "" {
		host := u.Host
		if _, _, err := net.SplitHostPort(host); err != nil {
			if u.Scheme == "https" {
				host = net.JoinHostPort(host, "443")
			} else {
				host = net.JoinHostPort(host, "80")
			}
		}
		if conn, err := net.Dial("udp", host); err == nil {
			defer conn.Close()
			if la, ok := conn.LocalAddr().(*net.UDPAddr); ok && la.IP != nil && !la.IP.IsLoopback() {
				return la.IP.String()
			}
		}
	}
	return firstUsableIP()
}

// 虚拟网卡的名字前缀：容器、网桥、隧道、VPN。它们的地址不是"这台机"的地址。
var virtualIfaces = []string{
	"lo", "docker", "veth", "virbr", "br-", "tun", "tap", "cni", "flannel",
	"kube", "cali", "vxlan", "dummy", "wg", "tailscale", "zt",
}

// firstUsableIP 退回方案：第一块非回环、非虚拟网卡的 IPv4。
func firstUsableIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		skip := false
		for _, p := range virtualIfaces {
			if strings.HasPrefix(ifc.Name, p) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil && !ip4.IsLoopback() {
				return ip4.String()
			}
		}
	}
	return ""
}
