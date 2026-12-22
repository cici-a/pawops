// Package config 加载控制面配置。
//
// 只用标准库 encoding/json，不引 YAML 依赖：配置文件由 paw-cp init 生成，
// 人改的机会不多，JSON 够用且少一个依赖。
package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// Duration 让 JSON 里能写 "25s"。标准库的 time.Duration 在 JSON 里只能写
// 纳秒整数，人看不懂也改不动。
type Duration time.Duration

// Value 取出 time.Duration。
func (d Duration) Value() time.Duration { return time.Duration(d) }

func (d Duration) String() string { return time.Duration(d).String() }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf(`时长必须写成字符串，如 "25s"`)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("时长 %q 无法解析: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// TLS 留空表示不自己终止 TLS，由反代终止。
type TLS struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// Enabled 为 false 时只监听 127.0.0.1，且 /deploy 拒绝生成部署包——
// 部署包里有 enroll 凭据，走明文等于把凭据摊在网上。
func (t TLS) Enabled() bool { return t.Cert != "" && t.Key != "" }

// Public 描述"外面看到的是什么"。
//
// 反代（nginx）终止 TLS 时，CP 自己不持有对外端口，但 /deploy 生成的部署包
// 里要写对外地址与证书指纹——这两样只有配置知道。留空则退回"CP 自己监听
// 的那个地址"。
type Public struct {
	URL  string `json:"url"`  // 形如 https://192.0.2.10:8443
	Cert string `json:"cert"` // 对外证书的路径（读它算指纹）
}

// Admin 是管理端凭据，与 MCP 的 token 是两条完全不同的认证路径。
type Admin struct {
	User           string `json:"user"`
	PasswordSHA256 string `json:"password_sha256"`
}

// Config 是控制面的全部配置。
//
// bootstrap token 不在这里：它由 paw-cp init 直接写进 tokens 表。两处各存一份
// hash，改了其中一处就会出现"永远登不上"。
type Config struct {
	Listen            string   `json:"listen"`
	TLS               TLS      `json:"tls"`
	DB                string   `json:"db"`
	Admin             Admin    `json:"admin"`
	Public            Public   `json:"public,omitempty"`
	PackagesDir       string   `json:"packages_dir"`
	DBKey             string   `json:"db_key,omitempty"`
	PollWait          Duration `json:"poll_wait"`
	HeartbeatInterval Duration `json:"heartbeat_interval"`
	TaskDeadline      Duration `json:"task_deadline"`

	// Features 按模块名开关功能点，未列出的模块视为启用。
	//
	// 默认全开、显式 false 才关：配置里不用把每个模块都列一遍，新增模块也不
	// 需要改配置就能生效。用途是开发期单独验证某个功能点——把其余的设 false，
	// 只留一个，工具清单里就只剩那一个模块。
	Features map[string]bool `json:"features,omitempty"`
}

const (
	DefaultPollWait          = 25 * time.Second
	DefaultHeartbeatInterval = 30 * time.Second
	DefaultTaskDeadline      = 10 * time.Second
	DefaultPackagesDir       = "./packages"
)

// FeatureOn 判断某个模块是否启用。没列出就是启用。
func (c *Config) FeatureOn(name string) bool {
	if c == nil {
		return true
	}
	v, ok := c.Features[name]
	if !ok {
		return true
	}
	return v
}

// DatabaseKey 返回数据库数据源密码加密密钥：优先 paw-cp.json 的 db_key，
// 其次环境变量 PAW_CP_DB_KEY。空字符串表示未配置，保存数据源会被拒绝。
func (c *Config) DatabaseKey() string {
	if c != nil && c.DBKey != "" {
		return c.DBKey
	}
	return os.Getenv("PAW_CP_DB_KEY")
}

// Load 从文件读配置。
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读配置 %s: %w", path, err)
	}
	c, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse 解析并校验配置。字段名写错会报错，不静默忽略——配置里少一个 admin
// 凭据和字段名拼错成 adimn，现象是一样的，静默忽略只会让人查半天。
func Parse(b []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("解析配置: %w", err)
	}

	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.PackagesDir == "" {
		c.PackagesDir = DefaultPackagesDir
	}
	if c.PollWait == 0 {
		c.PollWait = Duration(DefaultPollWait)
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = Duration(DefaultHeartbeatInterval)
	}
	if c.TaskDeadline == 0 {
		c.TaskDeadline = Duration(DefaultTaskDeadline)
	}
}

func (c *Config) validate() error {
	if c.Listen == "" {
		return fmt.Errorf("listen 不能为空")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("listen %q 必须形如 host:port: %w", c.Listen, err)
	}
	if c.DB == "" {
		return fmt.Errorf("db 不能为空")
	}
	if c.Public.URL != "" {
		u, err := url.Parse(c.Public.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("public.url %q 必须形如 https://host:port", c.Public.URL)
		}
	}

	if c.Admin.User == "" {
		return fmt.Errorf("admin.user 不能为空")
	}
	if len(c.Admin.PasswordSHA256) != 64 {
		return fmt.Errorf("admin.password_sha256 必须是 64 位十六进制（SHA-256）")
	}
	if _, err := hex.DecodeString(c.Admin.PasswordSHA256); err != nil {
		return fmt.Errorf("admin.password_sha256 不是合法十六进制: %w", err)
	}

	// 上限不是随便定的：常见反代 30 秒空闲就断，25 秒留出余量。
	if c.PollWait.Value() <= 0 || c.PollWait.Value() > 25*time.Second {
		return fmt.Errorf("poll_wait 必须在 (0, 25s] 之间——超过 25 秒会被反代的 30 秒超时截断")
	}
	if c.HeartbeatInterval.Value() <= 0 {
		return fmt.Errorf("heartbeat_interval 必须大于 0")
	}
	if c.TaskDeadline.Value() <= 0 || c.TaskDeadline.Value() > 30*time.Second {
		return fmt.Errorf("task_deadline 必须在 (0, 30s] 之间")
	}
	return nil
}

// PublicTLS 表示"外面走的是 https"：自己终止或反代终止都算。
//
// /deploy 用它判断能不能出包。只认自己的 tls.cert 会让"nginx 终止 TLS"
// 这种标准部署下部署页永远拒绝出包。
func (c *Config) PublicTLS() bool {
	if c.TLS.Enabled() {
		return true
	}
	return strings.HasPrefix(c.Public.URL, "https://") && c.Public.Cert != ""
}

// ExternalCert 返回对外证书的路径：自己有就用自己，否则用反代的。
func (c *Config) ExternalCert() string {
	if c.TLS.Enabled() {
		return c.TLS.Cert
	}
	return c.Public.Cert
}

// Port 返回 listen 里的端口，供 /deploy 生成 start.sh 用。
func (c *Config) Port() string {
	_, p, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return ""
	}
	return p
}
