package config

import (
	"strings"
	"testing"
	"time"
)

const validJSON = `{
  "listen": "0.0.0.0:8443",
  "tls": { "cert": "/etc/paw/server.crt", "key": "/etc/paw/server.key" },
  "db": "/var/lib/paw/paw.db",
  "admin": { "user": "pawadmin", "password_sha256": "` + validHash + `" }
}`

const validHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseAppliesDefaults(t *testing.T) {
	c, err := Parse([]byte(validJSON))
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}

	if got, want := c.PollWait.Value(), 25*time.Second; got != want {
		t.Errorf("PollWait = %v, 期望 %v", got, want)
	}
	if got, want := c.HeartbeatInterval.Value(), 30*time.Second; got != want {
		t.Errorf("HeartbeatInterval = %v, 期望 %v", got, want)
	}
	if got, want := c.TaskDeadline.Value(), 10*time.Second; got != want {
		t.Errorf("TaskDeadline = %v, 期望 %v", got, want)
	}
	if got, want := c.PackagesDir, "./packages"; got != want {
		t.Errorf("PackagesDir = %q, 期望 %q", got, want)
	}
	if !c.TLS.Enabled() {
		t.Error("配了 cert 与 key，TLS 应当是启用的")
	}
	if got, want := c.Port(), "8443"; got != want {
		t.Errorf("Port() = %q, 期望 %q", got, want)
	}
}

func TestParseExplicitDurationsWin(t *testing.T) {
	j := `{
  "listen": "127.0.0.1:9000",
  "db": "/tmp/x.db",
  "admin": { "user": "u", "password_sha256": "` + validHash + `" },
  "poll_wait": "10s",
  "heartbeat_interval": "15s",
  "task_deadline": "5s",
  "packages_dir": "/srv/packages"
}`
	c, err := Parse([]byte(j))
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if got := c.PollWait.Value(); got != 10*time.Second {
		t.Errorf("PollWait = %v, 期望 10s", got)
	}
	if got := c.TaskDeadline.Value(); got != 5*time.Second {
		t.Errorf("TaskDeadline = %v, 期望 5s", got)
	}
	if c.TLS.Enabled() {
		t.Error("没配 TLS，不该是启用的")
	}
}

func TestParseRejectsUnknownField(t *testing.T) {
	j := strings.Replace(validJSON, `"listen"`, `"adimn_listen": "x", "listen"`, 1)
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("字段名拼错应当报错，不能静默忽略")
	}
}

func TestParseRejectsBadListen(t *testing.T) {
	j := strings.Replace(validJSON, "0.0.0.0:8443", "8443", 1)
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("listen 没有端口应当报错")
	}
}

func TestParseRejectsShortHash(t *testing.T) {
	j := strings.Replace(validJSON, validHash, "abc123", 1)
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("口令 hash 长度不对应当报错")
	}
}

func TestParseRejectsNonHexHash(t *testing.T) {
	bad := strings.Repeat("z", 64)
	j := strings.Replace(validJSON, validHash, bad, 1)
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("口令 hash 不是十六进制应当报错")
	}
}

func TestParseRejectsTooLongPollWait(t *testing.T) {
	j := `{
  "listen": "127.0.0.1:9000",
  "db": "/tmp/x.db",
  "admin": { "user": "u", "password_sha256": "` + validHash + `" },
  "poll_wait": "40s"
}`
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("poll_wait 超过 25 秒应当报错——会被反代超时截断")
	}
}

func TestParseRejectsBadDuration(t *testing.T) {
	j := `{
  "listen": "127.0.0.1:9000",
  "db": "/tmp/x.db",
  "admin": { "user": "u", "password_sha256": "` + validHash + `" },
  "poll_wait": "二十五秒"
}`
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("无法解析的时长应当报错")
	}
}

func TestParseRejectsNumericDuration(t *testing.T) {
	j := `{
  "listen": "127.0.0.1:9000",
  "db": "/tmp/x.db",
  "admin": { "user": "u", "password_sha256": "` + validHash + `" },
  "poll_wait": 25000000000
}`
	if _, err := Parse([]byte(j)); err == nil {
		t.Fatal("时长写成数字应当报错，只接受 \"25s\" 这种形式")
	}
}

// 功能开关默认全开：配置里不写 features 就等于全部启用，这样新增模块不用
// 改配置文件就能生效。
func TestFeatureOnDefaultsToEnabled(t *testing.T) {
	c, err := Parse([]byte(validJSON))
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	for _, name := range []string{"fs", "machine", "metrics", "cron"} {
		if !c.FeatureOn(name) {
			t.Errorf("没列出 features 时 %q 应当启用", name)
		}
	}
}

func TestFeatureOnExplicitFalse(t *testing.T) {
	j := `{
  "listen": "127.0.0.1:9000",
  "db": "/tmp/x.db",
  "admin": { "user": "u", "password_sha256": "` + validHash + `" },
  "features": { "fs": false }
}`
	c, err := Parse([]byte(j))
	if err != nil {
		t.Fatalf("合法配置被拒: %v", err)
	}
	if c.FeatureOn("fs") {
		t.Error("显式写 false 的模块应当关闭")
	}
	if !c.FeatureOn("machine") {
		t.Error("没列出的模块应当仍然启用")
	}
}

func TestFeatureOnNilConfig(t *testing.T) {
	var c *Config
	if !c.FeatureOn("fs") {
		t.Error("nil 配置应当视为全部启用")
	}
}

// 反代终止 TLS：public.url 是 https 且证书可读，就算"对外走 https"。
func TestPublicTLS(t *testing.T) {
	c := &Config{Public: Public{URL: "https://192.0.2.10:8443", Cert: "/etc/nginx/paw.crt"}}
	if !c.PublicTLS() {
		t.Error("https 的 public.url + cert 应当算 TLS")
	}
	if c.ExternalCert() != "/etc/nginx/paw.crt" {
		t.Errorf("ExternalCert 应当返回反代证书路径，实际 %q", c.ExternalCert())
	}

	c2 := &Config{Public: Public{URL: "http://192.0.2.10:8080", Cert: "/etc/nginx/paw.crt"}}
	if c2.PublicTLS() {
		t.Error("http 的 public.url 不该算 TLS")
	}

	// 自己终止 TLS 时以自己为准。
	c3 := &Config{TLS: TLS{Cert: "/own.crt", Key: "/own.key"}, Public: Public{Cert: "/proxy.crt"}}
	if !c3.PublicTLS() || c3.ExternalCert() != "/own.crt" {
		t.Errorf("自己配了 tls.cert 时应当以自己为准: %q", c3.ExternalCert())
	}
}

func TestPublicURLValidated(t *testing.T) {
	base := `{"listen":"127.0.0.1:1","db":"x.db","admin":{"user":"a","password_sha256":"` +
		strings.Repeat("a", 64) + `"}}`

	// 空 public 块应当通过。
	if _, err := Parse([]byte(base)); err != nil {
		t.Fatalf("没有 public 块应当通过: %v", err)
	}
	// 合法 public.url。
	ok := `{"listen":"127.0.0.1:1","db":"x.db","admin":{"user":"a","password_sha256":"` +
		strings.Repeat("a", 64) + `"},"public":{"url":"https://192.0.2.10:8443","cert":"/etc/nginx/paw.crt"}}`
	if _, err := Parse([]byte(ok)); err != nil {
		t.Fatalf("合法的 public.url 应当通过: %v", err)
	}
	// 不是 URL。
	bad := `{"listen":"127.0.0.1:1","db":"x.db","admin":{"user":"a","password_sha256":"` +
		strings.Repeat("a", 64) + `"},"public":{"url":"192.0.2.10:8443"}}`
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("缺 scheme 的 public.url 应当被拒")
	}
}
