package web

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/core/agentpkg"
	"paw/internal/core/dbquery"
	"paw/internal/core/enroll"
	"paw/internal/core/store"
)

const testPort = "8443"

type deployFixture struct {
	d        *Deploy
	st       *store.Store
	dir      string
	pkgDir   string
	certPath string
}

// newDeployFixture 造一个可用的 Deploy：真 store + 真 Issuer + 自签证书 + 假 pawd。
func newDeployFixture(t *testing.T, tlsOn bool) *deployFixture {
	t.Helper()
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "packages")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatalf("建 packages 目录失败: %v", err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		name := filepath.Join(pkgDir, "pawd-linux-"+arch)
		if err := os.WriteFile(name, []byte("fake pawd "+arch), 0o755); err != nil {
			t.Fatalf("造 pawd 失败: %v", err)
		}
	}
	certPath := filepath.Join(dir, "tls.crt")
	writeTestCert(t, certPath)
	st, err := store.Open(filepath.Join(dir, "paw.db"))
	if err != nil {
		t.Fatalf("打开测试库失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(nil); err != nil {
		t.Fatalf("迁移测试库失败: %v", err)
	}
	iss, err := enroll.New(st)
	if err != nil {
		t.Fatalf("构造 Issuer 失败: %v", err)
	}
	d, err := NewDeploy(Config{
		Enroll:      iss,
		Port:        testPort,
		TLSEnabled:  tlsOn,
		CertPath:    certPath,
		PackagesDir: pkgDir,
		Version:     "test",
	})
	if err != nil {
		t.Fatalf("NewDeploy 失败: %v", err)
	}
	return &deployFixture{d: d, st: st, dir: dir, pkgDir: pkgDir, certPath: certPath}
}

func TestNewDeployRequiresEnroll(t *testing.T) {
	if _, err := NewDeploy(Config{}); err == nil {
		t.Fatal("缺 Enroll 应当报错")
	}
}

func TestDeployMeta(t *testing.T) {
	f := newDeployFixture(t, true)
	meta, err := f.d.Meta()
	if err != nil {
		t.Fatalf("Meta 失败: %v", err)
	}
	if !meta.TLSEnabled || meta.Port != testPort || meta.PublicURL != "" {
		t.Errorf("meta 基础字段不对: %+v", meta)
	}
	if len(meta.Archs) != 2 || !meta.Archs[0].Available || !meta.Archs[1].Available {
		t.Errorf("两个架构都应当可用: %+v", meta.Archs)
	}
	if meta.EffectiveURL == "" {
		t.Error("没有 public.url 且存在网卡时应有 effectiveUrl")
	}
	if err := os.Remove(filepath.Join(f.pkgDir, "pawd-linux-arm64")); err != nil {
		t.Fatalf("删 arm64 失败: %v", err)
	}
	meta, err = f.d.Meta()
	if err != nil {
		t.Fatalf("Meta 失败: %v", err)
	}
	if meta.Archs[1].Available {
		t.Error("删除 pawd-linux-arm64 后 arm64 应不可用")
	}
	f.d.cfg.PublicURL = "https://cp.example:8443"
	meta, err = f.d.Meta()
	if err != nil {
		t.Fatalf("Meta 失败: %v", err)
	}
	if meta.PublicURL != "https://cp.example:8443" || meta.EffectiveURL != "https://cp.example:8443" {
		t.Errorf("public.url 应成为 effectiveUrl: %+v", meta)
	}
}

func TestDeployPrepareRejects(t *testing.T) {
	f := newDeployFixture(t, false)
	if _, err := f.d.prepare(PackageRequest{Arch: "amd64", IP: "10.0.0.1"}); err == nil || !strings.Contains(err.Error(), "TLS 未启用") {
		t.Fatalf("TLS 未启用应拒绝: %v", err)
	}
	f = newDeployFixture(t, true)
	if _, err := f.d.prepare(PackageRequest{Arch: "riscv64", IP: "10.0.0.1"}); err == nil {
		t.Fatal("不支持的架构应拒绝")
	}
	if _, err := f.d.prepare(PackageRequest{Arch: "amd64", IP: "203.0.113.7"}); err == nil {
		t.Fatal("不在网卡列表里的 IP 应拒绝")
	}
	if err := os.Remove(filepath.Join(f.pkgDir, "pawd-linux-amd64")); err != nil {
		t.Fatalf("删 amd64 失败: %v", err)
	}
	f.d.cfg.PublicURL = "https://cp.example:8443"
	if _, err := f.d.prepare(PackageRequest{Arch: "amd64", IP: "10.0.0.1"}); err == nil || !strings.Contains(err.Error(), "make packages") {
		t.Fatalf("缺少 pawd 应提示 make packages: %v", err)
	}
}

func TestDeployPackageDownloadsTarball(t *testing.T) {
	f := newDeployFixture(t, true)
	ifaces, err := agentpkg.Interfaces()
	if err != nil {
		t.Fatalf("Interfaces 失败: %v", err)
	}
	if len(ifaces) == 0 {
		t.Skip("本机没有可用 IPv4 网卡，跳过下载用例")
	}
	ip := ifaces[0].IP
	var buf bytes.Buffer
	n, err := f.d.Package(context.Background(), PackageRequest{
		Arch: "amd64", IP: ip, MachineID: "",
	}, &buf, nil)
	if err != nil {
		t.Fatalf("Package 失败: %v", err)
	}
	if n != int64(buf.Len()) {
		t.Errorf("返回字节数 %d 与实际写入 %d 不符", n, buf.Len())
	}
	files := readTarGz(t, buf.Bytes())
	start, ok := files["paw/start.sh"]
	if !ok {
		t.Fatalf("包里没有 paw/start.sh，实际有 %v", mapKeys(files))
	}
	if _, ok := files["paw/stop.sh"]; !ok {
		t.Fatalf("包里没有 paw/stop.sh，实际有 %v", mapKeys(files))
	}
	if _, ok := files["paw/pawd"]; !ok {
		t.Fatalf("包里没有 paw/pawd，实际有 %v", mapKeys(files))
	}
	s := string(start.body)
	for _, want := range []string{
		"PAW_CP='https://" + ip + ":" + testPort + "'",
		"PAW_CA_FP='sha256:",
		"PAW_ENROLL='paw_enroll_",
		`"enrollToken": "$PAW_ENROLL"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("start.sh 缺少 %q", want)
		}
	}
	if strings.Contains(s, "--insecure") {
		t.Error("start.sh 里不许出现 --insecure")
	}
}

func TestDeployPackageUsesPublicURL(t *testing.T) {
	f := newDeployFixture(t, true)
	f.d.cfg.PublicURL = "https://cp.example:8443"
	var buf bytes.Buffer
	if _, err := f.d.Package(context.Background(), PackageRequest{
		Arch: "amd64", IP: "203.0.113.7", MachineID: "host-x",
	}, &buf, nil); err != nil {
		t.Fatalf("有 public.url 时不应要求 IP 在网卡列表里: %v", err)
	}
	files := readTarGz(t, buf.Bytes())
	s := string(files["paw/start.sh"].body)
	if !strings.Contains(s, "PAW_CP='https://cp.example:8443'") {
		t.Errorf("start.sh 应写入 public.url，实际:\n%s", s)
	}
	if !strings.Contains(s, "PAW_MACHINE_ID='host-x'") {
		t.Error("machineId 应写入 start.sh")
	}
	if !strings.Contains(s, "PAW_USE_SYSTEMD='0'") {
		t.Error("默认应不使用 systemd")
	}
}

func TestDeployPackageSystemdOption(t *testing.T) {
	f := newDeployFixture(t, true)
	f.d.cfg.PublicURL = "https://cp.example:8443"
	var buf bytes.Buffer
	if _, err := f.d.Package(context.Background(), PackageRequest{
		Arch: "amd64", MachineID: "host-sysd", UseSystemd: true,
	}, &buf, nil); err != nil {
		t.Fatalf("Package 失败: %v", err)
	}
	files := readTarGz(t, buf.Bytes())
	for _, name := range []string{"paw/start.sh", "paw/stop.sh"} {
		if !strings.Contains(string(files[name].body), "PAW_USE_SYSTEMD='1'") {
			t.Errorf("%s 应写入 PAW_USE_SYSTEMD='1'", name)
		}
	}
}

func TestDeployPackageBeforeIssueFailureWritesNothing(t *testing.T) {
	f := newDeployFixture(t, true)
	ifaces, err := agentpkg.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("本机没有可用 IPv4 网卡")
	}
	var buf bytes.Buffer
	_, err = f.d.Package(context.Background(), PackageRequest{
		Arch: "amd64", IP: ifaces[0].IP,
	}, &buf, func() error { return errors.New("审计失败") })
	if err == nil {
		t.Fatal("beforeIssue 失败应返回错误")
	}
	if buf.Len() != 0 {
		t.Errorf("beforeIssue 失败时不该写出字节，实际 %d", buf.Len())
	}
}

func TestConsoleDeployAdminOnlyAndAudit(t *testing.T) {
	f := newDeployFixture(t, true)
	dbSvc, err := dbquery.NewService(f.st, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("dbquery.NewService 失败: %v", err)
	}
	c, err := NewConsole(f.st, "boss", sha256Hex("secret"), nil, dbSvc, f.d)
	if err != nil {
		t.Fatalf("NewConsole 失败: %v", err)
	}
	h := c.Handler()

	// 管理员：meta 与 package 都可用。
	w, cookie := loginCookie(t, h, "boss", "secret")
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("管理员登录失败: %d %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/deploy/meta", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("管理员 meta 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	ifaces, _ := agentpkg.Interfaces()
	if len(ifaces) == 0 {
		t.Skip("本机没有可用 IPv4 网卡")
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/deploy/package",
		map[string]any{"arch": "amd64", "ip": ifaces[0].IP, "machineId": "host-a"},
		"", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("管理员生成部署包应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != "application/gzip" {
		t.Errorf("Content-Type 应为 application/gzip，实际 %q", got)
	}
	if got := w.Header().Get("Content-Disposition"); !strings.Contains(got, "paw-agent-linux-amd64.tar.gz") {
		t.Errorf("Content-Disposition 不对: %q", got)
	}
	files := readTarGz(t, w.Body.Bytes())
	if _, ok := files["paw/stop.sh"]; !ok {
		t.Errorf("响应包缺少 paw/stop.sh，实际有 %v", mapKeys(files))
	}
	rows, err := f.st.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatalf("ListAudit 失败: %v", err)
	}
	var started, okAudit bool
	for _, row := range rows {
		if row.Tool != "deploy.package" || row.Module != "console" {
			continue
		}
		if row.ResultCode == "started" {
			started = true
		}
		if row.ResultCode == "ok" {
			okAudit = true
		}
		if row.ActorUserID != "boss" {
			t.Errorf("审计 ActorUserID 应为 boss，实际 %q", row.ActorUserID)
		}
	}
	if !started || !okAudit {
		t.Errorf("应同时有 started 与 ok 审计，started=%v ok=%v", started, okAudit)
	}

	// 普通账号：即使角色拥有机队权限，也不能访问部署接口。
	ctx := context.Background()
	if err := f.st.CreateRole(ctx, "role_ops", "运维", "", true, []string{"machines.query"}); err != nil {
		t.Fatalf("CreateRole 失败: %v", err)
	}
	if err := f.st.CreateAccount(ctx, "bob", "Bob", []string{"role_ops"}, mustHash(t, "Passw0rd!234"), false); err != nil {
		t.Fatalf("CreateAccount 失败: %v", err)
	}
	w, bobCookie := loginCookie(t, h, "bob", "Passw0rd!234")
	if w.Code != http.StatusOK || bobCookie == nil {
		t.Fatalf("普通账号登录失败: %d %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/deploy/meta", nil, "", "", bobCookie)
	if w.Code != http.StatusForbidden {
		t.Errorf("普通账号 meta 应 403，实际 %d", w.Code)
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/deploy/package",
		map[string]any{"arch": "amd64", "ip": ifaces[0].IP}, "", "", bobCookie)
	if w.Code != http.StatusForbidden {
		t.Errorf("普通账号 package 应 403，实际 %d", w.Code)
	}
}

// ── 测试辅助 ──────────────────────────────

type tarEntry struct {
	mode int64
	body []byte
}

func readTarGz(t *testing.T, b []byte) map[string]tarEntry {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("响应体不是 gzip: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	out := map[string]tarEntry{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("读 tar 失败: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("读 %s 失败: %v", hdr.Name, err)
		}
		out[hdr.Name] = tarEntry{mode: hdr.Mode, body: body}
	}
	return out
}

func mapKeys(m map[string]tarEntry) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// writeTestCert 写一张自签证书，供 Fingerprint 用。
func writeTestCert(t *testing.T, path string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成密钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "paw-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签证书失败: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("写证书失败: %v", err)
	}
}

// 反代终止 TLS 时，部署包里的 CP 地址必须是反代的对外地址，不是 CP 自己
// 监听的 127.0.0.1:端口。
func TestCPURLPrefersPublicURL(t *testing.T) {
	d := &Deploy{cfg: Config{Port: "18443", PublicURL: "https://192.0.2.10:8443"}}
	if got := d.cpURL("127.0.0.1"); got != "https://192.0.2.10:8443" {
		t.Errorf("有 public.url 时应当用它，实际 %q", got)
	}
	d2 := &Deploy{cfg: Config{Port: "18443"}}
	if got := d2.cpURL("10.0.0.5"); got != "https://10.0.0.5:18443" {
		t.Errorf("没有 public.url 时应当用选中的 IP + 监听端口，实际 %q", got)
	}
}
