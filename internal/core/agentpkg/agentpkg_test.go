package agentpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestInterfacesFiltersLoopback(t *testing.T) {
	list, err := Interfaces()
	if err != nil {
		t.Fatalf("Interfaces 失败: %v", err)
	}
	for _, i := range list {
		if i.IP == "127.0.0.1" || strings.HasPrefix(i.IP, "127.") {
			t.Errorf("不该出现 loopback 地址: %+v", i)
		}
		if i.Name == "" || i.IP == "" {
			t.Errorf("网卡名与 IP 都不能为空: %+v", i)
		}
		if strings.HasPrefix(i.IP, "169.254.") {
			t.Errorf("不该出现链路本地地址: %+v", i)
		}
	}
	// 排序必须稳定：页面上同一块网卡的行不该每次刷新换位置
	for k := 1; k < len(list); k++ {
		if list[k-1].Name > list[k].Name {
			t.Errorf("结果没有按网卡名排序: %q 在 %q 之前", list[k-1].Name, list[k].Name)
		}
	}
}

func TestFingerprintMatchesCertDER(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls.crt")
	der := writeTestCert(t, path)

	got, err := Fingerprint(path)
	if err != nil {
		t.Fatalf("Fingerprint 失败: %v", err)
	}

	if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(got) {
		t.Fatalf("指纹格式不对: %q", got)
	}
	sum := sha256.Sum256(der)
	if want := "sha256:" + hex.EncodeToString(sum[:]); got != want {
		t.Errorf("指纹应算在证书 DER 上\n得到 %s\n期望 %s", got, want)
	}
}

func TestFingerprintMissingFile(t *testing.T) {
	if _, err := Fingerprint(filepath.Join(t.TempDir(), "没有这个文件.crt")); err == nil {
		t.Fatal("文件不存在应当报错")
	}
}

func TestBuildTarGz(t *testing.T) {
	dir := t.TempDir()
	bin := []byte("fake pawd binary")
	if err := os.WriteFile(filepath.Join(dir, "pawd-linux-amd64"), bin, 0o755); err != nil {
		t.Fatalf("造 pawd 失败: %v", err)
	}

	req := Request{
		PackagesDir:   dir,
		Arch:          "amd64",
		CPURL:         "https://192.0.2.11:8443",
		CAFingerprint: "sha256:ab12cd34",
		EnrollToken:   "paw_enroll_TESTTOKEN",
	}
	var buf bytes.Buffer
	n, err := Build(context.Background(), req, &buf)
	if err != nil {
		t.Fatalf("Build 失败: %v", err)
	}
	if n != int64(buf.Len()) {
		t.Errorf("返回字节数 %d 与实际写入 %d 不符", n, buf.Len())
	}

	files := readTarGz(t, buf.Bytes())

	start, ok := files["paw/start.sh"]
	if !ok {
		t.Fatalf("包里没有 paw/start.sh，实际有 %v", keys(files))
	}
	stop, ok := files["paw/stop.sh"]
	if !ok {
		t.Fatalf("包里没有 paw/stop.sh，实际有 %v", keys(files))
	}
	binEntry, ok := files["paw/pawd"]
	if !ok {
		t.Fatalf("包里没有 paw/pawd，实际有 %v", keys(files))
	}
	if start.mode != 0o755 {
		t.Errorf("start.sh 权限应为 0755，实际 %o", start.mode)
	}
	if stop.mode != 0o755 {
		t.Errorf("stop.sh 权限应为 0755，实际 %o", stop.mode)
	}
	if binEntry.mode != 0o755 {
		t.Errorf("pawd 权限应为 0755，实际 %o", binEntry.mode)
	}
	if !bytes.Equal(binEntry.body, bin) {
		t.Error("pawd 内容与源文件不一致")
	}

	s := string(start.body)
	for _, want := range []string{
		"#!/bin/sh",
		"set -eu",
		"PAW_CP='https://192.0.2.11:8443'",
		"PAW_CA_FP='sha256:ab12cd34'",
		"PAW_ENROLL='paw_enroll_TESTTOKEN'",
		"PAW_MACHINE_ID=''",
		"PAW_USE_SYSTEMD='0'",
		`PAW_DIR=$(cd "$(dirname "$0")" && pwd)`,
		`"enrollToken": "$PAW_ENROLL"`,
		"uname -m",
		"x86_64",
		"aarch64",
		"这个包是",
		"chmod 600",
		"sed -i",
		"systemctl",
		"nohup",
		"machine.list",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("start.sh 缺少 %q", want)
		}
	}
	if strings.Contains(s, "--insecure") || strings.Contains(s, "InsecureSkipVerify") {
		t.Error("start.sh 里不许出现跳过证书验证的字样")
	}

	ss := string(stop.body)
	for _, want := range []string{
		"#!/bin/sh",
		"PAW_USE_SYSTEMD='0'",
		`PAW_DIR=$(cd "$(dirname "$0")" && pwd)`,
		"systemctl stop pawd",
		"PID_FILE=\"$PAW_DIR/pawd.pid\"",
		"kill -0",
		"kill \"$pid\"",
	} {
		if !strings.Contains(ss, want) {
			t.Errorf("stop.sh 缺少 %q", want)
		}
	}
}

func TestBuildUseSystemdOption(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pawd-linux-amd64"), []byte("x"), 0o755); err != nil {
		t.Fatalf("造 pawd 失败: %v", err)
	}
	var buf bytes.Buffer
	if _, err := Build(context.Background(), Request{
		PackagesDir:   dir,
		Arch:          "amd64",
		CPURL:         "https://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_T",
		UseSystemd:    true,
	}, &buf); err != nil {
		t.Fatalf("Build 失败: %v", err)
	}
	files := readTarGz(t, buf.Bytes())
	for _, name := range []string{"paw/start.sh", "paw/stop.sh"} {
		if !strings.Contains(string(files[name].body), "PAW_USE_SYSTEMD='1'") {
			t.Errorf("%s 应写入 PAW_USE_SYSTEMD='1'", name)
		}
	}
}

func TestAvailable(t *testing.T) {
	dir := t.TempDir()
	if Available(dir, "amd64") {
		t.Fatal("空目录不应报告 amd64 可用")
	}
	if Available(dir, "riscv64") {
		t.Fatal("不支持的架构不应报告可用")
	}
	if err := os.WriteFile(filepath.Join(dir, "pawd-linux-amd64"), []byte("x"), 0o755); err != nil {
		t.Fatalf("写 pawd 失败: %v", err)
	}
	if !Available(dir, "amd64") {
		t.Fatal("已写入 pawd 应报告 amd64 可用")
	}
	if err := os.Mkdir(filepath.Join(dir, "pawd-linux-arm64"), 0o755); err != nil {
		t.Fatalf("建目录失败: %v", err)
	}
	if Available(dir, "arm64") {
		t.Fatal("目录不应报告为可用二进制")
	}
}

func TestBuildMachineIDQuoted(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pawd-linux-arm64"), []byte("x"), 0o755); err != nil {
		t.Fatalf("造 pawd 失败: %v", err)
	}
	var buf bytes.Buffer
	_, err := Build(context.Background(), Request{
		PackagesDir:   dir,
		Arch:          "arm64",
		CPURL:         "https://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_T",
		MachineID:     "host-01",
	}, &buf)
	if err != nil {
		t.Fatalf("Build 失败: %v", err)
	}
	s := string(readTarGz(t, buf.Bytes())["paw/start.sh"].body)
	if !strings.Contains(s, "PAW_MACHINE_ID='host-01'") {
		t.Error("machineId 没有写进 start.sh")
	}
	if !strings.Contains(s, `"machineId": "$PAW_MACHINE_ID"`) {
		t.Error("agent.json 模板里没有引用 PAW_MACHINE_ID")
	}
}

func TestBuildRejectsUnknownArch(t *testing.T) {
	var buf bytes.Buffer
	_, err := Build(context.Background(), Request{
		PackagesDir:   t.TempDir(),
		Arch:          "386",
		CPURL:         "https://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_T",
	}, &buf)
	if err == nil {
		t.Fatal("不支持的架构应当报错")
	}
	if buf.Len() != 0 {
		t.Error("校验失败时不该写出任何字节")
	}
}

func TestBuildRejectsInsecureCPURL(t *testing.T) {
	var buf bytes.Buffer
	_, err := Build(context.Background(), Request{
		PackagesDir:   t.TempDir(),
		Arch:          "amd64",
		CPURL:         "http://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_T",
	}, &buf)
	if err == nil {
		t.Fatal("明文 CP 地址应当报错")
	}
}

func TestBuildRejectsQuoteInToken(t *testing.T) {
	var buf bytes.Buffer
	_, err := Build(context.Background(), Request{
		PackagesDir:   t.TempDir(),
		Arch:          "amd64",
		CPURL:         "https://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_a'b",
	}, &buf)
	if err == nil {
		t.Fatal("含单引号的凭据应当报错，否则生成的脚本语法是坏的")
	}
}

func TestBuildMissingBinary(t *testing.T) {
	var buf bytes.Buffer
	_, err := Build(context.Background(), Request{
		PackagesDir:   filepath.Join(t.TempDir(), "packages"),
		Arch:          "amd64",
		CPURL:         "https://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_T",
	}, &buf)
	if err == nil {
		t.Fatal("缺少 pawd 二进制应当报错")
	}
	if !strings.Contains(err.Error(), "make packages") {
		t.Errorf("错误信息应当提示先跑 make packages，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "pawd-linux-amd64") {
		t.Errorf("错误信息应当给出期望路径，实际: %v", err)
	}
	if buf.Len() != 0 {
		t.Error("报错前不该写出任何字节")
	}
}

func TestBuildHonorsCanceledContext(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pawd-linux-amd64"), []byte("x"), 0o755); err != nil {
		t.Fatalf("造 pawd 失败: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var buf bytes.Buffer
	if _, err := Build(ctx, Request{
		PackagesDir:   dir,
		Arch:          "amd64",
		CPURL:         "https://10.0.0.1:8443",
		CAFingerprint: "sha256:ff",
		EnrollToken:   "paw_enroll_T",
	}, &buf); err == nil {
		t.Fatal("已取消的 ctx 应当报错")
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
		t.Fatalf("gzip 解不开: %v", err)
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
			t.Fatalf("读 %s 内容失败: %v", hdr.Name, err)
		}
		out[hdr.Name] = tarEntry{mode: hdr.Mode, body: body}
	}
	return out
}

func keys(m map[string]tarEntry) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// writeTestCert 写一张自签证书，返回它的 DER。
func writeTestCert(t *testing.T, path string) []byte {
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
	return der
}
