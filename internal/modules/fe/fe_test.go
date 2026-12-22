package fe

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/module"
	"paw/internal/module/modtest"
	"paw/internal/proto"
)

func TestContract(t *testing.T) { modtest.RunContract(t, Name) }

type fakeNode struct {
	calls   []string
	payload map[string]json.RawMessage
	res     map[string]any
	errs    map[string]error
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.calls = append(f.calls, kind)
	if f.payload == nil {
		f.payload = map[string]json.RawMessage{}
	}
	f.payload[kind] = append(json.RawMessage(nil), payload...)
	if err, ok := f.errs[kind]; ok && err != nil {
		return nil, err
	}
	if v, ok := f.res[kind]; ok {
		return v, nil
	}
	return map[string]any{}, nil
}

func useNode(t *testing.T, n Node) {
	t.Helper()
	Configure(n)
	t.Cleanup(func() { Configure(nil) })
}

// zipBytes 生成一个最小合法前端包（顶层目录 dist/index.html）。
func zipBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("dist/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("v1")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func shaOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// 暴露配置清单查询（只读）与升级、回退（非查询 + 恒需人工审批）。
func TestModuleShape(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("fe 模块没有注册")
	}
	want := map[string]struct {
		readOnly bool
		approval module.Approval
	}{
		"fe.config.list": {true, module.ApprovalNone},
		"fe.upload":      {false, module.ApprovalAlways},
		"fe.rollback":    {false, module.ApprovalAlways},
	}
	if len(m.Tools) != len(want) {
		t.Fatalf("应当 %d 个工具，实际 %d", len(want), len(m.Tools))
	}
	for _, tool := range m.Tools {
		w, ok := want[tool.Name]
		if !ok {
			t.Errorf("多出工具 %s", tool.Name)
			continue
		}
		if tool.ReadOnly != w.readOnly || tool.Approval != w.approval {
			t.Errorf("%s 声明不对: readonly=%v approval=%v", tool.Name, tool.ReadOnly, tool.Approval)
		}
		if !w.readOnly && !tool.Destructive {
			t.Errorf("%s 是非查询写操作，应当标 Destructive", tool.Name)
		}
		if tool.Precheck == nil {
			t.Errorf("%s 缺 Precheck", tool.Name)
		}
	}
}

func TestConfigList(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"fe.config.list": proto.FeConfigListOut{Items: []proto.FeConfigItem{
			{ID: "cfg_1", Path: "/opt/web", Dir: "dist", Note: "生产"},
		}},
	}}
	useNode(t, n)
	got, err := configList(context.Background(), nil, ConfigListIn{MachineID: "host-a"})
	if err != nil {
		t.Fatal(err)
	}
	if got.MachineID != "host-a" || len(got.Items) != 1 || got.Items[0].Dir != "dist" {
		t.Errorf("返回不对: %+v", got)
	}
	if strings.Join(n.calls, ",") != "fe.config.list" {
		t.Errorf("节点调用不对: %v", n.calls)
	}
}

func TestConfigListWithoutNode(t *testing.T) {
	useNode(t, nil)
	if _, err := configList(context.Background(), nil, ConfigListIn{MachineID: "host-a"}); err == nil {
		t.Fatal("没有节点通道时应当报错")
	}
}

func TestUpload(t *testing.T) {
	z := zipBytes(t)
	sum := shaOf(z)
	n := &fakeNode{res: map[string]any{
		"fe.state":        proto.FeStateOut{Path: "/opt/web", Dir: "dist", Target: "/opt/web/dist", Keep: 5},
		"fe.upload.open":  proto.FeUploadOpenOut{},
		"fe.upload.chunk": proto.FeUploadChunkOut{},
		"fe.deploy": proto.FeDeployOut{
			Target: "/opt/web/dist", ZipName: "v1.zip", ZipSHA256: sum, ZipSize: int64(len(z)),
			TopDir: "dist", Backup: "bak_dist_20261216.tar.gz", BackupCreated: true,
			Backups: []proto.FeBackup{{Name: "bak_dist_20261216.tar.gz"}},
		},
	}}
	useNode(t, n)
	c := module.NewCall("admin", "tok", "host-a", module.Whitelist{Write: []string{"/opt/web"}}, nil)
	got, err := upload(context.Background(), c, UploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", ZipName: "v1.zip",
		Content: base64.StdEncoding.EncodeToString(z),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != "/opt/web/dist" || got.ZipSHA256 != sum || got.ZipSize != int64(len(z)) || !got.BackupCreated {
		t.Errorf("返回不对: %+v", got)
	}
	want := "fe.state,fe.upload.open,fe.upload.chunk,fe.deploy"
	if strings.Join(n.calls, ",") != want {
		t.Errorf("节点调用顺序不对: %v", n.calls)
	}
	var chunk proto.FeUploadChunkIn
	if err := json.Unmarshal(n.payload["fe.upload.chunk"], &chunk); err != nil {
		t.Fatal(err)
	}
	dec, err := base64.StdEncoding.DecodeString(chunk.Data)
	if err != nil || !bytes.Equal(dec, z) {
		t.Errorf("分片内容不对: %q err=%v", dec, err)
	}
	var dep proto.FeDeployIn
	if err := json.Unmarshal(n.payload["fe.deploy"], &dep); err != nil {
		t.Fatal(err)
	}
	if dep.SHA256 != sum || dep.ZipName != "v1.zip" || dep.Keep != 5 || dep.Operator != "admin" {
		t.Errorf("deploy 载荷不对: %+v", dep)
	}
}

func TestUploadIdempotentSkips(t *testing.T) {
	z := zipBytes(t)
	sum := shaOf(z)
	n := &fakeNode{res: map[string]any{
		"fe.state": proto.FeStateOut{
			Path: "/opt/web", Dir: "dist", Target: "/opt/web/dist",
			Current: proto.FeCurrent{Exists: true, ZipName: "v1.zip", ZipSHA256: sum},
			Keep:    5,
		},
		"fe.config.list": proto.FeConfigListOut{Items: []proto.FeConfigItem{}},
		"fe.config.put":  proto.FeConfigPutOut{Item: proto.FeConfigItem{ID: "cfg_1", Path: "/opt/web", Dir: "dist"}},
	}}
	useNode(t, n)
	got, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", ZipName: "v1.zip",
		Content: base64.StdEncoding.EncodeToString(z),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Skipped || got.Message == "" {
		t.Errorf("应当 skipped 并带提示: %+v", got)
	}
	if strings.Join(n.calls, ",") != "fe.state,fe.config.list,fe.config.put" {
		t.Errorf("幂等时不该上传或切换: %v", n.calls)
	}
}

func TestUploadRejectsBadInput(t *testing.T) {
	n := &fakeNode{}
	useNode(t, n)

	if _, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", Content: "不是 base64!!",
	}); err == nil || !strings.Contains(err.Error(), "base64") {
		t.Errorf("非法 base64 应当报错，实际 %v", err)
	}

	// 合法 base64 但不是 zip：CP 先校验结构，不传任何分片。
	if _, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist",
		Content: base64.StdEncoding.EncodeToString([]byte("not a zip")),
	}); err == nil {
		t.Error("非 zip 应当报错")
	}

	big := base64.StdEncoding.EncodeToString(make([]byte, MaxZipInline+1))
	if _, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", Content: big,
	}); err == nil || !strings.Contains(err.Error(), "前端上线") {
		t.Errorf("超限应当指向控制台「前端上线」页，实际 %v", err)
	}
	if len(n.calls) != 0 {
		t.Errorf("入参不合法时不该调节点: %v", n.calls)
	}
}

func TestRollbackWithBackup(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"fe.rollback": proto.FeRollbackOut{
			Target: "/opt/web/dist", Backup: "bak_dist_20261216.tar.gz",
			Backups: []proto.FeBackup{{Name: "bak_dist_20261216.tar.gz"}},
		},
	}}
	useNode(t, n)
	c := module.NewCall("admin", "tok", "host-a", module.Whitelist{Write: []string{"/opt/web"}}, nil)
	got, err := rollback(context.Background(), c, RollbackIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", Backup: "bak_dist_20261216.tar.gz",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Backup != "bak_dist_20261216.tar.gz" || len(got.Backups) != 1 {
		t.Errorf("返回不对: %+v", got)
	}
	var in proto.FeRollbackIn
	if err := json.Unmarshal(n.payload["fe.rollback"], &in); err != nil {
		t.Fatal(err)
	}
	if in.Backup != "bak_dist_20261216.tar.gz" || in.Operator != "admin" || filepath.ToSlash(in.Path) != "/opt/web" {
		t.Errorf("载荷不对: %+v", in)
	}
	if strings.Join(n.calls, ",") != "fe.rollback" {
		t.Errorf("传了 backup 时不该再查 state: %v", n.calls)
	}
}

// 不传 backup 时自动取最新一份历史副本（回退本来也只允许最新一份）。
func TestRollbackAutoLatest(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"fe.state": proto.FeStateOut{
			Path: "/opt/web", Dir: "dist", Target: "/opt/web/dist",
			LatestBackup: "bak_dist_20261216.tar.gz",
		},
		"fe.rollback": proto.FeRollbackOut{
			Target: "/opt/web/dist", Backup: "bak_dist_20261216.tar.gz",
			Backups: []proto.FeBackup{{Name: "bak_dist_20261216.tar.gz"}},
		},
	}}
	useNode(t, n)
	got, err := rollback(context.Background(), nil, RollbackIn{MachineID: "host-a", Path: "/opt/web", Dir: "dist"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Backup != "bak_dist_20261216.tar.gz" {
		t.Errorf("返回不对: %+v", got)
	}
	if strings.Join(n.calls, ",") != "fe.state,fe.rollback" {
		t.Errorf("节点调用顺序不对: %v", n.calls)
	}
	var in proto.FeRollbackIn
	if err := json.Unmarshal(n.payload["fe.rollback"], &in); err != nil {
		t.Fatal(err)
	}
	if in.Backup != "bak_dist_20261216.tar.gz" {
		t.Errorf("应当自动带最新副本名: %+v", in)
	}
}

func TestRollbackNoBackup(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"fe.state": proto.FeStateOut{Path: "/opt/web", Dir: "dist"},
	}}
	useNode(t, n)
	if _, err := rollback(context.Background(), nil, RollbackIn{MachineID: "host-a", Path: "/opt/web", Dir: "dist"}); err == nil ||
		!strings.Contains(err.Error(), "没有可回退") {
		t.Errorf("没有历史副本应当报错，实际 %v", err)
	}
	if strings.Join(n.calls, ",") != "fe.state" {
		t.Errorf("没有历史副本不该调 rollback: %v", n.calls)
	}
}

func TestPrecheckCapabilityWhitelistAndConfigMembership(t *testing.T) {
	z := zipBytes(t)
	n := &fakeNode{res: map[string]any{
		"fe.config.list": proto.FeConfigListOut{Items: []proto.FeConfigItem{
			{ID: "cfg_1", Path: "/opt/web", Dir: "dist"},
		}},
	}}
	useNode(t, n)

	c := module.NewCall("admin", "tok", "host-a", module.Whitelist{Write: []string{"/opt/web"}}, nil)
	if err := checkCapability(context.Background(), c, UploadIn{}); err == nil {
		t.Fatal("能力缺失应当被拒")
	}
	c.Capabilities = []string{"fe"}

	// 目标父目录必须在 writeRoots 内。
	if err := checkWriteTarget(context.Background(), c, RollbackIn{Path: "/etc", Dir: "dist"}); err == nil {
		t.Error("writeRoots 外应当被拒")
	}
	// 最终目标目录命中 denyPaths 也必须被拒（不能只看父目录）。
	denyCall := module.NewCall("admin", "tok", "host-a", module.Whitelist{
		Write: []string{"/opt/web"}, Deny: []string{"secret"},
	}, nil)
	if err := checkWriteTarget(context.Background(), denyCall, RollbackIn{Path: "/opt/web", Dir: "secret"}); err == nil {
		t.Error("目标目录命中 denyPaths 应当被拒")
	}

	validUpload := UploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist",
		Content: base64.StdEncoding.EncodeToString(z),
	}
	if err := checkUpload(context.Background(), c, validUpload); err != nil {
		t.Errorf("配置清单内且参数合法应当放行: %v", err)
	}

	// 不在目标配置清单里的目录直接拒绝（即使语法与白名单都合法）。
	notConfigured := validUpload
	notConfigured.Dir = "other"
	if err := checkUpload(context.Background(), c, notConfigured); err == nil ||
		!strings.Contains(err.Error(), "目标配置清单") {
		t.Errorf("不在配置清单应当被拒，实际 %v", err)
	}
	if err := checkRollback(context.Background(), c, RollbackIn{MachineID: "host-a", Path: "/opt/web", Dir: "other"}); err == nil ||
		!strings.Contains(err.Error(), "目标配置清单") {
		t.Errorf("回退不在配置清单应当被拒，实际 %v", err)
	}

	// 回退：不传 backup 允许（自动取最新）；传了则不能带目录。
	if err := checkRollback(context.Background(), c, RollbackIn{MachineID: "host-a", Path: "/opt/web", Dir: "dist"}); err != nil {
		t.Errorf("不传 backup 应当放行: %v", err)
	}
	if err := checkRollback(context.Background(), c, RollbackIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", Backup: "../bak_dist_20261216.tar.gz",
	}); err == nil {
		t.Error("带目录的副本名应当被拒")
	}
}

func TestNodeErrorPropagates(t *testing.T) {
	n := &fakeNode{errs: map[string]error{"fe.config.list": errors.New("节点离线")}}
	useNode(t, n)
	c := module.NewCall("admin", "tok", "host-a", module.Whitelist{Write: []string{"/opt/web"}}, nil)
	c.Capabilities = []string{"fe"}
	if err := checkRollback(context.Background(), c, RollbackIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist",
	}); err == nil {
		t.Fatal("读配置清单失败应当报错")
	}
}
