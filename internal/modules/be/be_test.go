package be

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

func TestModuleShape(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("be 模块没有注册")
	}
	want := map[string]struct {
		readOnly bool
		approval module.Approval
	}{
		"be.file.config.list": {true, module.ApprovalNone},
		"be.dir.config.list":  {true, module.ApprovalNone},
		"be.file.upload":      {false, module.ApprovalAlways},
		"be.file.rollback":    {false, module.ApprovalAlways},
		"be.dir.upload":       {false, module.ApprovalAlways},
		"be.dir.rollback":     {false, module.ApprovalAlways},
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

func TestConfigLists(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"be.file.config.list": proto.BeFileConfigListOut{Items: []proto.BeFileConfig{
			{ID: "bcfg_1", Path: "/opt/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
		}},
		"be.dir.config.list": proto.FeConfigListOut{Items: []proto.FeConfigItem{
			{ID: "cfg_1", Path: "/opt/web", Dir: "dist"},
		}},
	}}
	useNode(t, n)
	f, err := fileConfigList(context.Background(), nil, MachineIn{MachineID: "host-a"})
	if err != nil || len(f.Items) != 1 || f.Items[0].FileName != "app.jar" {
		t.Fatalf("单文件配置清单不对: %+v err=%v", f, err)
	}
	d, err := dirConfigList(context.Background(), nil, MachineIn{MachineID: "host-a"})
	if err != nil || len(d.Items) != 1 || d.Items[0].Dir != "dist" {
		t.Fatalf("目录配置清单不对: %+v err=%v", d, err)
	}
	if strings.Join(n.calls, ",") != "be.file.config.list,be.dir.config.list" {
		t.Errorf("节点调用不对: %v", n.calls)
	}
}

func TestFileUploadUsesConfigAndApprovalTarget(t *testing.T) {
	data := []byte("v2-content")
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	n := &fakeNode{res: map[string]any{
		"be.file.config.list": proto.BeFileConfigListOut{Items: []proto.BeFileConfig{
			{ID: "bcfg_1", Path: "/opt/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh", Note: "生产"},
		}},
		"be.file.upload.open":  proto.BeFileUploadOpenOut{Backup: "app.jar_20261217", BackupCreated: true, OldExists: true},
		"be.file.upload.chunk": proto.BeFileUploadChunkOut{Written: int64(len(data))},
		"be.file.deploy": proto.BeFileDeployOut{
			Target: "/opt/app/app.jar", FileName: "app.jar", Size: int64(len(data)), SHA256: hexSum,
			Backup: "app.jar_20261217", BackupCreated: true, Backups: []proto.BeFileBackup{{Name: "app.jar_20261217"}},
			Config: proto.BeFileConfig{ID: "bcfg_1", Path: "/opt/app", FileName: "app.jar"},
		},
	}}
	useNode(t, n)
	c := module.NewCall("alice", "tok", "host-a", module.Whitelist{Write: []string{"/opt/app"}}, nil)
	c.Capabilities = []string{"be"}
	got, err := fileUpload(context.Background(), c, FileUploadIn{
		MachineID: "host-a", Path: "/opt/app", FileName: "app.jar",
		Content: base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Target != "/opt/app/app.jar" || !got.BackupCreated || got.Config.ID != "bcfg_1" {
		t.Errorf("返回不对: %+v", got)
	}
	want := "be.file.config.list,be.file.upload.open,be.file.upload.chunk,be.file.deploy"
	if strings.Join(n.calls, ",") != want {
		t.Errorf("节点调用顺序不对: %v", n.calls)
	}
	var open proto.BeFileUploadOpenIn
	if err := json.Unmarshal(n.payload["be.file.upload.open"], &open); err != nil {
		t.Fatal(err)
	}
	if open.StopScript != "stop.sh" || open.StartScript != "start.sh" || open.ConfigID != "bcfg_1" {
		t.Errorf("单文件上线应使用配置清单里的脚本: %+v", open)
	}
	var dep proto.BeFileDeployIn
	if err := json.Unmarshal(n.payload["be.file.deploy"], &dep); err != nil {
		t.Fatal(err)
	}
	if dep.SHA256 != hexSum || dep.Note != "生产" || dep.Operator != "alice" {
		t.Errorf("deploy 载荷不对: %+v", dep)
	}
}

func TestFileUploadRejectsUnconfigured(t *testing.T) {
	n := &fakeNode{res: map[string]any{"be.file.config.list": proto.BeFileConfigListOut{Items: []proto.BeFileConfig{}}}}
	useNode(t, n)
	c := module.NewCall("alice", "tok", "host-a", module.Whitelist{Write: []string{"/opt/app"}}, nil)
	c.Capabilities = []string{"be"}
	err := checkFileUpload(context.Background(), c, FileUploadIn{
		MachineID: "host-a", Path: "/opt/app", FileName: "app.jar", Content: base64.StdEncoding.EncodeToString([]byte("x")),
	})
	if err == nil || !strings.Contains(err.Error(), "不在该主机的单文件配置清单里") {
		t.Fatalf("不在配置清单应拒绝: %v", err)
	}
}

func TestFileRollbackUsesLatestAndConfig(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"be.file.config.list": proto.BeFileConfigListOut{Items: []proto.BeFileConfig{
			{ID: "bcfg_1", Path: "/opt/app", FileName: "app.jar", StopScript: "stop.sh", StartScript: "start.sh"},
		}},
		"be.file.state": proto.BeFileStateOut{LatestBackup: "app.jar_20261217", Backups: []proto.BeFileBackup{{Name: "app.jar_20261217"}}},
		"be.file.rollback": proto.BeFileRollbackOut{
			Target: "/opt/app/app.jar", FileName: "app.jar", Backup: "app.jar_20261217",
			Backups: []proto.BeFileBackup{},
		},
	}}
	useNode(t, n)
	c := module.NewCall("alice", "tok", "host-a", module.Whitelist{Write: []string{"/opt/app"}}, nil)
	c.Capabilities = []string{"be"}
	got, err := fileRollback(context.Background(), c, FileRollbackIn{MachineID: "host-a", Path: "/opt/app", FileName: "app.jar"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Backup != "app.jar_20261217" {
		t.Errorf("应自动使用最新备份: %+v", got)
	}
	want := "be.file.config.list,be.file.state,be.file.rollback"
	if strings.Join(n.calls, ",") != want {
		t.Errorf("节点调用顺序不对: %v", n.calls)
	}
	var in proto.BeFileRollbackIn
	if err := json.Unmarshal(n.payload["be.file.rollback"], &in); err != nil {
		t.Fatal(err)
	}
	if in.StopScript != "stop.sh" || in.StartScript != "start.sh" || in.Backup != "app.jar_20261217" {
		t.Errorf("回退载荷不对: %+v", in)
	}
}

func TestDirUploadAndRollbackConfigured(t *testing.T) {
	z := zipBytes(t)
	sum := sha256.Sum256(z)
	n := &fakeNode{res: map[string]any{
		"be.dir.config.list":  proto.FeConfigListOut{Items: []proto.FeConfigItem{{ID: "cfg_1", Path: "/opt/web", Dir: "dist"}}},
		"be.dir.state":        proto.FeStateOut{Path: "/opt/web", Dir: "dist", Target: "/opt/web/dist", Keep: 5, LatestBackup: "bak_dist_20261217.tar.gz"},
		"be.dir.upload.open":  proto.FeUploadOpenOut{},
		"be.dir.upload.chunk": proto.FeUploadChunkOut{},
		"be.dir.deploy": proto.FeDeployOut{
			Target: "/opt/web/dist", ZipName: "v1.zip", ZipSHA256: hex.EncodeToString(sum[:]),
			ZipSize: int64(len(z)), TopDir: "dist", Backup: "bak_dist_20261217.tar.gz", BackupCreated: true,
			Backups: []proto.FeBackup{{Name: "bak_dist_20261217.tar.gz"}},
		},
		"be.dir.rollback": proto.FeRollbackOut{Target: "/opt/web/dist", Backup: "bak_dist_20261217.tar.gz", Backups: []proto.FeBackup{}},
	}}
	useNode(t, n)
	c := module.NewCall("alice", "tok", "host-a", module.Whitelist{Write: []string{"/opt/web"}}, nil)
	c.Capabilities = []string{"be"}
	up, err := dirUpload(context.Background(), c, DirUploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", ZipName: "v1.zip",
		Content: base64.StdEncoding.EncodeToString(z),
	})
	if err != nil {
		t.Fatal(err)
	}
	if up.Target != "/opt/web/dist" || !up.BackupCreated {
		t.Errorf("目录上线返回不对: %+v", up)
	}
	rb, err := dirRollback(context.Background(), c, DirRollbackIn{MachineID: "host-a", Path: "/opt/web", Dir: "dist"})
	if err != nil {
		t.Fatal(err)
	}
	if rb.Backup != "bak_dist_20261217.tar.gz" {
		t.Errorf("目录回退应自动用最新备份: %+v", rb)
	}
	// 未配置目录在 Precheck 就被拒绝，不调用上传。
	bad := &fakeNode{res: map[string]any{"be.dir.config.list": proto.FeConfigListOut{Items: []proto.FeConfigItem{}}}}
	useNode(t, bad)
	err = checkDirUpload(context.Background(), c, DirUploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", Content: base64.StdEncoding.EncodeToString(z),
	})
	if err == nil || !strings.Contains(err.Error(), "不在该主机的后端目录配置清单里") {
		t.Fatalf("不在配置清单应拒绝: %v", err)
	}
}

func TestDirUploadRejectsBadBase64(t *testing.T) {
	n := &fakeNode{}
	useNode(t, n)
	if _, err := dirUpload(context.Background(), nil, DirUploadIn{
		MachineID: "host-a", Path: "/opt/web", Dir: "dist", Content: "不是 base64!!",
	}); err == nil || !strings.Contains(err.Error(), "base64") {
		t.Errorf("非法 base64 应报错: %v", err)
	}
}
