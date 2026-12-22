package file

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"paw/internal/core/filexfer"
	"paw/internal/module"
	"paw/internal/module/modtest"
	"paw/internal/proto"
)

func TestContract(t *testing.T) { modtest.RunContract(t, Name) }

// fakeNode 按 kind 返回预置结果，并记录调用顺序与载荷。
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

// 工具清单与声明：5 个工具、非查询的两个恒需审批，每个子权限都有工具用。
func TestModuleShape(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("file 模块没有注册")
	}
	want := map[string]struct {
		readOnly bool
		approval module.Approval
	}{
		"file.settings.get": {true, module.ApprovalNone},
		"file.backups":      {true, module.ApprovalNone},
		"file.download":     {true, module.ApprovalNone},
		"file.upload":       {false, module.ApprovalAlways},
		"file.restore":      {false, module.ApprovalAlways},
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

func TestSettingsGet(t *testing.T) {
	useNode(t, &fakeNode{res: map[string]any{
		"file.settings.get": proto.FileSettingsOut{Keep: 5},
	}})
	got, err := settingsGet(context.Background(), nil, SettingsGetIn{MachineID: "host-a"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Keep != 5 || got.MachineID != "host-a" {
		t.Errorf("返回不对: %+v", got)
	}
}

func TestSettingsGetWithoutNode(t *testing.T) {
	useNode(t, nil)
	if _, err := settingsGet(context.Background(), nil, SettingsGetIn{MachineID: "host-a"}); err == nil {
		t.Fatal("没有节点通道时应当报错")
	}
}

func TestBackups(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"file.backups": proto.FileBackupsOut{Backups: []proto.FileBackup{
			{Name: "bak_app.conf_20261216", Path: "/up/bak_app.conf_20261216", Size: 10},
		}},
	}}
	useNode(t, n)
	got, err := backups(context.Background(), nil, BackupsIn{MachineID: "host-a", Path: "/up/app.conf"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Backups) != 1 || got.Backups[0].Name != "bak_app.conf_20261216" {
		t.Errorf("副本列表不对: %+v", got.Backups)
	}
	var in proto.FileBackupsIn
	if err := json.Unmarshal(n.payload["file.backups"], &in); err != nil || in.Path != "/up/app.conf" {
		t.Errorf("载荷不对: %+v err=%v", in, err)
	}
}

func TestDownload(t *testing.T) {
	data := []byte("hello-paw")
	n := &fakeNode{res: map[string]any{
		"file.stat": proto.FileStatOut{Size: int64(len(data)), SHA256: "b3e2b1a0"},
		"file.read": proto.FileReadOut{Data: base64.StdEncoding.EncodeToString(data), EOF: true},
	}}
	// stat 的 sha 故意写错，验证"文件变化"会被拒。
	useNode(t, n)
	if _, err := download(context.Background(), nil, DownloadIn{MachineID: "host-a", Path: "/rd/a.txt"}); err == nil ||
		!strings.Contains(err.Error(), "发生变化") {
		t.Fatalf("sha 不一致应当报错，实际 %v", err)
	}

	// 正确的 sha：返回 base64 内容与大小。
	sum := sha256Of(data)
	n.res["file.stat"] = proto.FileStatOut{Size: int64(len(data)), SHA256: sum}
	useNode(t, n)
	got, err := download(context.Background(), nil, DownloadIn{MachineID: "host-a", Path: "/rd/a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := base64.StdEncoding.DecodeString(got.Content)
	if err != nil || string(dec) != string(data) {
		t.Errorf("内容不对: %q err=%v", dec, err)
	}
	if got.Size != int64(len(data)) || got.SHA256 != sum || got.Encoding != "base64" {
		t.Errorf("元信息不对: %+v", got)
	}
}

// 超过内联上限的文件不读分片，直接报错并指向控制台「上传下载」页。
func TestDownloadTooLarge(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"file.stat": proto.FileStatOut{Size: MaxInline + 1, SHA256: "x"},
	}}
	useNode(t, n)
	_, err := download(context.Background(), nil, DownloadIn{MachineID: "host-a", Path: "/rd/big.bin"})
	if err == nil || !strings.Contains(err.Error(), "上传下载") {
		t.Fatalf("超限应当指向控制台「上传下载」页，实际 %v", err)
	}
	for _, c := range n.calls {
		if c == "file.read" {
			t.Fatal("超限不该读任何分片")
		}
	}
}

func TestUpload(t *testing.T) {
	data := []byte("hello upload")
	sum := sha256Of(data)
	n := &fakeNode{res: map[string]any{
		"file.settings.get": proto.FileSettingsOut{Keep: 3},
		"file.probe":        proto.FileProbeOut{Exists: false},
		"file.upload.open":  proto.FileUploadOpenIn{},
		"file.upload.chunk": proto.FileUploadChunkOut{Written: int64(len(data))},
		"file.upload.commit": proto.FileUploadCommitOut{
			Path: "/up/app.conf", Size: int64(len(data)), SHA256: sum, Replaced: true, Backup: "bak_app.conf_20261216",
			Backups: []proto.FileBackup{{Name: "bak_app.conf_20261216"}},
		},
	}}
	useNode(t, n)
	got, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/up/app.conf", Content: base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != "/up/app.conf" || got.Size != int64(len(data)) || got.SHA256 != sum || !got.Replaced || got.Backup == "" {
		t.Errorf("返回不对: %+v", got)
	}
	want := "file.settings.get,file.probe,file.upload.open,file.upload.chunk,file.upload.commit"
	if strings.Join(n.calls, ",") != want {
		t.Errorf("节点调用顺序不对: %v", n.calls)
	}
	var chunk proto.FileUploadChunkIn
	if err := json.Unmarshal(n.payload["file.upload.chunk"], &chunk); err != nil {
		t.Fatal(err)
	}
	dec, err := base64.StdEncoding.DecodeString(chunk.Data)
	if err != nil || string(dec) != string(data) {
		t.Errorf("分片内容不对: %q err=%v", dec, err)
	}
	var commit proto.FileUploadCommitIn
	if err := json.Unmarshal(n.payload["file.upload.commit"], &commit); err != nil {
		t.Fatal(err)
	}
	if commit.SHA256 != sum || commit.Keep != 3 {
		t.Errorf("commit 载荷不对: %+v", commit)
	}
}

// 幂等：目标已有相同内容，只读 keep 与 probe，不建会话不传分片。
func TestUploadIdempotentSkips(t *testing.T) {
	data := []byte("same")
	n := &fakeNode{res: map[string]any{
		"file.settings.get": proto.FileSettingsOut{Keep: 5},
		"file.probe":        proto.FileProbeOut{Exists: true, Size: int64(len(data)), SHA256: sha256Of(data)},
	}}
	useNode(t, n)
	got, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/up/app.conf", Content: base64.StdEncoding.EncodeToString(data),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Skipped || got.Message == "" {
		t.Errorf("应当 skipped 并带提示: %+v", got)
	}
	if strings.Join(n.calls, ",") != "file.settings.get,file.probe" {
		t.Errorf("幂等时不该建会话: %v", n.calls)
	}
}

func TestUploadRejectsBadInput(t *testing.T) {
	n := &fakeNode{}
	useNode(t, n)

	if _, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/up/a", Content: "不是 base64!!",
	}); err == nil || !strings.Contains(err.Error(), "base64") {
		t.Errorf("非法 base64 应当报错，实际 %v", err)
	}

	big := base64.StdEncoding.EncodeToString(make([]byte, MaxInline+1))
	if _, err := upload(context.Background(), nil, UploadIn{
		MachineID: "host-a", Path: "/up/a", Content: big,
	}); err == nil || !strings.Contains(err.Error(), "上传下载") {
		t.Errorf("超限应当指向控制台「上传下载」页，实际 %v", err)
	}
	if len(n.calls) != 0 {
		t.Errorf("入参不合法时不该调节点: %v", n.calls)
	}
}

func TestRestore(t *testing.T) {
	n := &fakeNode{res: map[string]any{
		"file.settings.get": proto.FileSettingsOut{Keep: 2},
		"file.restore": proto.FileRestoreOut{
			Path: "/up/app.conf", Backup: "bak_app.conf_20261216", Size: 10, SHA256: "abc",
			Backups: []proto.FileBackup{{Name: "bak_app.conf_20261216"}},
		},
	}}
	useNode(t, n)
	got, err := restore(context.Background(), nil, RestoreIn{
		MachineID: "host-a", Path: "/up/app.conf", Backup: "bak_app.conf_20261216",
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Backup != "bak_app.conf_20261216" || len(got.Backups) != 1 {
		t.Errorf("返回不对: %+v", got)
	}
	var in proto.FileRestoreIn
	if err := json.Unmarshal(n.payload["file.restore"], &in); err != nil {
		t.Fatal(err)
	}
	if in.Path != "/up/app.conf" || in.Backup != "bak_app.conf_20261216" || in.Keep != 2 {
		t.Errorf("restore 载荷不对: %+v", in)
	}

	// 副本名不能带目录。
	useNode(t, &fakeNode{})
	for _, bad := range []string{"../x", "a/b", `a\b`, "..", ""} {
		if _, err := restore(context.Background(), nil, RestoreIn{
			MachineID: "host-a", Path: "/up/app.conf", Backup: bad,
		}); err == nil {
			t.Errorf("backup=%q 应当被拒", bad)
		}
	}
}

// 白名单与能力预检：paths.read / writeRoots / 能力缺失各自被拒。
func TestPrecheck(t *testing.T) {
	call := &module.Call{
		Whitelist:    module.Whitelist{Read: []string{"/rd"}, Write: []string{"/up"}},
		Capabilities: []string{"file", "fs"},
	}

	if err := readPath(context.Background(), call, DownloadIn{MachineID: "h", Path: "/rd/a.txt"}); err != nil {
		t.Errorf("paths.read 内应当放行: %v", err)
	}
	assertDeny(t, readPath(context.Background(), call, DownloadIn{MachineID: "h", Path: "/up/a.txt"}), module.DenyWhitelist)
	if err := readPath(context.Background(), call, DownloadIn{MachineID: "h", Path: "relative"}); err == nil {
		t.Error("相对路径应当被拒")
	}

	if err := writePath(context.Background(), call, UploadIn{MachineID: "h", Path: "/up/a.conf"}); err != nil {
		t.Errorf("writeRoots 内应当放行: %v", err)
	}
	assertDeny(t, writePath(context.Background(), call, UploadIn{MachineID: "h", Path: "/rd/a.conf"}), module.DenyWhitelist)
	assertDeny(t, writePath(context.Background(), call, RestoreIn{MachineID: "h", Path: "/rd/a.conf"}), module.DenyWhitelist)
	if err := writePath(context.Background(), call, BackupsIn{MachineID: "h", Path: "/up/app.conf"}); err != nil {
		t.Errorf("历史副本按 writeRoots 判，/up 内应当放行: %v", err)
	}
	assertDeny(t, writePath(context.Background(), call, BackupsIn{MachineID: "h", Path: "/etc/passwd"}), module.DenyWhitelist)

	if err := checkCapability(context.Background(), call, nil); err != nil {
		t.Errorf("有 file 能力应当放行: %v", err)
	}
	noCap := &module.Call{Capabilities: []string{"fs"}}
	assertDeny(t, checkCapability(context.Background(), noCap, nil), module.DenyCapability)
}

func assertDeny(t *testing.T, err error, want module.DenyLayer) {
	t.Helper()
	if err == nil {
		t.Fatalf("应当被拒（%s），实际放行", want)
	}
	d, ok := module.As(err)
	if !ok {
		t.Fatalf("应当返回 *DenyError，实际 %T: %v", err, err)
	}
	if d.Layer != want {
		t.Fatalf("拒绝层应当是 %s，实际 %s: %v", want, d.Layer, err)
	}
}

func sha256Of(b []byte) string { return filexfer.SHA256Hex(b) }
