package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"paw/internal/core/store"
	"paw/internal/proto"
)

// fileNode 模拟节点侧 file.* 操作：按 kind 返回预置结果并记录收到的载荷。
type fileNode struct {
	calls   []string
	payload map[string]json.RawMessage
	res     map[string]any
	errs    map[string]error
}

func (f *fileNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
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

func enrollTestMachine(t *testing.T, st *store.Store, id string) {
	t.Helper()
	if err := st.EnrollMachine(context.Background(), store.MachineRow{
		ID: id, IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
}

func doConsoleUpload(t *testing.T, h http.Handler, path string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	_, cookie := cachedLoginCookie(t, h, "boss", "secret")
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/octet-stream")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// settingsNode 是带"保留数量 5"的节点桩，绝大多数用例都要它。
func settingsNode(extra map[string]any) *fileNode {
	res := map[string]any{
		"file.settings.get": proto.FileSettingsOut{Keep: 5},
	}
	for k, v := range extra {
		res[k] = v
	}
	return &fileNode{res: res}
}

func TestConsoleFileUploadNew(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	data := []byte("hello upload")
	node := settingsNode(map[string]any{
		"file.probe":        proto.FileProbeOut{Exists: false},
		"file.upload.open":  proto.FileUploadOpenIn{},
		"file.upload.chunk": proto.FileUploadChunkOut{Written: int64(len(data))},
		"file.upload.commit": proto.FileUploadCommitOut{
			Path: "/up/app.conf", Size: int64(len(data)), SHA256: sha256Hex("hello upload"),
		},
	})
	c.node = node

	w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=host-a&path=/up/app.conf", data)
	if w.Code != http.StatusOK {
		t.Fatalf("上传应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var out proto.FileUploadCommitOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Skipped || out.SHA256 != sha256Hex("hello upload") {
		t.Errorf("返回不对: %+v", out)
	}

	// 调用顺序：读主机 keep → probe → open → chunk → commit。
	want := []string{"file.settings.get", "file.probe", "file.upload.open", "file.upload.chunk", "file.upload.commit"}
	if strings.Join(node.calls, ",") != strings.Join(want, ",") {
		t.Errorf("节点调用顺序不对: %v", node.calls)
	}

	// chunk 载荷里带的是原文的 base64。
	var chunk proto.FileUploadChunkIn
	if err := json.Unmarshal(node.payload["file.upload.chunk"], &chunk); err != nil {
		t.Fatal(err)
	}
	got, err := base64.StdEncoding.DecodeString(chunk.Data)
	if err != nil || string(got) != string(data) {
		t.Errorf("分片内容不对: %q err=%v", got, err)
	}

	// commit 载荷带 sha256 与主机配置的保留数量（5）。
	var commit proto.FileUploadCommitIn
	if err := json.Unmarshal(node.payload["file.upload.commit"], &commit); err != nil {
		t.Fatal(err)
	}
	if commit.SHA256 != sha256Hex("hello upload") || commit.Keep != 5 {
		t.Errorf("commit 载荷不对: %+v", commit)
	}
}

// 保留数量来自主机 agent.json：节点回 3 时 commit 载荷里的 keep 就是 3。
func TestConsoleFileUploadUsesHostKeep(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	node := settingsNode(map[string]any{
		"file.settings.get":  proto.FileSettingsOut{Keep: 3},
		"file.probe":         proto.FileProbeOut{Exists: false},
		"file.upload.commit": proto.FileUploadCommitOut{Path: "/up/app.conf", Size: 1, SHA256: sha256Hex("x")},
	})
	c.node = node

	w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=host-a&path=/up/app.conf", []byte("x"))
	if w.Code != http.StatusOK {
		t.Fatalf("上传应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var commit proto.FileUploadCommitIn
	if err := json.Unmarshal(node.payload["file.upload.commit"], &commit); err != nil {
		t.Fatal(err)
	}
	if commit.Keep != 3 {
		t.Errorf("commit 的 keep 应为主机配置的 3，实际 %d", commit.Keep)
	}
}

// 幂等：节点上已有相同内容，直接返回提示，不建会话、不传分片。
func TestConsoleFileUploadIdempotentSkips(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	data := []byte("same content")
	node := settingsNode(map[string]any{
		"file.probe": proto.FileProbeOut{Exists: true, Size: int64(len(data)), SHA256: sha256Hex("same content")},
	})
	c.node = node

	w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=host-a&path=/up/app.conf", data)
	if w.Code != http.StatusOK {
		t.Fatalf("幂等跳过应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var out proto.FileUploadCommitOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Skipped || out.Message == "" {
		t.Errorf("应当带 skipped 与提示信息: %+v", out)
	}
	want := []string{"file.settings.get", "file.probe"}
	if strings.Join(node.calls, ",") != strings.Join(want, ",") {
		t.Errorf("幂等跳过时不该再调用其它节点操作: %v", node.calls)
	}
}

// 覆盖：返回里带新建的当天副本名与副本列表。
func TestConsoleFileUploadOverwriteReturnsBackup(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	node := settingsNode(map[string]any{
		"file.probe": proto.FileProbeOut{Exists: true, Size: 3, SHA256: sha256Hex("old")},
		"file.upload.commit": proto.FileUploadCommitOut{
			Path: "/up/app.conf", Size: 3, SHA256: sha256Hex("new"), Replaced: true,
			Backup:  "bak_app.conf_20261216",
			Backups: []proto.FileBackup{{Name: "bak_app.conf_20261216", Size: 3}},
		},
	})
	c.node = node

	w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=host-a&path=/up/app.conf", []byte("new"))
	if w.Code != http.StatusOK {
		t.Fatalf("应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var out proto.FileUploadCommitOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Backup != "bak_app.conf_20261216" || len(out.Backups) != 1 {
		t.Errorf("应带回当天副本名与副本列表: %+v", out)
	}
}

// 分片中途失败：要发 abort，目标不受影响。
func TestConsoleFileUploadAbortsOnChunkError(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	node := settingsNode(map[string]any{
		"file.probe": proto.FileProbeOut{Exists: false},
	})
	node.errs = map[string]error{"file.upload.chunk": errTest("节点写临时文件失败")}
	c.node = node

	w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=host-a&path=/up/app.conf", []byte("data"))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("分片失败应当 502，实际 %d: %s", w.Code, w.Body.String())
	}
	if len(node.calls) == 0 || node.calls[len(node.calls)-1] != "file.upload.abort" {
		t.Errorf("失败后应当发 file.upload.abort，实际 %v", node.calls)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }

func TestConsoleFileUploadBadPath(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	c.node = settingsNode(nil)

	for _, p := range []string{"/up/../etc/passwd", "relative.conf", "/up/"} {
		w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=host-a&path="+p, []byte("x"))
		if w.Code != http.StatusBadRequest {
			t.Errorf("路径 %q 应当 400，实际 %d", p, w.Code)
		}
	}
	w := doConsoleUpload(t, h, "/console/api/files/upload?machineId=ghost&path=/up/a.conf", []byte("x"))
	if w.Code != http.StatusNotFound {
		t.Errorf("不存在的机器应当 404，实际 %d", w.Code)
	}
}

func TestConsoleFileDownload(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	data := []byte("download me")
	node := &fileNode{
		res: map[string]any{
			"file.stat": proto.FileStatOut{Size: int64(len(data)), SHA256: sha256Hex("download me")},
			"file.read": proto.FileReadOut{Data: base64.StdEncoding.EncodeToString(data), EOF: true},
		},
	}
	c.node = node

	w := doConsole(t, h, http.MethodGet, "/console/api/files/download?machineId=host-a&path=/rd/app.conf", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("下载应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if w.Body.String() != string(data) {
		t.Errorf("下载内容不对: %q", w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, `filename="app.conf"`) {
		t.Errorf("Content-Disposition 应带文件名: %q", cd)
	}
	if node.calls[0] != "file.stat" || node.calls[1] != "file.read" {
		t.Errorf("节点调用顺序不对: %v", node.calls)
	}
}

// 读回来的内容与 stat 的 sha256 不一致（文件在读取期间被改）：报错而不是发半截。
func TestConsoleFileDownloadDetectsChange(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	node := &fileNode{
		res: map[string]any{
			"file.stat": proto.FileStatOut{Size: 4, SHA256: sha256Hex("orig")},
			"file.read": proto.FileReadOut{Data: base64.StdEncoding.EncodeToString([]byte("diff")), EOF: true},
		},
	}
	c.node = node

	w := doConsole(t, h, http.MethodGet, "/console/api/files/download?machineId=host-a&path=/rd/app.conf", "boss", "secret")
	if w.Code != http.StatusBadGateway {
		t.Errorf("内容变化应当 502，实际 %d", w.Code)
	}
	if w.Header().Get("Content-Disposition") != "" {
		t.Error("失败时不该发下载头")
	}
}

func TestConsoleFileBackupsAndRestore(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	node := settingsNode(map[string]any{
		"file.backups": proto.FileBackupsOut{Backups: []proto.FileBackup{
			{Name: "bak_app.conf_20261216", Size: 3}, {Name: "bak_app.conf_20261215", Size: 2},
		}},
		"file.restore": proto.FileRestoreOut{
			Path: "/up/app.conf", Backup: "bak_app.conf_20261215", Size: 2,
			SHA256: sha256Hex("old"), BackupCreated: "bak_app.conf_20261216",
			Backups: []proto.FileBackup{{Name: "bak_app.conf_20261216"}},
		},
	})
	c.node = node

	w := doConsole(t, h, http.MethodGet, "/console/api/files/backups?machineId=host-a&path=/up/app.conf", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("列副本应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var bs proto.FileBackupsOut
	if err := json.Unmarshal(w.Body.Bytes(), &bs); err != nil {
		t.Fatal(err)
	}
	if len(bs.Backups) != 2 || bs.Backups[0].Name != "bak_app.conf_20261216" {
		t.Errorf("副本列表不对: %+v", bs.Backups)
	}

	w = doConsoleBody(t, h, http.MethodPost, "/console/api/files/restore", "boss", "secret",
		`{"machineId":"host-a","path":"/up/app.conf","backup":"bak_app.conf_20261215"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("回退应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rs proto.FileRestoreOut
	if err := json.Unmarshal(w.Body.Bytes(), &rs); err != nil {
		t.Fatal(err)
	}
	if rs.Backup != "bak_app.conf_20261215" {
		t.Errorf("回退结果不对: %+v", rs)
	}

	// 回退载荷带上了主机配置的保留数量。
	var rin proto.FileRestoreIn
	if err := json.Unmarshal(node.payload["file.restore"], &rin); err != nil {
		t.Fatal(err)
	}
	if rin.Path != "/up/app.conf" || rin.Backup != "bak_app.conf_20261215" || rin.Keep != 5 {
		t.Errorf("回退载荷不对: %+v", rin)
	}

	// 缺 backup 字段 → 400。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/files/restore", "boss", "secret",
		`{"machineId":"host-a","path":"/up/app.conf"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("缺 backup 应当 400，实际 %d", w.Code)
	}
}

// 保留数量从主机读：GET 走 file.settings.get；PUT 明确只读，不假装成功。
func TestConsoleFileSettingsFromHost(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	node := settingsNode(map[string]any{"file.settings.get": proto.FileSettingsOut{Keep: 7}})
	c.node = node

	w := doConsole(t, h, http.MethodGet, "/console/api/files/settings?machineId=host-a", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("读设置应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var s fileSettings
	if err := json.Unmarshal(w.Body.Bytes(), &s); err != nil || s.Keep != 7 {
		t.Errorf("应返回主机上的 7 份: %+v err=%v", s, err)
	}
	if len(node.calls) != 1 || node.calls[0] != "file.settings.get" {
		t.Errorf("应只调用 file.settings.get，实际 %v", node.calls)
	}

	// 缺 machineId → 400。
	w = doConsole(t, h, http.MethodGet, "/console/api/files/settings", "boss", "secret")
	if w.Code != http.StatusBadRequest {
		t.Errorf("缺 machineId 应当 400，实际 %d", w.Code)
	}

	// PUT 只读：405，不落任何东西。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/files/settings", "boss", "secret", `{"keep":3}`)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("改设置应当 405（只读），实际 %d: %s", w.Code, w.Body.String())
	}
	if len(node.calls) != 1 {
		t.Errorf("PUT 不该调用节点，实际 %v", node.calls)
	}
}

// 上传记录接口已删除：不再有 /api/files/uploads。
func TestConsoleFileUploadsEndpointGone(t *testing.T) {
	_, _, h := consoleRig(t)
	w := doConsole(t, h, http.MethodGet, "/console/api/files/uploads", "boss", "secret")
	if w.Code != http.StatusNotFound {
		t.Errorf("上传记录接口应当已删除（404），实际 %d", w.Code)
	}
}

// 新接口同样要求管理端 Basic Auth。
func TestConsoleFileEndpointsRequireAuth(t *testing.T) {
	_, _, h := consoleRig(t)
	paths := []string{
		"/console/api/files/settings?machineId=host-a",
		"/console/api/files/backups?machineId=host-a&path=/up/a.conf",
		"/console/api/files/upload?machineId=host-a&path=/up/a.conf",
		"/console/api/files/download?machineId=host-a&path=/rd/a.conf",
	}
	for _, p := range paths {
		method := http.MethodGet
		if strings.Contains(p, "/upload?") {
			method = http.MethodPost
		}
		w := doConsole(t, h, method, p, "", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s 未认证应当 401，实际 %d", p, w.Code)
		}
	}
}
