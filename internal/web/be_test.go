package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"paw/internal/proto"
)

func TestConsoleBeRequiresAuth(t *testing.T) {
	_, _, h := consoleRig(t)
	paths := []string{
		"/console/api/be/dir/state?machineId=m&path=/data/web&dir=dist",
		"/console/api/be/dir/config?machineId=m",
		"/console/api/be/dir/settings?machineId=m",
		"/console/api/be/file/state?machineId=m&path=/data/app&fileName=app.jar",
		"/console/api/be/file/config?machineId=m",
		"/console/api/be/file/settings?machineId=m",
	}
	for _, p := range paths {
		w := doConsole(t, h, http.MethodGet, p, "", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s 未认证应 401，实际 %d", p, w.Code)
		}
	}
}

func TestConsoleBeFileUploadImportantAudit(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	node := &fileNode{
		res: map[string]any{
			"be.file.upload.open":  proto.BeFileUploadOpenOut{},
			"be.file.upload.chunk": proto.BeFileUploadChunkOut{Written: 2},
			"be.file.upload.abort": proto.BeFileUploadAbortOut{},
		},
		errs: map[string]error{
			"be.file.deploy": &testError{msg: "【重要告警】启动进程失败；回滚后二次启动仍失败"},
		},
	}
	c.node = node
	path := "/console/api/be/file/upload?machineId=host-a&path=/data/app&fileName=app.jar&stopScript=stop.sh&startScript=start.sh&mark=app"
	w := doConsoleUpload(t, h, path, []byte("v2"))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("重要告警应返回 502，实际 %d: %s", w.Code, w.Body.String())
	}
	rows, err := st.RecentAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	foundStarted, foundImportant := false, false
	for _, r := range rows {
		if r.Tool == "be.file.upload" && r.ResultCode == "started" {
			foundStarted = true
		}
		if r.Tool == "be.file.upload" && r.ResultCode == "important" {
			foundImportant = true
		}
	}
	if !foundStarted || !foundImportant {
		t.Fatalf("应写 started 与 important 审计: %+v", rows)
	}
	if len(node.calls) == 0 || !strings.Contains(node.calls[0], "be.file.upload.open") {
		t.Errorf("应调用节点上传打开: %v", node.calls)
	}
}

type testError struct{ msg string }

func (e *testError) Error() string { return e.msg }

func TestConsoleBeDirConfigAudit(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	node := &fileNode{res: map[string]any{
		"be.dir.config.put": proto.FeConfigPutOut{Item: proto.FeConfigItem{ID: "cfg_1", Path: "/data/web", Dir: "dist"}},
	}}
	c.node = node
	body := `{"machineId":"host-a","mark":"site","path":"/data/web","dir":"dist","note":"x"}`
	w := doConsoleBody(t, h, http.MethodPost, "/console/api/be/dir/config", "boss", "secret", body)
	if w.Code != http.StatusOK {
		t.Fatalf("保存配置应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	rows, _ := st.RecentAudit(context.Background(), 20)
	found := false
	for _, r := range rows {
		if r.Tool == "be.dir.config.put" && r.ResultCode == "ok" && r.MachineID == "host-a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("应写配置保存审计: %+v", rows)
	}
}
