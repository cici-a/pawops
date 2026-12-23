package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"paw/internal/proto"
)

// diskUsageNode 模拟节点侧的 diskusage.* 任务：记录调用与载荷，返回预置结果。
type diskUsageNode struct {
	mu      sync.Mutex
	calls   []string
	payload map[string][]byte
	res     map[string]any
	errs    map[string]error
}

func (n *diskUsageNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, kind)
	if n.payload == nil {
		n.payload = map[string][]byte{}
	}
	n.payload[kind] = append([]byte(nil), payload...)
	if err, ok := n.errs[kind]; ok && err != nil {
		return nil, err
	}
	if v, ok := n.res[kind]; ok {
		return v, nil
	}
	return map[string]any{}, nil
}

func (n *diskUsageNode) callsSnapshot() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.calls...)
}

func (n *diskUsageNode) payloadOf(kind string) []byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]byte(nil), n.payload[kind]...)
}

func TestDiskUsageRequiresAuth(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	c.node = &diskUsageNode{}

	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=j1", nil, "", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("未认证查询应 401，实际 %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "", "", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("未认证启动应 401，实际 %d", w.Code)
	}
}

func TestDiskUsageStartAndStatus(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	node := &diskUsageNode{res: map[string]any{
		"diskusage.scan.start": proto.DiskUsageStartOut{
			JobID: "job-1", State: proto.DiskUsageStateRunning, StartedAt: "2026-12-22T00:00:00Z",
		},
		"diskusage.scan.status": proto.DiskUsageStatusOut{
			JobID: "job-1", State: proto.DiskUsageStateDone,
			Result: &proto.DiskUsageResult{
				Filesystems: []proto.DiskUsageFS{{Filesystem: "/dev/sda1", MountPoint: "/"}},
				TopDirs:     []proto.DiskUsageDir{{Rank: 1, Path: "/data", Size: 1024}},
			},
		},
	}}
	c.node = node

	w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("启动扫描应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var start proto.DiskUsageStartOut
	if err := json.Unmarshal(w.Body.Bytes(), &start); err != nil {
		t.Fatalf("启动响应不是合法 JSON: %v %s", err, w.Body.String())
	}
	if start.JobID != "job-1" || start.State != proto.DiskUsageStateRunning {
		t.Fatalf("启动响应不对: %+v", start)
	}
	if got := node.callsSnapshot(); len(got) != 1 || got[0] != "diskusage.scan.start" {
		t.Fatalf("只应调用 diskusage.scan.start，实际 %v", got)
	}
	var startIn proto.DiskUsageStartIn
	if err := json.Unmarshal(node.payloadOf("diskusage.scan.start"), &startIn); err != nil {
		t.Fatalf("启动载荷不是合法 JSON: %v", err)
	}
	if startIn.MountPoint != "/" {
		t.Errorf("启动载荷应带 mountPoint=/，实际 %+v", startIn)
	}

	rows, err := st.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatalf("ListAudit 失败: %v", err)
	}
	var started, ok bool
	for _, row := range rows {
		if row.Tool != "disk.usage.scan" || row.MachineID != "host-a" {
			continue
		}
		if row.ResultCode == "started" {
			started = true
		}
		if row.ResultCode == "ok" {
			ok = true
		}
		if !strings.Contains(row.ParamsSummary, "machine=host-a") || !strings.Contains(row.ParamsSummary, "mountPoint=/") {
			t.Errorf("审计摘要应包含 machine=host-a 与 mountPoint=/: %q", row.ParamsSummary)
		}
	}
	if !started || !ok {
		t.Fatalf("审计应包含 started 与 ok: %+v", rows)
	}

	w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=job-1", nil, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("查询状态应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var status proto.DiskUsageStatusOut
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("状态响应不是合法 JSON: %v %s", err, w.Body.String())
	}
	if status.JobID != "job-1" || status.State != proto.DiskUsageStateDone || status.Result == nil || len(status.Result.TopDirs) != 1 {
		t.Fatalf("状态响应不对: %+v", status)
	}
	if got := node.callsSnapshot(); len(got) != 2 || got[1] != "diskusage.scan.status" {
		t.Fatalf("第二次只应调用 diskusage.scan.status，实际 %v", got)
	}
	var in proto.DiskUsageStatusIn
	if err := json.Unmarshal(node.payloadOf("diskusage.scan.status"), &in); err != nil {
		t.Fatalf("状态载荷不是合法 JSON: %v", err)
	}
	if in.JobID != "job-1" {
		t.Errorf("状态载荷应带 jobId=job-1，实际 %+v", in)
	}

	rows, err = st.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatalf("ListAudit 失败: %v", err)
	}
	count := 0
	for _, row := range rows {
		if row.Tool == "disk.usage.scan" {
			count++
		}
	}
	if count != 2 {
		t.Errorf("GET 不应写审计，启动应写 started+ok 两条，实际 %d 条", count)
	}
}

func TestDiskUsageStartMountPointValidation(t *testing.T) {
	t.Run("bad requests", func(t *testing.T) {
		c, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		node := &diskUsageNode{}
		c.node = node

		for _, tc := range []struct {
			name string
			body map[string]any
			want string
		}{
			{"缺 mountPoint", map[string]any{}, "请选择挂载点"},
			{"空 mountPoint", map[string]any{"mountPoint": "   "}, "请选择挂载点"},
			{"相对路径", map[string]any{"mountPoint": "data"}, "挂载点必须是绝对路径且不能含 .."},
			{"含 ..", map[string]any{"mountPoint": "/data/../etc"}, "挂载点必须是绝对路径且不能含 .."},
		} {
			w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", tc.body, "boss", "secret", nil)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s 应 400，实际 %d: %s", tc.name, w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), tc.want) {
				t.Errorf("%s 提示不对: %s", tc.name, w.Body.String())
			}
		}

		_, ck := loginCookie(t, h, "boss", "secret")
		if ck == nil {
			t.Fatal("管理员登录失败")
		}
		req := httptest.NewRequest(http.MethodPost, "/console/api/machines/host-a/disk/usage", strings.NewReader("{not-json"))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(ck)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("非法 JSON 应 400，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "请求体不是合法 JSON") {
			t.Errorf("非法 JSON 提示不对: %s", w.Body.String())
		}

		if got := node.callsSnapshot(); len(got) != 0 {
			t.Errorf("校验失败不应调用节点，实际 %v", got)
		}
		rows, err := st.ListAudit(context.Background(), 20)
		if err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			if row.Tool == "disk.usage.scan" {
				t.Errorf("校验失败不应写审计: %+v", row)
			}
		}
	})

	t.Run("normalize trailing slash", func(t *testing.T) {
		c, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		node := &diskUsageNode{res: map[string]any{
			"diskusage.scan.start": proto.DiskUsageStartOut{JobID: "job-2", State: proto.DiskUsageStateRunning},
		}}
		c.node = node

		w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/data/"}, "boss", "secret", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("启动扫描应 200，实际 %d: %s", w.Code, w.Body.String())
		}
		var in proto.DiskUsageStartIn
		if err := json.Unmarshal(node.payloadOf("diskusage.scan.start"), &in); err != nil {
			t.Fatalf("启动载荷不是合法 JSON: %v", err)
		}
		if in.MountPoint != "/data" {
			t.Errorf("尾斜杠应规范化为 /data，实际 %q", in.MountPoint)
		}
		rows, err := st.ListAudit(context.Background(), 20)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range rows {
			if row.Tool == "disk.usage.scan" && strings.HasSuffix(row.ParamsSummary, "mountPoint=/data") {
				found = true
			}
		}
		if !found {
			t.Errorf("审计摘要应包含规范化后的 mountPoint=/data: %+v", rows)
		}
	})
}

func TestDiskUsageMachineNotFound(t *testing.T) {
	c, _, h := consoleRig(t)
	c.node = &diskUsageNode{}

	w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/missing/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("机器不存在启动应 404，实际 %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "机器不存在: missing") {
		t.Errorf("404 提示不对: %s", w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/missing/disk/usage?jobId=j1", nil, "boss", "secret", nil)
	if w.Code != http.StatusNotFound {
		t.Fatalf("机器不存在查询应 404，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestDiskUsageNoNode(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("未配置节点启动应 503，实际 %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "未配置节点通道") {
		t.Errorf("503 提示不对: %s", w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=j1", nil, "boss", "secret", nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("未配置节点查询应 503，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestDiskUsageFeatureOff(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	c.node = &diskUsageNode{}

	w := doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("auth/me 应 200，实际 %d", w.Code)
	}
	var me map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatalf("解析 auth/me 失败: %v", err)
	}
	if on, _ := me["diskUsage"].(bool); !on {
		t.Errorf("默认应启用 diskUsage: %s", w.Body.String())
	}

	c.SetFeatures(map[string]bool{"diskusage": false})

	w = doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("功能关闭时启动应 403，实际 %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "功能未启用") {
		t.Errorf("403 提示不对: %s", w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=j1", nil, "boss", "secret", nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("功能关闭时查询应 403，实际 %d: %s", w.Code, w.Body.String())
	}

	w = doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "boss", "secret", nil)
	me = nil
	if err := json.Unmarshal(w.Body.Bytes(), &me); err != nil {
		t.Fatalf("解析 auth/me 失败: %v", err)
	}
	if on, ok := me["diskUsage"].(bool); !ok || on {
		t.Errorf("关闭后 auth/me diskUsage 应为 false: %s", w.Body.String())
	}
}

func TestDiskUsageNodeErrors(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	t.Run("busy", func(t *testing.T) {
		c.node = &diskUsageNode{errs: map[string]error{
			"diskusage.scan.start": errors.New("节点执行失败: " + proto.DiskUsageBusyMsg),
		}}
		w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
		if w.Code != http.StatusConflict {
			t.Fatalf("任务进行中应 409，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "已有容量分析任务进行中，请等待当前扫描完成") {
			t.Errorf("409 提示不对: %s", w.Body.String())
		}
		rows, err := st.ListAudit(context.Background(), 20)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, row := range rows {
			if row.Tool == "disk.usage.scan" && row.ResultCode == "error" {
				found = true
			}
		}
		if !found {
			t.Errorf("busy 也应写 error 审计: %+v", rows)
		}
	})

	t.Run("pending start and status", func(t *testing.T) {
		c.node = &diskUsageNode{res: map[string]any{
			"diskusage.scan.start":  proto.Pending{TaskID: "t1", State: "pending"},
			"diskusage.scan.status": proto.Pending{TaskID: "t2", State: "pending"},
		}}
		w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("启动超时应 504，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "节点未在超时内响应（离线？）") {
			t.Errorf("504 提示不对: %s", w.Body.String())
		}
		w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=j1", nil, "boss", "secret", nil)
		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("查询超时应 504，实际 %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("node error", func(t *testing.T) {
		c.node = &diskUsageNode{errs: map[string]error{
			"diskusage.scan.start":  errors.New("节点执行失败: boom"),
			"diskusage.scan.status": errors.New("节点执行失败: boom"),
		}}
		w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("节点错误启动应 502，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "boom") {
			t.Errorf("502 应带节点错误信息: %s", w.Body.String())
		}
		w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=j1", nil, "boss", "secret", nil)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("节点错误查询应 502，实际 %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("bad result", func(t *testing.T) {
		c.node = &diskUsageNode{res: map[string]any{
			"diskusage.scan.start":  "not-an-object",
			"diskusage.scan.status": "not-an-object",
		}}
		w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "boss", "secret", nil)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("启动结果格式不对应 502，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "节点结果格式不对") {
			t.Errorf("502 提示不对: %s", w.Body.String())
		}
		w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=j1", nil, "boss", "secret", nil)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("查询结果格式不对应 502，实际 %d: %s", w.Code, w.Body.String())
		}
	})

	t.Run("missing jobId", func(t *testing.T) {
		node := &diskUsageNode{}
		c.node = node
		for _, path := range []string{
			"/console/api/machines/host-a/disk/usage",
			"/console/api/machines/host-a/disk/usage?jobId=%20%20",
		} {
			w := doJSONReq(t, h, http.MethodGet, path, nil, "boss", "secret", nil)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("缺 jobId 应 400，实际 %d: %s", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), "缺 jobId") {
				t.Errorf("400 提示不对: %s", w.Body.String())
			}
		}
		if got := node.callsSnapshot(); len(got) != 0 {
			t.Errorf("缺 jobId 不应调用节点，实际 %v", got)
		}
	})

	t.Run("method not allowed", func(t *testing.T) {
		w := doJSONReq(t, h, http.MethodPut, "/console/api/machines/host-a/disk/usage", map[string]any{}, "boss", "secret", nil)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("PUT 应 405，实际 %d: %s", w.Code, w.Body.String())
		}
	})
}

func TestDiskUsageReadOnlyRole(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()
	enrollTestMachine(t, st, "host-a")
	node := &diskUsageNode{res: map[string]any{
		"diskusage.scan.start": proto.DiskUsageStartOut{JobID: "job-1", State: proto.DiskUsageStateRunning},
		"diskusage.scan.status": proto.DiskUsageStatusOut{
			JobID: "job-1", State: proto.DiskUsageStateUnknown,
		},
	}}
	c.node = node

	if err := st.CreateRole(ctx, "role_q", "机队只读", "", true, []string{"machines.query"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, "viewer", "查看者", []string{"role_q"}, mustHash(t, "ViewerPass!2026x"), false); err != nil {
		t.Fatal(err)
	}
	lw, cookie := loginCookie(t, h, "viewer", "ViewerPass!2026x")
	if lw.Code != http.StatusOK || cookie == nil {
		t.Fatalf("只读账号登录失败: %d %s", lw.Code, lw.Body.String())
	}

	w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/disk/usage?jobId=job-1", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("machines.query 查询状态应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/disk/usage", map[string]any{"mountPoint": "/"}, "", "", cookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("machines.query 启动扫描应 403，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := node.callsSnapshot(); len(got) != 1 || got[0] != "diskusage.scan.status" {
		t.Errorf("只读账号只应触发状态查询，实际 %v", got)
	}
}
