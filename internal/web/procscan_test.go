package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"paw/internal/proto"
)

// procScanNode 模拟节点侧的 procscan.snapshot：记录调用与载荷，返回预置结果。
type procScanNode struct {
	calls   []string
	payload map[string][]byte
	res     map[string]any
	errs    map[string]error
}

func (n *procScanNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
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

func TestProcScanRequiresAuth(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("未登录查询进程应 401，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestProcScanFeatureOffAndMe(t *testing.T) {
	c, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	node := &procScanNode{}
	c.node = node

	w, cookie := loginCookie(t, h, "boss", "secret")
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("管理员登录失败: %d %s", w.Code, w.Body.String())
	}

	me := func() map[string]any {
		t.Helper()
		resp := doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "", "", cookie)
		if resp.Code != http.StatusOK {
			t.Fatalf("auth/me 应 200，实际 %d: %s", resp.Code, resp.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatalf("解析 auth/me 失败: %v", err)
		}
		return out
	}
	if on, ok := me()["procScan"].(bool); !ok || !on {
		t.Errorf("默认应启用 procScan: %v", me())
	}

	c.SetFeatures(map[string]bool{"procscan": false})
	w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("功能关闭时查询应 403，实际 %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "功能未启用") {
		t.Errorf("403 提示不对: %s", w.Body.String())
	}
	if len(node.calls) != 0 {
		t.Errorf("功能关闭时不应调用节点，实际 %v", node.calls)
	}
	if on, ok := me()["procScan"].(bool); !ok || on {
		t.Errorf("关闭后 auth/me procScan 应为 false: %v", me())
	}
}

func TestProcScanReadOnlyRole(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()
	enrollTestMachine(t, st, "host-a")
	node := &procScanNode{res: map[string]any{"procscan.snapshot": proto.ProcScanSnapshot{}}}
	c.node = node

	if err := st.CreateRole(ctx, "role_q", "机队只读", "", true, []string{"machines.query"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRole(ctx, "role_none", "数据库只读", "", true, []string{"db.query"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, "viewer", "查看者", []string{"role_q"}, mustHash(t, "ViewerPass!2026x"), false); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, "noquery", "无机队权限", []string{"role_none"}, mustHash(t, "NoQueryPass!2026"), false); err != nil {
		t.Fatal(err)
	}

	lw, cookie := loginCookie(t, h, "viewer", "ViewerPass!2026x")
	if lw.Code != http.StatusOK || cookie == nil {
		t.Fatalf("只读账号登录失败: %d %s", lw.Code, lw.Body.String())
	}
	w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("machines.query 查询进程应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if len(node.calls) != 1 || node.calls[0] != "procscan.snapshot" {
		t.Errorf("只读账号应触发一次 procscan.snapshot，实际 %v", node.calls)
	}

	lw2, cookie2 := loginCookie(t, h, "noquery", "NoQueryPass!2026")
	if lw2.Code != http.StatusOK || cookie2 == nil {
		t.Fatalf("无权限账号登录失败: %d %s", lw2.Code, lw2.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie2)
	if w.Code != http.StatusForbidden {
		t.Fatalf("没有 machines.query 应 403，实际 %d: %s", w.Code, w.Body.String())
	}
	if len(node.calls) != 1 {
		t.Errorf("无权限请求不应调用节点，实际 %v", node.calls)
	}
}

func TestProcScanMachineNotFoundAndNoNode(t *testing.T) {
	t.Run("machine not found", func(t *testing.T) {
		c, _, h := consoleRig(t)
		c.node = &procScanNode{}
		_, cookie := loginCookie(t, h, "boss", "secret")
		if cookie == nil {
			t.Fatal("管理员登录失败")
		}
		w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/missing/processes", nil, "", "", cookie)
		if w.Code != http.StatusNotFound {
			t.Fatalf("机器不存在应 404，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "机器不存在: missing") {
			t.Errorf("404 提示不对: %s", w.Body.String())
		}
	})

	t.Run("no node", func(t *testing.T) {
		_, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		_, cookie := loginCookie(t, h, "boss", "secret")
		if cookie == nil {
			t.Fatal("管理员登录失败")
		}
		w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("未配置节点应 503，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "未配置节点通道") {
			t.Errorf("503 提示不对: %s", w.Body.String())
		}
	})
}

func TestProcScanSuccessPassthrough(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()
	enrollTestMachine(t, st, "host-a")
	snap := proto.ProcScanSnapshot{
		SampledAt:      "2026-12-23T00:00:00Z",
		SampleMs:       1000,
		TotalProcesses: 42,
		MemTotalBytes:  1024,
		TopCPU:         []proto.ProcEntry{{PID: 10, Name: "java", User: "root", CPUPct: 12.5}},
		TopMem:         []proto.ProcEntry{{PID: 20, Name: "mysql", User: "mysql", MemPct: 30}},
		TopCPUDetail: &proto.ProcDetail{
			PID: 10, Name: "java", Cmdline: "java -jar app.jar",
			Unavailable: []string{"exe"},
			Warnings:    []string{"无权限读取 /proc/10/exe"},
		},
		Warnings: []string{"部分进程不可读"},
		Skipped:  3,
	}
	node := &procScanNode{res: map[string]any{"procscan.snapshot": snap}}
	c.node = node
	_, cookie := loginCookie(t, h, "boss", "secret")
	if cookie == nil {
		t.Fatal("管理员登录失败")
	}

	w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("查询进程应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if len(node.calls) != 1 || node.calls[0] != "procscan.snapshot" {
		t.Fatalf("应只调用 procscan.snapshot，实际 %v", node.calls)
	}
	if got := string(node.payload["procscan.snapshot"]); got != "{}" {
		t.Errorf("节点载荷应为 {}，实际 %q", got)
	}

	var out proto.ProcScanSnapshot
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是合法 ProcScanSnapshot: %v %s", err, w.Body.String())
	}
	if out.SampledAt != snap.SampledAt || out.SampleMs != 1000 || out.TotalProcesses != 42 || out.MemTotalBytes != 1024 {
		t.Errorf("基础字段透传不对: %+v", out)
	}
	if len(out.TopCPU) != 1 || out.TopCPU[0].PID != 10 || out.TopCPU[0].Name != "java" || out.TopCPU[0].CPUPct != 12.5 {
		t.Errorf("topCpu 透传不对: %+v", out.TopCPU)
	}
	if len(out.TopMem) != 1 || out.TopMem[0].PID != 20 || out.TopMem[0].MemPct != 30 {
		t.Errorf("topMem 透传不对: %+v", out.TopMem)
	}
	if out.TopCPUDetail == nil || out.TopCPUDetail.PID != 10 ||
		len(out.TopCPUDetail.Unavailable) != 1 || out.TopCPUDetail.Unavailable[0] != "exe" ||
		len(out.TopCPUDetail.Warnings) != 1 {
		t.Errorf("topCpuDetail 透传不对: %+v", out.TopCPUDetail)
	}
	if len(out.Warnings) != 1 || out.Warnings[0] != "部分进程不可读" || out.Skipped != 3 {
		t.Errorf("warnings/skipped 透传不对: %+v", out)
	}
	for _, key := range []string{`"topCpu"`, `"topMem"`, `"topCpuDetail"`, `"warnings"`, `"unavailable"`} {
		if !strings.Contains(w.Body.String(), key) {
			t.Errorf("响应 JSON 缺少字段 %s: %s", key, w.Body.String())
		}
	}

	// 只读接口不写审计。
	rows, err := st.ListAudit(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Errorf("进程解析不应写审计，实际 %+v", rows)
	}
}

func TestProcScanNodeErrors(t *testing.T) {
	t.Run("pending", func(t *testing.T) {
		c, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		c.node = &procScanNode{res: map[string]any{
			"procscan.snapshot": proto.Pending{TaskID: "t1", State: "pending"},
		}}
		_, cookie := loginCookie(t, h, "boss", "secret")
		if cookie == nil {
			t.Fatal("管理员登录失败")
		}
		w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
		if w.Code != http.StatusGatewayTimeout {
			t.Fatalf("节点 Pending 应 504，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "节点未在超时内响应（离线？）") {
			t.Errorf("504 提示不对: %s", w.Body.String())
		}
	})

	t.Run("node error", func(t *testing.T) {
		c, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		c.node = &procScanNode{errs: map[string]error{
			"procscan.snapshot": errors.New("节点执行失败: boom"),
		}}
		_, cookie := loginCookie(t, h, "boss", "secret")
		if cookie == nil {
			t.Fatal("管理员登录失败")
		}
		w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("节点错误应 502，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "boom") {
			t.Errorf("502 应带节点错误信息: %s", w.Body.String())
		}
	})

	t.Run("bad result", func(t *testing.T) {
		c, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		c.node = &procScanNode{res: map[string]any{
			"procscan.snapshot": "not-an-object",
		}}
		_, cookie := loginCookie(t, h, "boss", "secret")
		if cookie == nil {
			t.Fatal("管理员登录失败")
		}
		w := doJSONReq(t, h, http.MethodGet, "/console/api/machines/host-a/processes", nil, "", "", cookie)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("结果格式不对应 502，实际 %d: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "节点结果格式不对") {
			t.Errorf("502 提示不对: %s", w.Body.String())
		}
	})

	t.Run("method not allowed", func(t *testing.T) {
		c, st, h := consoleRig(t)
		enrollTestMachine(t, st, "host-a")
		c.node = &procScanNode{}
		_, cookie := loginCookie(t, h, "boss", "secret")
		if cookie == nil {
			t.Fatal("管理员登录失败")
		}
		w := doJSONReq(t, h, http.MethodPost, "/console/api/machines/host-a/processes", nil, "", "", cookie)
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST 应 405，实际 %d: %s", w.Code, w.Body.String())
		}
	})
}
