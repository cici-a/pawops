package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"

	"paw/internal/core/processctl"
	"paw/internal/core/store"
	"paw/internal/proto"
)

type processNode struct {
	mu           sync.Mutex
	calls        []string
	payloadByKey map[string]json.RawMessage
	listByHost   map[string]proto.ProcessConfigListOut
	runRes       map[string]proto.ProcessRunOut
	errByKey     map[string]error
}

func (n *processNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, machineID+":"+kind)
	if n.payloadByKey == nil {
		n.payloadByKey = map[string]json.RawMessage{}
	}
	key := machineID + "|" + kind
	n.payloadByKey[key] = append(json.RawMessage(nil), payload...)
	if err := n.errByKey[key]; err != nil {
		return nil, err
	}
	switch kind {
	case "process.config.list":
		if out, ok := n.listByHost[machineID]; ok {
			return out, nil
		}
		return proto.ProcessConfigListOut{Items: []proto.ProcessConfig{}}, nil
	case "process.start", "process.stop":
		if out, ok := n.runRes[key]; ok {
			return out, nil
		}
		return proto.ProcessRunOut{Action: kind[len("process."):], Output: "ok"}, nil
	}
	return map[string]any{}, nil
}

func (n *processNode) payload(machineID, kind string) proto.ProcessRunIn {
	n.mu.Lock()
	defer n.mu.Unlock()
	var in proto.ProcessRunIn
	_ = json.Unmarshal(n.payloadByKey[machineID+"|"+kind], &in)
	return in
}

func enrollProcessHost(t *testing.T, st *store.Store, id, ip string, seen time.Time, caps []string) {
	t.Helper()
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: id, IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TouchMachine(ctx, id, "1.0", caps, 0, ip, seen); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleProcessMarkValidationAndBatchPermissions(t *testing.T) {
	c, st, h := consoleRig(t)
	node := &processNode{}
	c.node = node
	enrollProcessHost(t, st, "host-a", "10.0.0.5", time.Now(), []string{"process"})

	// 配置新增必须带标识。
	w := doJSONReq(t, h, http.MethodPost, "/console/api/process/config", map[string]any{
		"machineId": "host-a", "path": "/opt/app", "startScript": "start.sh", "stopScript": "stop.sh",
	}, "boss", "secret", nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("缺标识应 400，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/config", map[string]any{
		"machineId": "host-a", "mark": "订单服务", "path": "/opt/app", "startScript": "start.sh", "stopScript": "stop.sh",
	}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("带标识应 200，实际 %d: %s", w.Code, w.Body.String())
	}

	// 直接执行不带 id 时必须带标识；带 id（旧配置行）允许空标识。
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/start", map[string]any{
		"machineId": "host-a", "path": "/opt/app", "startScript": "start.sh", "stopScript": "stop.sh",
	}, "boss", "secret", nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("直接执行缺标识应 400，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/start", map[string]any{
		"machineId": "host-a", "id": "pcfg_old", "path": "/opt/app", "startScript": "start.sh", "stopScript": "stop.sh",
	}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("旧配置行空标识应允许，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/start", map[string]any{
		"machineId": "host-a", "mark": "订单服务", "path": "/opt/app", "startScript": "start.sh", "stopScript": "stop.sh",
	}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("直接执行带标识应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := node.payload("host-a", "process.start"); got.Mark != "订单服务" {
		t.Fatalf("节点应收到标识: %+v", got)
	}

	// 仅 processes.query 的账号：汇总可查，批量启停 403。
	if err := st.CreateRole(context.Background(), "role_q", "进程只读", "", true, []string{"processes.query"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(context.Background(), "viewer", "查看者", []string{"role_q"}, mustHash(t, "ViewerPass!2026x"), false); err != nil {
		t.Fatal(err)
	}
	lw, cookie := loginCookie(t, h, "viewer", "ViewerPass!2026x")
	if lw.Code != http.StatusOK || cookie == nil {
		t.Fatalf("只读账号登录失败: %d %s", lw.Code, lw.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/process/batch/configs", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("query 权限查汇总应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/batch/start",
		map[string]any{"items": []map[string]any{{"machineId": "host-a", "id": "c1"}}}, "", "", cookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("query 权限批量启动应 403，实际 %d: %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/start", map[string]any{
		"machineId": "host-a", "mark": "订单服务", "path": "/opt/app", "startScript": "start.sh", "stopScript": "stop.sh",
	}, "", "", cookie)
	if w.Code != http.StatusForbidden {
		t.Fatalf("query 权限直接启动应 403，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestConsoleProcessBatchSummaryAndRunAudit(t *testing.T) {
	c, st, h := consoleRig(t)
	c1 := proto.ProcessConfig{ID: "c1", Mark: "订单服务", Path: "/opt/order", StartScript: "start.sh", StopScript: "stop.sh", Note: "订单"}
	c2 := proto.ProcessConfig{ID: "c2", Mark: "支付服务", Path: "/opt/pay", StartScript: "start.sh", StopScript: "stop.sh"}
	node := &processNode{
		listByHost: map[string]proto.ProcessConfigListOut{
			"host-a": {Items: []proto.ProcessConfig{c1, c2}},
		},
		runRes: map[string]proto.ProcessRunOut{
			"host-a|process.start": {Action: "start", Output: "started\n", Config: c1},
		},
	}
	c.node = node
	enrollProcessHost(t, st, "host-a", "10.0.0.5", time.Now(), []string{"process"})
	enrollProcessHost(t, st, "host-off", "10.0.0.6", time.Now().Add(-10*time.Minute), []string{"process"})

	// 组合模糊查询 + 离线主机提示。
	w := doJSONReq(t, h, http.MethodGet,
		"/console/api/process/batch/configs?ip=10.0.0.5&path=order&mark="+url.QueryEscape("订单"), nil, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("汇总应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var summary processctl.SummaryOut
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatalf("汇总响应不合法: %v %s", err, w.Body.String())
	}
	if len(summary.Items) != 1 || summary.Items[0].ID != "c1" || summary.Items[0].HostIP != "10.0.0.5" || summary.Items[0].Mark != "订单服务" {
		t.Fatalf("汇总过滤结果不对: %+v", summary.Items)
	}
	if len(summary.Errors) != 1 || summary.Errors[0].MachineID != "host-off" || summary.Errors[0].Error == "" {
		t.Fatalf("离线主机提示不对: %+v", summary.Errors)
	}

	// 批量启动：一条成功、一条不存在 → 200 + partial 审计。
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/batch/start", map[string]any{
		"items": []map[string]any{
			{"machineId": "host-a", "id": "c1"},
			{"machineId": "host-a", "id": "missing"},
		},
	}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("批量启动应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var run processctl.BatchRunOut
	if err := json.Unmarshal(w.Body.Bytes(), &run); err != nil {
		t.Fatalf("批量响应不合法: %v", err)
	}
	if run.Total != 2 || run.Succeeded != 1 || run.Failed != 1 || len(run.Results) != 2 {
		t.Fatalf("批量计数不对: %+v", run)
	}
	if !run.Results[0].OK || run.Results[0].Mark != "订单服务" || run.Results[0].Output != "started\n" {
		t.Fatalf("第一条结果不对: %+v", run.Results[0])
	}
	if run.Results[1].OK || run.Results[1].Error != "配置不存在" {
		t.Fatalf("第二条结果不对: %+v", run.Results[1])
	}
	if got := node.payload("host-a", "process.start"); got.Path != "/opt/order" || got.Mark != "订单服务" {
		t.Fatalf("批量启动应按主机配置传参: %+v", got)
	}
	rows, err := st.ListAudit(context.Background(), 20)
	if err != nil {
		t.Fatal(err)
	}
	var started, partial bool
	for _, row := range rows {
		if row.Tool == "process.batch.start" && row.ResultCode == "started" {
			started = true
		}
		if row.Tool == "process.batch.start" && row.ResultCode == "partial" {
			partial = true
		}
	}
	if !started || !partial {
		t.Fatalf("批量审计应包含 started 与 partial: %+v", rows)
	}

	// 参数校验。
	for _, body := range []map[string]any{
		{"items": []map[string]any{}},
		{"items": []map[string]any{{"machineId": "host-a", "id": ""}}},
	} {
		w = doJSONReq(t, h, http.MethodPost, "/console/api/process/batch/stop", body, "boss", "secret", nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("非法批量请求应 400，实际 %d: %s", w.Code, w.Body.String())
		}
	}
	tooMany := make([]map[string]any, 0, processctl.BatchMaxItems+1)
	for i := 0; i <= processctl.BatchMaxItems; i++ {
		tooMany = append(tooMany, map[string]any{"machineId": "host-a", "id": "c" + string(rune('a'+i))})
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/process/batch/start", map[string]any{"items": tooMany}, "boss", "secret", nil)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("超过批量上限应 400，实际 %d: %s", w.Code, w.Body.String())
	}
}
