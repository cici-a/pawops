package web

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"paw/internal/core/store"
	"paw/internal/proto"
)

func seedContainerMachine(t *testing.T, st *store.Store, id string, caps []string, tags []proto.MachineTag) {
	t.Helper()
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: id, IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TouchMachine(ctx, id, "1.0", caps, 0, "10.0.0.5", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceMachineTags(ctx, id, tags); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleContainerHostsByTag(t *testing.T) {
	_, st, h := consoleRig(t)
	seedContainerMachine(t, st, "host-a", []string{"container"}, []proto.MachineTag{
		{Tag: proto.TagContainerDocker, Detail: `{"kind":"docker","present":true,"ok":true,"version":"24.0.7","checkedAt":"2026-12-17T03:00:00Z"}`},
	})
	seedContainerMachine(t, st, "host-b", []string{"container"}, nil)

	w := doConsole(t, h, http.MethodGet, "/console/api/container/docker/hosts", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("docker hosts 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []containerHost
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].MachineID != "host-a" || rows[0].HostIP != "10.0.0.5" || rows[0].Tag != proto.TagContainerDocker {
		t.Fatalf("docker 主机列表不对: %+v", rows)
	}
	var detail map[string]any
	if err := json.Unmarshal(rows[0].Detail, &detail); err != nil || detail["version"] != "24.0.7" {
		t.Errorf("detail 不对: %s %v", rows[0].Detail, err)
	}

	w = doConsole(t, h, http.MethodGet, "/console/api/container/k8s/hosts", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("k8s hosts 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var krows []containerHost
	if err := json.Unmarshal(w.Body.Bytes(), &krows); err != nil {
		t.Fatal(err)
	}
	if len(krows) != 0 {
		t.Errorf("没有 k8s 标签时不应列出主机: %+v", krows)
	}
}

func TestConsoleContainerDockerQuery(t *testing.T) {
	c, st, h := consoleRig(t)
	seedContainerMachine(t, st, "host-a", []string{"container"}, []proto.MachineTag{
		{Tag: proto.TagContainerDocker, Detail: `{"version":"24.0.7"}`},
	})
	node := &fileNode{res: map[string]any{
		"container.docker.query": proto.ContainerQueryOut{
			Kind: "docker", Op: "ps", Command: []string{"docker", "ps", "-a", "--no-trunc"},
			Stdout: "CONTAINER ID   IMAGE", ExitCode: 0, DurationMs: 5,
		},
	}}
	c.node = node
	w := doConsoleBody(t, h, http.MethodPost, "/console/api/container/docker/query", "boss", "secret",
		`{"machineId":"host-a","op":"ps"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("docker 查询应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var out proto.ContainerQueryOut
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Op != "ps" || out.Stdout != "CONTAINER ID   IMAGE" || out.ExitCode != 0 {
		t.Errorf("查询结果不对: %+v", out)
	}
	if len(node.calls) != 1 || node.calls[0] != "container.docker.query" {
		t.Errorf("节点调用不对: %v", node.calls)
	}
	var payload proto.ContainerDockerQueryIn
	if err := json.Unmarshal(node.payload["container.docker.query"], &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Op != "ps" {
		t.Errorf("载荷不对: %+v", payload)
	}
	// 查询写审计。
	rows, err := st.ListAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.Tool == "container.docker.query" && r.MachineID == "host-a" && r.ResultCode == "ok" {
			found = true
		}
	}
	if !found {
		t.Errorf("容器查询没有写审计: %+v", rows)
	}
}

func TestConsoleContainerQueryRequiresTagCapabilityAndSafeOp(t *testing.T) {
	c, st, h := consoleRig(t)
	seedContainerMachine(t, st, "host-notag", []string{"container"}, nil)
	seedContainerMachine(t, st, "host-nocap", nil, []proto.MachineTag{{Tag: proto.TagContainerDocker, Detail: `{}`}})
	seedContainerMachine(t, st, "host-a", []string{"container"}, []proto.MachineTag{{Tag: proto.TagContainerDocker, Detail: `{}`}})
	node := &fileNode{}
	c.node = node

	// 没有标签拒绝。
	w := doConsoleBody(t, h, http.MethodPost, "/console/api/container/docker/query", "boss", "secret",
		`{"machineId":"host-notag","op":"ps"}`)
	if w.Code != http.StatusForbidden {
		t.Errorf("无标签应当 403，实际 %d: %s", w.Code, w.Body.String())
	}
	// 有标签但没有 container 能力拒绝。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/container/docker/query", "boss", "secret",
		`{"machineId":"host-nocap","op":"ps"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("无 container 能力应当 400，实际 %d: %s", w.Code, w.Body.String())
	}
	// 写操作 / 不在白名单的操作拒绝。
	for _, body := range []string{
		`{"machineId":"host-a","op":"rm"}`,
		`{"machineId":"host-a","op":"logs","container":"app;rm -rf /"}`,
		`{"machineId":"host-a","op":"logs"}`,
	} {
		w = doConsoleBody(t, h, http.MethodPost, "/console/api/container/docker/query", "boss", "secret", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("非法查询 %s 应当 400，实际 %d: %s", body, w.Code, w.Body.String())
		}
	}
	if len(node.calls) != 0 {
		t.Errorf("被拒绝的查询不应下发节点: %v", node.calls)
	}
}

func TestConsoleContainerK8sQuery(t *testing.T) {
	c, st, h := consoleRig(t)
	seedContainerMachine(t, st, "host-k8s", []string{"container"}, []proto.MachineTag{
		{Tag: proto.TagContainerK8s, Detail: `{"version":"Client Version: v1.30.0"}`},
	})
	node := &fileNode{res: map[string]any{
		"container.k8s.query": proto.ContainerQueryOut{
			Kind: "k8s", Op: "logs", Stdout: "line1\nline2", ExitCode: 0,
		},
	}}
	c.node = node

	w := doConsoleBody(t, h, http.MethodPost, "/console/api/container/k8s/query", "boss", "secret",
		`{"machineId":"host-k8s","op":"logs","pod":"web-1","namespace":"prod"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("k8s 查询应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var payload proto.ContainerK8sQueryIn
	if err := json.Unmarshal(node.payload["container.k8s.query"], &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Op != "logs" || payload.Pod != "web-1" || payload.Namespace != "prod" {
		t.Errorf("k8s 载荷不对: %+v", payload)
	}
	// secrets 不在白名单，直接 400。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/container/k8s/query", "boss", "secret",
		`{"machineId":"host-k8s","op":"get","resource":"secrets"}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("get secrets 应当 400，实际 %d: %s", w.Code, w.Body.String())
	}
	// 没有 k8s 标签的主机被拒绝。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/container/k8s/query", "boss", "secret",
		`{"machineId":"host-docker-only","op":"get","resource":"pods"}`)
	if w.Code != http.StatusForbidden {
		t.Errorf("没有 k8s 标签应当 403，实际 %d: %s", w.Code, w.Body.String())
	}
}
