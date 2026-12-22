package container

import (
	"context"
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
	out     proto.ContainerQueryOut
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.calls = append(f.calls, kind)
	if f.payload == nil {
		f.payload = map[string]json.RawMessage{}
	}
	f.payload[kind] = append(json.RawMessage(nil), payload...)
	return f.out, nil
}

type fakeTags map[string]bool

func (f fakeTags) MachineHasTag(_ context.Context, machineID, tag string) (bool, error) {
	return f[machineID+"|"+tag], nil
}

func useDeps(t *testing.T, st TagStore, n Node) {
	t.Helper()
	Configure(st, n)
	t.Cleanup(func() { Configure(nil, nil) })
}

func TestModuleShape(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("container 模块没有注册")
	}
	if len(m.Tools) != 2 {
		t.Fatalf("应当 2 个工具，实际 %d", len(m.Tools))
	}
	for _, tool := range m.Tools {
		if !tool.ReadOnly || tool.Approval != module.ApprovalNone || tool.Destructive {
			t.Errorf("%s 应当是只读免审批查询: %+v", tool.Name, tool)
		}
		if tool.Precheck == nil {
			t.Errorf("%s 缺 Precheck", tool.Name)
		}
	}
}

func TestDockerQueryHappyPath(t *testing.T) {
	n := &fakeNode{out: proto.ContainerQueryOut{
		Kind: "docker", Op: "logs", Command: []string{"docker", "logs", "--tail", "200", "app"},
		Stdout: "line1\n", ExitCode: 0, DurationMs: 3,
	}}
	st := fakeTags{"host-a|" + proto.TagContainerDocker: true}
	useDeps(t, st, n)
	c := module.NewCall("alice", "tok", "host-a", module.Whitelist{}, nil)
	c.Capabilities = []string{"container"}
	in := DockerQueryIn{MachineID: "host-a", Op: "logs", Container: "app"}
	if err := chain(checkCapability, checkTag(proto.TagContainerDocker), checkDockerArgs)(context.Background(), c, in); err != nil {
		t.Fatalf("预检不应拒绝: %v", err)
	}
	out, err := dockerQuery(context.Background(), c, in)
	if err != nil {
		t.Fatal(err)
	}
	if out.MachineID != "host-a" || out.Op != "logs" || out.Stdout != "line1\n" {
		t.Errorf("输出不对: %+v", out)
	}
	if len(n.calls) != 1 || n.calls[0] != "container.docker.query" {
		t.Errorf("节点调用不对: %v", n.calls)
	}
	var payload proto.ContainerDockerQueryIn
	if err := json.Unmarshal(n.payload["container.docker.query"], &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Op != "logs" || payload.Container != "app" {
		t.Errorf("载荷不对: %+v", payload)
	}
}

func TestK8sQueryHappyPathAndPrecheck(t *testing.T) {
	n := &fakeNode{out: proto.ContainerQueryOut{Kind: "k8s", Op: "get", Stdout: "NAME READY"}}
	st := fakeTags{"host-k|" + proto.TagContainerK8s: true}
	useDeps(t, st, n)
	c := module.NewCall("alice", "tok", "host-k", module.Whitelist{}, nil)
	c.Capabilities = []string{"container"}
	in := K8sQueryIn{MachineID: "host-k", Op: "get", Resource: "pods", Namespace: "default"}
	if err := chain(checkCapability, checkTag(proto.TagContainerK8s), checkK8sArgs)(context.Background(), c, in); err != nil {
		t.Fatalf("预检不应拒绝: %v", err)
	}
	out, err := k8sQuery(context.Background(), c, in)
	if err != nil {
		t.Fatal(err)
	}
	if out.MachineID != "host-k" || out.Kind != "k8s" || out.Stdout != "NAME READY" {
		t.Errorf("输出不对: %+v", out)
	}
}

func TestPrecheckRejectsMissingTagCapabilityAndUnsafeArgs(t *testing.T) {
	n := &fakeNode{}
	useDeps(t, fakeTags{}, n)
	c := module.NewCall("alice", "tok", "host-a", module.Whitelist{}, nil)
	ctx := context.Background()

	// 没有 container 能力。
	if err := checkCapability(ctx, c, DockerQueryIn{}); err == nil || !strings.Contains(err.Error(), "container") {
		t.Errorf("无能力应拒绝: %v", err)
	}
	c.Capabilities = []string{"container"}
	// 没有标签。
	if err := checkTag(proto.TagContainerDocker)(ctx, c, DockerQueryIn{}); err == nil || !strings.Contains(err.Error(), "container.docker") {
		t.Errorf("无标签应拒绝: %v", err)
	}
	// 写操作/危险参数。
	for _, in := range []DockerQueryIn{
		{MachineID: "host-a", Op: "rm", Container: "x"},
		{MachineID: "host-a", Op: "logs", Container: "app;rm -rf /"},
		{MachineID: "host-a", Op: "logs"},
	} {
		if err := checkDockerArgs(ctx, c, in); err == nil {
			t.Errorf("Docker 非法参数应拒绝: %+v", in)
		}
	}
	for _, in := range []K8sQueryIn{
		{MachineID: "host-k", Op: "get", Resource: "secrets"},
		{MachineID: "host-k", Op: "get", Resource: "configmaps"},
		{MachineID: "host-k", Op: "apply", Resource: "pods"},
		{MachineID: "host-k", Op: "logs"},
	} {
		if err := checkK8sArgs(ctx, c, in); err == nil {
			t.Errorf("K8s 非法参数应拒绝: %+v", in)
		}
	}
	if len(n.calls) != 0 {
		t.Errorf("预检拒绝不应调用节点: %v", n.calls)
	}
}
