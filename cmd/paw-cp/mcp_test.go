package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"paw/internal/core/dispatch"
	"paw/internal/module"
)

// ── 假实现：dispatch 只依赖接口 ──────────────────

type nopMachines struct{}

func (nopMachines) Facts(context.Context, string) (dispatch.MachineFacts, error) {
	return dispatch.MachineFacts{}, nil
}

type nopTasks struct{}

func (nopTasks) Run(context.Context, string, string, []byte, time.Duration) (any, error) {
	return nil, nil
}

type nopAuditor struct{}

func (nopAuditor) Record(context.Context, dispatch.AuditEntry) error { return nil }

type nopMasker struct{}

func (nopMasker) Mask(s string) string { return s }

func testDispatcher(t *testing.T) *dispatch.Dispatcher {
	t.Helper()
	d, err := dispatch.New(dispatch.Config{
		Machines:  nopMachines{},
		Tasks:     nopTasks{},
		Auditor:   nopAuditor{},
		Masker:    nopMasker{},
		Approvals: nopApprovals{},
		Deadline:  time.Second,
	})
	if err != nil {
		t.Fatalf("dispatch.New 失败: %v", err)
	}
	return d
}

// listTools 用内存传输连一个真客户端，取回服务端的工具清单。
func listTools(t *testing.T, on func(string) bool) []string {
	t.Helper()

	srv, err := buildMCPServer(testDispatcher(t), on)
	if err != nil {
		t.Fatalf("buildMCPServer 失败: %v", err)
	}

	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()

	ss, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("服务端连接失败: %v", err)
	}
	defer ss.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("客户端连接失败: %v", err)
	}
	defer cs.Close()

	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools 失败: %v", err)
	}

	out := make([]string, 0, len(res.Tools))
	for _, tool := range res.Tools {
		out = append(out, tool.Name)
	}
	return out
}

// ── 用例 ──────────────────────────────────

// 没传谓词（或谓词全为 true）时，全部模块的工具都要在清单里。
func TestBuildMCPServerRegistersAllModules(t *testing.T) {
	got := listTools(t, func(string) bool { return true })

	want := 0
	for _, m := range module.All() {
		want += len(m.Tools)
	}
	if len(got) != want {
		t.Errorf("应当注册 %d 个工具，实际 %d: %v", want, len(got), got)
	}
}

// 关掉一个模块，它的工具必须从清单里消失——不是"调的时候被拒"，是根本不出现。
func TestFeatureOffHidesModuleTools(t *testing.T) {
	got := listTools(t, func(name string) bool { return name != "fs" })

	for _, name := range got {
		if len(name) >= 3 && name[:3] == "fs." {
			t.Errorf("fs 已关闭，但工具 %q 仍在清单里", name)
		}
	}
	// machine 没关，应当还在。
	found := false
	for _, name := range got {
		if name == "machine.list" {
			found = true
		}
	}
	if !found {
		t.Errorf("只关了 fs，machine.list 应当还在，实际 %v", got)
	}
}

// 只留一个模块：清单里就该只剩它的工具。这是"单独验证一个功能点"的用法。
func TestOnlyOneModuleEnabled(t *testing.T) {
	got := listTools(t, func(name string) bool { return name == "machine" })

	if len(got) == 0 {
		t.Fatal("只留 machine 时不该一个工具都没有")
	}
	for _, name := range got {
		if len(name) < 8 || name[:8] != "machine." {
			t.Errorf("只启用 machine，却出现了 %q", name)
		}
	}
}

// 全部关掉必须报错，而不是安静地起一个没有任何工具的服务端。
func TestAllFeaturesOffFailsLoudly(t *testing.T) {
	_, err := buildMCPServer(testDispatcher(t), func(string) bool { return false })
	if err == nil {
		t.Fatal("全部模块关闭时应当报错，而不是起一个空服务端")
	}
}

// nopApprovals 是 MCP 挂载测试用的审批替身。
type nopApprovals struct{}

func (nopApprovals) Create(ctx context.Context, req dispatch.ApprovalRequest) (string, error) {
	return "apr_nop", nil
}
func (nopApprovals) Get(ctx context.Context, id string) (dispatch.Approval, bool, error) {
	return dispatch.Approval{}, false, nil
}
func (nopApprovals) Claim(ctx context.Context, id string) (bool, error) { return false, nil }
func (nopApprovals) Finish(ctx context.Context, id string, ok bool, result string) error {
	return nil
}

// nginx 反代把 Host 头原样传下来（192.0.2.10），而 CP 监听 loopback。
// SDK 的 localhost 保护会把这种正常流量 403 掉，必须关掉那条校验。
func TestMCPHandlerAcceptsProxyHost(t *testing.T) {
	h, err := mountMCP(testDispatcher(t), nil)
	if err != nil {
		t.Fatalf("mountMCP 失败: %v", err)
	}

	ts := httptest.NewServer(h)
	defer ts.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nginx","version":"1"}}}`
	req, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	// 反代场景下 Host 是外网地址，不是 127.0.0.1。
	req.Host = "192.0.2.10"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusForbidden {
		t.Fatal("反代传来的 Host 被 localhost 保护 403 掉了")
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize 应当 200，实际 %d", resp.StatusCode)
	}
}
