package transport

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/agent/fsop"
	"paw/internal/agent/poll"
	"paw/internal/module"
	"paw/internal/proto"
)

// TestEndToEndFSRead 是真全链路：CP 建任务 → agent 长轮询领走 → guard 校验 →
// fsop 读文件 → 回报 → dispatch 侧拿到带截断信息的结果。
//
// 中间没有任何模拟：agent 用的是 cmd/pawd 里同一个 poll.Agent，读文件用的是
// 同一个 fsop.Ops，白名单是心跳推下去的那一份。
func TestEndToEndFSRead(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 节点要读的目录。
	root := t.TempDir()
	want := "第一行\n第二行 ERROR\n第三行\n"
	if err := os.WriteFile(filepath.Join(root, "app.log"), []byte(want), 0o644); err != nil {
		t.Fatal(err)
	}

	// ① CP 侧签发一次性凭据。
	issued, err := r.issuer.Issue(ctx, "host-e2e", time.Minute)
	if err != nil {
		t.Fatalf("Issue 失败: %v", err)
	}

	// ② 写一份 agent.json，就像 start.sh 部署时那样。
	statePath := filepath.Join(t.TempDir(), "agent.json")
	if err := poll.SaveState(statePath, poll.State{
		CP:          r.http.URL,
		MachineID:   "host-e2e",
		EnrollToken: issued.Plain,
	}); err != nil {
		t.Fatalf("写状态文件失败: %v", err)
	}

	// ③ 起 agent。
	agent, err := poll.New(poll.Config{
		StatePath:    statePath,
		AgentVersion: "test",
		Capabilities: []string{"fs"},
		Handlers:     fsHandlers(),
		PollWait:     300 * time.Millisecond,
		Heartbeat:    100 * time.Millisecond,
		Logf:         func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("poll.New 失败: %v", err)
	}

	agentCtx, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	go func() { _ = agent.Run(agentCtx) }()

	// ④ 等注册完成。
	waitFor(t, ctx, "机器注册", func() bool {
		_, ok, err := r.store.MachineByID(ctx, "host-e2e")
		return err == nil && ok
	})

	// ⑤ 管理端下发白名单。真实系统里这是管理端写库，这里直接写。
	wl := module.Whitelist{Read: []string{root}}
	wlJSON, _ := json.Marshal(wl)
	if _, err := r.store.DB().ExecContext(ctx,
		`UPDATE machines SET whitelist = ?, whitelist_version = 1 WHERE machine_id = ?`,
		string(wlJSON), "host-e2e"); err != nil {
		t.Fatalf("写白名单失败: %v", err)
	}

	// ⑥ 等节点把白名单应用上。没应用的话 guard 会因为白名单为空而全拒。
	waitFor(t, ctx, "白名单生效", func() bool { return agent.AppliedVersion() >= 1 })

	// ⑦ 真正下发一次 fs.read。
	payload, _ := json.Marshal(proto.ReadIn{
		MachineID: "host-e2e",
		Path:      filepath.Join(root, "app.log"),
		MaxBytes:  8,
	})

	out, err := r.srv.Run(ctx, "host-e2e", "fs.read", payload, 10*time.Second)
	if err != nil {
		t.Fatalf("Run 失败: %v", err)
	}

	paged, ok := out.(interface {
		PageInfo() (string, bool)
	})
	if !ok {
		t.Fatalf("结果必须实现 Paged，否则截断信息在 dispatch 处会丢，实际 %T", out)
	}

	cur, truncated := paged.PageInfo()
	if !truncated {
		t.Error("文件有 20 字节，maxBytes=8，必须标截断")
	}
	if cur == "" {
		t.Error("截断时必须给续读游标")
	}

	// 把返回的 JSON 解成 Page[Chunk]，确认内容真的来自那个文件。
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("序列化结果失败: %v", err)
	}
	var page struct {
		Items []proto.Chunk `json:"items"`
	}
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("结果不是 Page[Chunk]: %v (%s)", err, raw)
	}
	if len(page.Items) != 1 {
		t.Fatalf("应当返回 1 块，实际 %d: %s", len(page.Items), raw)
	}
	chunk := page.Items[0]
	if chunk.Bytes == 0 {
		t.Fatalf("读回来 0 字节: %s", raw)
	}
	if !strings.HasPrefix(want, chunk.Text) {
		t.Errorf("返回内容不是文件开头\n得到 %q\n原文 %q", chunk.Text, want)
	}
}

// TestEndToEndDeniedOutsideWhitelist 验证节点侧二次校验真的在拦。
//
// CP 侧的白名单已经放行了这个请求（测试直接调 Run，绕过了 CP 闸门），
// 只有节点的 guard 能拦——这正是"两边都要拒"的意义。
func TestEndToEndDeniedOutsideWhitelist(t *testing.T) {
	r := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	allowed := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("机密"), 0o644); err != nil {
		t.Fatal(err)
	}

	issued, _ := r.issuer.Issue(ctx, "host-e2e2", time.Minute)
	statePath := filepath.Join(t.TempDir(), "agent.json")
	if err := poll.SaveState(statePath, poll.State{
		CP: r.http.URL, MachineID: "host-e2e2", EnrollToken: issued.Plain,
	}); err != nil {
		t.Fatal(err)
	}

	agent, err := poll.New(poll.Config{
		StatePath:    statePath,
		AgentVersion: "test",
		Capabilities: []string{"fs"},
		Handlers:     fsHandlers(),
		PollWait:     300 * time.Millisecond,
		Heartbeat:    100 * time.Millisecond,
		Logf:         func(string, ...any) {},
	})
	if err != nil {
		t.Fatalf("poll.New 失败: %v", err)
	}

	agentCtx, stopAgent := context.WithCancel(ctx)
	defer stopAgent()
	go func() { _ = agent.Run(agentCtx) }()

	waitFor(t, ctx, "机器注册", func() bool {
		_, ok, err := r.store.MachineByID(ctx, "host-e2e2")
		return err == nil && ok
	})

	wlJSON, _ := json.Marshal(module.Whitelist{Read: []string{allowed}})
	if _, err := r.store.DB().ExecContext(ctx,
		`UPDATE machines SET whitelist = ?, whitelist_version = 1 WHERE machine_id = ?`,
		string(wlJSON), "host-e2e2"); err != nil {
		t.Fatalf("写白名单失败: %v", err)
	}
	waitFor(t, ctx, "白名单生效", func() bool { return agent.AppliedVersion() >= 1 })

	payload, _ := json.Marshal(proto.ReadIn{MachineID: "host-e2e2", Path: outside})

	_, err = r.srv.Run(ctx, "host-e2e2", "fs.read", payload, 10*time.Second)
	if err == nil {
		t.Fatal("白名单外的文件必须被节点拒绝")
	}
	if !strings.Contains(err.Error(), "路径被拒") {
		t.Errorf("错误应当来自 guard，实际: %v", err)
	}
}

// fsHandlers 和 cmd/pawd 的 handlers() 是同一套绑定。
func fsHandlers() map[string]poll.Handler {
	bind := func(f func(*fsop.Ops, context.Context, proto.ReadIn) (any, error)) poll.Handler {
		return func(ctx context.Context, w module.Whitelist, raw json.RawMessage) (any, error) {
			var in proto.ReadIn
			if err := json.Unmarshal(raw, &in); err != nil {
				return nil, err
			}
			return f(fsop.New(w), ctx, in)
		}
	}
	return map[string]poll.Handler{
		"fs.read": bind(func(o *fsop.Ops, ctx context.Context, in proto.ReadIn) (any, error) {
			return o.Read(ctx, in)
		}),
	}
}

func waitFor(t *testing.T, ctx context.Context, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("等待 %s 时上下文结束: %v", what, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatalf("等待 %s 超时", what)
}

var _ = fmt.Sprintf
