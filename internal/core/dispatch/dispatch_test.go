package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"paw/internal/module"
)

type ReadInput struct {
	MachineID string `json:"machineId"`
	Path      string `json:"path"`
}

type ReadOut struct {
	Text string `json:"text"`
}

var regOnce sync.Once

// registerTestModules 注册两个测试模块：一个 PlaneAgent，一个 PlaneLocal。
//
// 注意子权限与工具名是两套东西：工具 "dtest.danger" 的子权限是 "write"，
// 对应的 scope 是 "dtest.write"——不是 "dtest.danger"。两者格式相同，极易混。
func registerTestModules() {
	regOnce.Do(func() {
		agent := &module.Module{
			Name:       "dtest",
			Plane:      module.PlaneAgent,
			Capability: "dtest",
			SubPerms:   []string{"read", "page", "write"},
		}

		module.AddTool(agent, module.Tool{
			Name: "dtest.read", SubPerm: "read", ReadOnly: true, Approval: module.ApprovalNone,
			Precheck: func(ctx context.Context, c *module.Call, in any) error {
				return c.Whitelist.AllowRead(in.(ReadInput).Path)
			},
		}, func(ctx context.Context, c *module.Call, in ReadInput) (ReadOut, error) {
			return ReadOut{Text: "content of " + in.Path}, nil
		})

		module.AddTool(agent, module.Tool{
			Name: "dtest.page", SubPerm: "page", ReadOnly: true, Approval: module.ApprovalNone,
		}, func(ctx context.Context, c *module.Call, in ReadInput) (module.Page[ReadOut], error) {
			return module.Page[ReadOut]{
				Items:      []ReadOut{{Text: "a"}, {Text: "b"}},
				NextCursor: "cur-2",
				Truncated:  true,
			}, nil
		})

		module.AddTool(agent, module.Tool{
			Name: "dtest.danger", SubPerm: "write", Destructive: true, Approval: module.ApprovalAlways,
		}, func(ctx context.Context, c *module.Call, in ReadInput) (ReadOut, error) {
			return ReadOut{}, nil
		})

		module.Register(agent)

		local := &module.Module{
			Name:     "dlocal",
			Plane:    module.PlaneLocal,
			SubPerms: []string{"run", "page"},
		}

		module.AddTool(local, module.Tool{
			Name: "dlocal.run", SubPerm: "run", ReadOnly: true, Approval: module.ApprovalNone,
		}, func(ctx context.Context, c *module.Call, in ReadInput) (ReadOut, error) {
			return ReadOut{Text: "local " + in.Path}, nil
		})

		// PlaneLocal 但入参带 machineId、Precheck 要看白名单与能力的工具。
		// transfer / script 就是这个形状：能力闸门不替它们判，facts 得自己取。
		module.AddTool(local, module.Tool{
			Name: "dlocal.guard", SubPerm: "run", ReadOnly: true, Approval: module.ApprovalNone,
			Precheck: func(ctx context.Context, c *module.Call, in any) error {
				ok := false
				for _, cap := range c.Capabilities {
					if cap == "dtest" {
						ok = true
					}
				}
				if !ok {
					return module.Deny(module.DenyCapability, "目标机没有上报 dtest 能力", "capability 缺失")
				}
				return c.Whitelist.AllowRead(in.(ReadInput).Path)
			},
		}, func(ctx context.Context, c *module.Call, in ReadInput) (ReadOut, error) {
			return ReadOut{Text: "guarded " + in.Path}, nil
		})

		module.AddTool(local, module.Tool{
			Name: "dlocal.page", SubPerm: "page", ReadOnly: true, Approval: module.ApprovalNone,
		}, func(ctx context.Context, c *module.Call, in ReadInput) (module.Page[ReadOut], error) {
			return module.Page[ReadOut]{
				Items:      []ReadOut{{Text: "x"}},
				NextCursor: "cur-9",
				Truncated:  true,
			}, nil
		})

		module.Register(local)
	})
}

// ── 假实现 ────────────────────────────────

type fakeMachines struct {
	f   MachineFacts
	err error
}

func (f fakeMachines) Facts(ctx context.Context, id string) (MachineFacts, error) {
	return f.f, f.err
}

type fakeTasks struct {
	calls int
	out   any
	err   error
}

func (f *fakeTasks) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.calls++
	return f.out, f.err
}

type fakeAuditor struct {
	entries []AuditEntry
	err     error
}

func (f *fakeAuditor) Record(ctx context.Context, e AuditEntry) error {
	f.entries = append(f.entries, e)
	return f.err
}

type fakeMasker struct{}

func (fakeMasker) Mask(s string) string {
	return strings.ReplaceAll(s, "SECRET", "***")
}

// ── 脚手架 ────────────────────────────────

type harness struct {
	d     *Dispatcher
	p     Principal
	tasks *fakeTasks
	aud   *fakeAuditor
	machs *fakeMachines
	ap    *fakeApprovals
}

// fullPrincipal 的 scope 用的是「模块.子权限」，不是工具名。
func fullPrincipal() Principal {
	scopes := []string{
		"dtest.read", "dtest.page", "dtest.write",
		"dlocal.run", "dlocal.page",
	}
	return Principal{UserID: "u1", TokenID: "t1", Scopes: scopes, Ceiling: scopes}
}

func newHarness(t *testing.T, p Principal) *harness {
	t.Helper()
	registerTestModules()

	h := &harness{
		p:     p,
		ap:    &fakeApprovals{},
		tasks: &fakeTasks{out: ReadOut{Text: "from node"}},
		aud:   &fakeAuditor{},
		machs: &fakeMachines{f: MachineFacts{
			Capabilities: []string{"dtest"},
			Whitelist:    module.Whitelist{Read: []string{"/var/log"}},
		}},
	}

	d, err := New(Config{
		Machines:  h.machs,
		Tasks:     h.tasks,
		Auditor:   h.aud,
		Masker:    fakeMasker{},
		Approvals: h.ap,
		Deadline:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}
	h.d = d
	return h
}

func (h *harness) call(t *testing.T, toolName string, args []byte) (*module.Result, error) {
	t.Helper()
	return h.d.Call(context.Background(), h.p, toolName, args)
}

func (h *harness) lastAudit(t *testing.T) AuditEntry {
	t.Helper()
	if len(h.aud.entries) == 0 {
		t.Fatal("应当写一条审计，实际一条都没有")
	}
	return h.aud.entries[len(h.aud.entries)-1]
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

func agentArgs(path string) []byte {
	return []byte(`{"machineId":"m1","path":"` + path + `"}`)
}

func localArgs(path string) []byte {
	return []byte(`{"path":"` + path + `"}`)
}

// ── 测试 ──────────────────────────────────

func TestNewRejectsMissingDeps(t *testing.T) {
	ok := Config{
		Machines:  fakeMachines{},
		Tasks:     &fakeTasks{},
		Auditor:   &fakeAuditor{},
		Masker:    fakeMasker{},
		Approvals: &fakeApprovals{},
		Deadline:  time.Second,
	}
	if _, err := New(ok); err != nil {
		t.Fatalf("完整依赖应当通过: %v", err)
	}

	cases := map[string]func(*Config){
		"缺 Approvals":  func(c *Config) { c.Approvals = nil },
		"缺 Machines":   func(c *Config) { c.Machines = nil },
		"缺 Tasks":      func(c *Config) { c.Tasks = nil },
		"缺 Auditor":    func(c *Config) { c.Auditor = nil },
		"缺 Masker":     func(c *Config) { c.Masker = nil },
		"Deadline 为 0": func(c *Config) { c.Deadline = 0 },
	}
	for name, breakIt := range cases {
		c := ok
		breakIt(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s 时应当报错", name)
		}
	}
}

func TestCallUnknownTool(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	if _, err := h.call(t, "nope.x", nil); err == nil {
		t.Fatal("不存在的工具应当报错")
	}
}

func TestCallScopeDenied(t *testing.T) {
	p := fullPrincipal()
	p.Scopes = nil
	h := newHarness(t, p)

	_, err := h.call(t, "dtest.read", agentArgs("/var/log/a"))
	assertDeny(t, err, module.DenyScope)

	e := h.lastAudit(t)
	if e.DenyLayer != module.DenyScope || e.ResultCode != "denied" {
		t.Errorf("审计不对: layer=%q code=%q", e.DenyLayer, e.ResultCode)
	}
	if h.tasks.calls != 0 {
		t.Error("被拒的调用不该下发节点")
	}
}

func TestCallUserCeilingDenied(t *testing.T) {
	p := fullPrincipal()
	p.Ceiling = []string{"dtest.read"} // 不含 dtest.page
	h := newHarness(t, p)

	_, err := h.call(t, "dtest.page", agentArgs("/var/log/a"))
	assertDeny(t, err, module.DenyUser)
}

func TestCallCapabilityDenied(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.machs.f.Capabilities = nil

	_, err := h.call(t, "dtest.read", agentArgs("/var/log/a"))
	assertDeny(t, err, module.DenyCapability)
}

func TestCallWhitelistDenied(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	_, err := h.call(t, "dtest.read", agentArgs("/etc/passwd"))
	assertDeny(t, err, module.DenyWhitelist)

	if h.tasks.calls != 0 {
		t.Error("白名单外不该下发节点")
	}
}

func TestCallMissingMachineID(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	_, err := h.call(t, "dtest.read", []byte(`{"path":"/var/log/a"}`))
	assertDeny(t, err, module.DenyWhitelist)
}

func TestCallAgentSuccess(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	res, err := h.call(t, "dtest.read", agentArgs("/var/log/a"))
	if err != nil {
		t.Fatalf("应当成功，实际: %v", err)
	}
	if h.tasks.calls != 1 {
		t.Errorf("PlaneAgent 应当下发一次，实际 %d", h.tasks.calls)
	}
	if res.Text == "" {
		t.Error("Text 不该为空")
	}

	e := h.lastAudit(t)
	if e.ResultCode != "ok" || e.MachineID != "m1" || e.Tool != "dtest.read" {
		t.Errorf("审计不对: %+v", e)
	}
	if e.DenyLayer != "" {
		t.Errorf("成功调用不该有 deny_layer，实际 %q", e.DenyLayer)
	}
}

func TestCallLocalDoesNotUseTasks(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	res, err := h.call(t, "dlocal.run", localArgs("/x"))
	if err != nil {
		t.Fatalf("应当成功，实际: %v", err)
	}
	if h.tasks.calls != 0 {
		t.Error("PlaneLocal 不该走节点通道")
	}
	if !strings.Contains(res.Text, "local /x") {
		t.Errorf("结果不对: %q", res.Text)
	}
}

func TestCallPagedOutputFillsTruncated(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	res, err := h.call(t, "dlocal.page", localArgs("/x"))
	if err != nil {
		t.Fatalf("应当成功，实际: %v", err)
	}
	if !res.Truncated {
		t.Error("模块返回了 Page{Truncated:true}，Result.Truncated 应当为 true")
	}
	if res.NextCursor != "cur-9" {
		t.Errorf("NextCursor = %q, 期望 cur-9", res.NextCursor)
	}
}

func TestCallPlainStructIsNotPaged(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	res, err := h.call(t, "dlocal.run", localArgs("/x"))
	if err != nil {
		t.Fatalf("应当成功，实际: %v", err)
	}
	if res.Truncated || res.NextCursor != "" {
		t.Error("返回裸 struct 的工具不该被当成已截断")
	}
}

func TestCallAppliesMasker(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	res, err := h.call(t, "dlocal.run", localArgs("/var/log/SECRET.log"))
	if err != nil {
		t.Fatalf("应当成功，实际: %v", err)
	}
	if strings.Contains(res.Text, "SECRET") {
		t.Errorf("Text 没被脱敏: %q", res.Text)
	}
	if !strings.Contains(res.Text, "***") {
		t.Errorf("脱敏后的占位符不见了: %q", res.Text)
	}

	if e := h.lastAudit(t); strings.Contains(e.ParamsSummary, "SECRET") {
		t.Errorf("审计里的参数摘要没脱敏: %q", e.ParamsSummary)
	}
	if b, _ := json.Marshal(res.Structured); strings.Contains(string(b), "SECRET") {
		t.Errorf("Structured 没被脱敏: %s", b)
	}
}

func TestCallAuditFailureVoidsCall(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.aud.err = errors.New("磁盘满")

	res, err := h.call(t, "dtest.read", agentArgs("/var/log/a"))
	if err == nil {
		t.Fatal("审计写失败时这次调用应当作废")
	}
	if res != nil {
		t.Error("作废的调用不该返回结果")
	}
	if h.tasks.calls != 0 {
		t.Error("审计写失败时不该执行工具/下发节点")
	}
}

func TestAuditSummaryRedactsContentAndSecrets(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	_, err := h.call(t, "dlocal.run", []byte(`{"path":"/x","content":"QUJDREVGRw==","password":"hunter2"}`))
	if err != nil {
		t.Fatal(err)
	}
	e := h.lastAudit(t)
	if strings.Contains(e.ParamsSummary, "QUJDREVGRw") {
		t.Errorf("审计摘要不该包含 content: %q", e.ParamsSummary)
	}
	if strings.Contains(e.ParamsSummary, "hunter2") {
		t.Errorf("审计摘要不该包含 password: %q", e.ParamsSummary)
	}
}

// 需要审批的工具：第一次调用建单并拒绝，拒绝信息里带单号；节点一次都不该被调。
func TestCallApprovalRequiredCreatesTicket(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	_, err := h.call(t, "dtest.danger", agentArgs("/var/log/a"))
	assertDeny(t, err, module.DenyApproval)

	if h.tasks.calls != 0 {
		t.Error("没批下来之前不该下发节点")
	}
	if len(h.ap.created) != 1 {
		t.Fatalf("应当建 1 张审批单，实际 %d", len(h.ap.created))
	}
	req := h.ap.created[0]
	if req.Tool != "dtest.danger" {
		t.Errorf("单子上的工具不对: %q", req.Tool)
	}
	if req.UserID != "u1" || req.TokenID != "t1" {
		t.Errorf("单子上的身份不对: %+v", req)
	}
	if !strings.Contains(err.Error(), "apr_test") {
		t.Errorf("拒绝信息里应当带单号: %v", err)
	}
	// 单号必须在 Public 里：MCP 只把 Public 回给调用方，单号放在 Detail 里
	// 模型就永远拿不到它，operation.get / operation.execute 无从调起。
	deny, _ := module.As(err)
	if !strings.Contains(deny.Public, "apr_test") {
		t.Errorf("Public 里必须带单号，实际 %q", deny.Public)
	}
}

// 批准后执行：用单子里固化的参数，执行成功；同一张单第二次必败。
func TestCallApprovedExecutesOnce(t *testing.T) {
	h := newHarness(t, fullPrincipal())

	h.ap.rows = map[string]Approval{
		"apr_1": {
			ID: "apr_1", UserID: "u1", Tool: "dtest.danger",
			Args:  string(agentArgs("/var/log/a")),
			State: "approved", ExpiresAt: time.Now().Add(time.Hour),
		},
	}

	res, err := h.d.CallApproved(context.Background(), h.p, "apr_1")
	if err != nil {
		t.Fatalf("CallApproved 失败: %v", err)
	}
	if res == nil {
		t.Fatal("应当有结果")
	}
	if h.tasks.calls != 1 {
		t.Errorf("应当下发 1 次节点任务，实际 %d", h.tasks.calls)
	}

	// 第二次：nonce 已用，必须被拒。
	_, err = h.d.CallApproved(context.Background(), h.p, "apr_1")
	assertDeny(t, err, module.DenyApproval)
	if h.tasks.calls != 1 {
		t.Error("第二次不该再下发节点")
	}
}

func TestCallApprovedRejectsOtherUser(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.ap.rows = map[string]Approval{
		"apr_1": {
			ID: "apr_1", UserID: "someone-else", Tool: "dtest.danger",
			Args:  string(agentArgs("/var/log/a")),
			State: "approved", ExpiresAt: time.Now().Add(time.Hour),
		},
	}

	_, err := h.d.CallApproved(context.Background(), h.p, "apr_1")
	assertDeny(t, err, module.DenyApproval)
}

func TestCallApprovedRejectsPendingTicket(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.ap.rows = map[string]Approval{
		"apr_1": {
			ID: "apr_1", UserID: "u1", Tool: "dtest.danger",
			Args:  string(agentArgs("/var/log/a")),
			State: "pending", ExpiresAt: time.Now().Add(time.Hour),
		},
	}

	_, err := h.d.CallApproved(context.Background(), h.p, "apr_1")
	assertDeny(t, err, module.DenyApproval)
}

func TestCallApprovedRejectsExpiredTicket(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.ap.rows = map[string]Approval{
		"apr_1": {
			ID: "apr_1", UserID: "u1", Tool: "dtest.danger",
			Args:  string(agentArgs("/var/log/a")),
			State: "approved", ExpiresAt: time.Now().Add(-time.Minute),
		},
	}

	_, err := h.d.CallApproved(context.Background(), h.p, "apr_1")
	assertDeny(t, err, module.DenyApproval)
}

func TestCallTaskFailureIsError(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.tasks.err = errors.New("节点超时")

	_, err := h.call(t, "dtest.read", agentArgs("/var/log/a"))
	if err == nil {
		t.Fatal("节点失败应当报错")
	}
	if _, ok := module.As(err); ok {
		t.Error("节点超时是基础设施错误，不该被当成拒绝层")
	}
	if e := h.lastAudit(t); e.ResultCode != "error" {
		t.Errorf("审计 ResultCode 应当是 error，实际 %q", e.ResultCode)
	}
}

// fakeApprovals 是审批存储的测试替身。
type fakeApprovals struct {
	created []ApprovalRequest
	next    string
	rows    map[string]Approval
}

func (f *fakeApprovals) Create(ctx context.Context, req ApprovalRequest) (string, error) {
	f.created = append(f.created, req)
	if f.next == "" {
		return "apr_test", nil
	}
	return f.next, nil
}

func (f *fakeApprovals) Get(ctx context.Context, id string) (Approval, bool, error) {
	if f.rows == nil {
		return Approval{}, false, nil
	}
	a, ok := f.rows[id]
	return a, ok, nil
}

func (f *fakeApprovals) Claim(ctx context.Context, id string) (bool, error) {
	if f.rows == nil {
		return false, nil
	}
	a, ok := f.rows[id]
	if !ok || a.State != "approved" {
		return false, nil
	}
	a.State = "executing"
	f.rows[id] = a
	return true, nil
}

func (f *fakeApprovals) setState(id, state string) {
	if f.rows == nil {
		f.rows = map[string]Approval{}
	}
	a := f.rows[id]
	a.ID = id
	a.State = state
	f.rows[id] = a
}

func (f *fakeApprovals) Finish(ctx context.Context, id string, ok bool, result string) error {
	return nil
}

// PlaneLocal 且入参带 machineId 的工具，也必须拿到机器的白名单与能力清单。
// 不取 facts 的话这两个字段是零值，transfer / script 会被自己的 Precheck 全拒。
func TestLocalToolWithMachineIDGetsFacts(t *testing.T) {
	p := fullPrincipal()
	p.Scopes = append(p.Scopes, "dlocal.run")
	h := newHarness(t, p)

	res, err := h.call(t, "dlocal.guard", agentArgs("/var/log/a"))
	if err != nil {
		t.Fatalf("白名单内且有能力时应当放行: %v", err)
	}
	if !strings.Contains(res.Text, "guarded /var/log/a") {
		t.Errorf("结果不对: %q", res.Text)
	}

	// 白名单外被拒——说明 facts 真的取到了，不是空表放行。
	_, err = h.call(t, "dlocal.guard", agentArgs("/etc/passwd"))
	assertDeny(t, err, module.DenyWhitelist)

	// 机器没有这个能力时被拒——说明能力清单也带上了。
	h.machs.f.Capabilities = nil
	_, err = h.call(t, "dlocal.guard", agentArgs("/var/log/a"))
	assertDeny(t, err, module.DenyCapability)
}

// 功能开关关闭后，即使审批单已经批准，CallApproved 也不能再执行该模块。
func TestFeatureOffBlocksApprovedExecution(t *testing.T) {
	h := newHarness(t, fullPrincipal())
	h.d.cfg.FeatureOn = func(name string) bool { return name != "dtest" }
	h.ap.rows = map[string]Approval{
		"apr_1": {
			ID: "apr_1", UserID: "u1", Tool: "dtest.danger",
			Args:  string(agentArgs("/var/log/a")),
			State: "approved", ExpiresAt: time.Now().Add(time.Hour),
		},
	}
	if _, err := h.d.CallApproved(context.Background(), h.p, "apr_1"); err == nil {
		t.Fatal("关闭模块后已批准单也不该执行")
	}
	if h.tasks.calls != 0 {
		t.Error("关闭模块后不该下发节点")
	}
}
