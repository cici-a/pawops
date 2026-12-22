// Package dispatch 是工具调用的唯一入口：按 CONTRACT.md §5 的顺序串起
// 白名单、审批、执行、脱敏、审计。
//
// 它住在 core 而不是 module：要查机器、下发节点、写审计，这些都是 core 的活；
// 而 core 反过来要 import module 用类型。放 module 里就是循环依赖。
//
// 本包只依赖接口，不依赖具体实现——真实实现由 cmd 注入，测试用假实现。
// 这样闸门顺序可以被完整单测，不需要数据库或网络。
//
// **认证不在这里。** Bearer 换成 Principal 由 HTTP 中间件（core/auth）完成，
// dispatch 收的是已经认证过的调用者。验两遍不仅浪费，还会让两处规则分叉。
package dispatch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"paw/internal/module"
)

// Principal 是一次调用背后的人和 token，由认证中间件填好后传进来。
type Principal struct {
	UserID  string
	TokenID string
	Scopes  []string // token 勾选的子权限，"module.perm"
	Ceiling []string // 所属用户的权限上限，同格式
}

// MachineFacts 是判定一台机器是否支持某工具所需的事实。
type MachineFacts struct {
	Capabilities []string
	Whitelist    module.Whitelist
	// QueryPerms 是这台机器在控制台勾选的查询命令（已按默认值解析过）。
	QueryPerms []string
}

// MachineLookup 提供机器事实。真实实现在 core/store 之上。
type MachineLookup interface {
	Facts(ctx context.Context, machineID string) (MachineFacts, error)
}

// TaskRunner 把 agent 类调用下发到节点并等结果，最多等 deadline。
// 真实实现在 core/transport。
type TaskRunner interface {
	Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error)
}

// AuditEntry 是一条审计记录，字段与 P1-PLAN.md §3 的 audit 表一一对应。
type AuditEntry struct {
	At            time.Time
	ActorUserID   string
	TokenID       string
	MachineID     string
	Module        string
	Tool          string
	ParamsSummary string
	ApprovalID    string           // 走过审批才有
	DenyLayer     module.DenyLayer // 空字符串表示没被拒
	ResultCode    string           // ok / denied / error
	Duration      time.Duration
	BytesOut      int
}

// Auditor 写审计。真实实现在 core/audit。
type Auditor interface {
	Record(ctx context.Context, e AuditEntry) error
}

// Masker 脱敏。真实实现在 core/masking。
type Masker interface {
	Mask(s string) string
}

// ApprovalRequest 是建一张审批单需要的信息。
type ApprovalRequest struct {
	TokenID   string
	UserID    string
	MachineID string
	Tool      string
	Args      []byte
	TTL       time.Duration
}

// Approval 是 dispatch 需要的最小审批单视图。
type Approval struct {
	ID        string
	UserID    string
	Tool      string
	Args      string
	State     string
	ExpiresAt time.Time
}

// Approvals 是审批单的持久化接口。真实实现在 core/approval。
type Approvals interface {
	Create(ctx context.Context, req ApprovalRequest) (string, error)
	Get(ctx context.Context, id string) (Approval, bool, error)
	Claim(ctx context.Context, id string) (bool, error)
	Finish(ctx context.Context, id string, ok bool, result string) error
}

// Config 是 dispatch 的依赖。全部必填。
type Config struct {
	Machines  MachineLookup
	Tasks     TaskRunner
	Auditor   Auditor
	Masker    Masker
	Approvals Approvals
	Deadline  time.Duration
	// FeatureOn 为 nil 表示不限制；非 nil 时关闭的模块连已批准单也不能执行。
	FeatureOn func(name string) bool
}

// Dispatcher 串起一次工具调用的全部步骤。
type Dispatcher struct {
	cfg Config
}

// New 构造 Dispatcher。缺依赖直接报错——少一个审计器就跑起来的服务，
// 等于没有审计。
func New(cfg Config) (*Dispatcher, error) {
	switch {
	case cfg.Machines == nil:
		return nil, errors.New("dispatch: 缺 MachineLookup")
	case cfg.Tasks == nil:
		return nil, errors.New("dispatch: 缺 TaskRunner")
	case cfg.Auditor == nil:
		return nil, errors.New("dispatch: 缺 Auditor")
	case cfg.Masker == nil:
		return nil, errors.New("dispatch: 缺 Masker")
	case cfg.Approvals == nil:
		return nil, errors.New("dispatch: 缺 Approvals")
	case cfg.Deadline <= 0:
		return nil, errors.New("dispatch: Deadline 必须大于 0")
	}
	return &Dispatcher{cfg: cfg}, nil
}

// Call 执行一次工具调用。p 必须来自认证中间件，不能是调用方自报的。
//
// 返回的 error 分两类：
//   - *module.DenyError：被某一层闸门拒了，调用方据此告诉模型"哪一层、怎么办"
//   - 其他：基础设施错误（机器查不到、节点超时、审计写失败）
//
// 两种情况都写审计。
func (d *Dispatcher) Call(ctx context.Context, p Principal, toolName string, rawArgs []byte) (*module.Result, error) {
	return d.call(ctx, p, toolName, rawArgs, "")
}

// CallApproved 按一张已批准的审批单执行。
//
// 执行的是**单子里固化的那份参数**，不是调用方现在传的——否则等于批准了 A
// 执行了 B。一次性 nonce 在这里原子占用：同一张单 execute 两次，第二次必败。
func (d *Dispatcher) CallApproved(ctx context.Context, p Principal, approvalID string) (*module.Result, error) {
	a, ok, err := d.cfg.Approvals.Get(ctx, approvalID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("审批单 %s 不存在", approvalID)
	}
	if a.UserID != p.UserID {
		return nil, module.Deny(module.DenyApproval,
			"不能执行别人的审批单", "审批单属于另一个用户")
	}
	if a.State != "approved" {
		return nil, module.Deny(module.DenyApproval,
			fmt.Sprintf("审批单 %s 当前是 %s，只有 approved 能执行", approvalID, a.State),
			"审批单状态不是 approved")
	}
	if time.Now().After(a.ExpiresAt) {
		return nil, module.Deny(module.DenyApproval,
			fmt.Sprintf("审批单 %s 已过期", approvalID), "审批单已过期")
	}

	claimed, err := d.cfg.Approvals.Claim(ctx, approvalID)
	if err != nil {
		return nil, err
	}
	if !claimed {
		return nil, module.Deny(module.DenyApproval,
			fmt.Sprintf("审批单 %s 已被执行过或状态已变化", approvalID),
			"一次性 nonce 已被占用")
	}

	res, callErr := d.call(ctx, p, a.Tool, []byte(a.Args), approvalID)

	if callErr != nil {
		_ = d.cfg.Approvals.Finish(ctx, approvalID, false, callErr.Error())
	} else {
		_ = d.cfg.Approvals.Finish(ctx, approvalID, true, "")
	}
	return res, callErr
}

func (d *Dispatcher) call(ctx context.Context, p Principal, toolName string, rawArgs []byte, approvalID string) (*module.Result, error) {
	start := time.Now()

	m, tool, ok := module.FindByTool(toolName)
	if !ok {
		return nil, fmt.Errorf("工具 %q 不存在", toolName)
	}

	entry := AuditEntry{
		At:            start,
		ActorUserID:   p.UserID,
		TokenID:       p.TokenID,
		Module:        m.Name,
		Tool:          tool.Name,
		ParamsSummary: d.summary(rawArgs),
		ApprovalID:    approvalID,
	}

	finish := func(res *module.Result, callErr error) (*module.Result, error) {
		entry.Duration = time.Since(start)

		switch {
		case callErr == nil:
			entry.ResultCode = "ok"
		default:
			if deny, ok := module.As(callErr); ok {
				entry.DenyLayer = deny.Layer
				entry.ResultCode = "denied"
			} else {
				entry.ResultCode = "error"
			}
		}
		if res != nil {
			entry.BytesOut = len(res.Text)
		}

		// 审计写失败就是调用失败：查不到记录的调用等于没发生过。
		// 宁可这次调用报错，也不要留下一个不可审计的成功。
		if aerr := d.cfg.Auditor.Record(ctx, entry); aerr != nil {
			return nil, fmt.Errorf("写审计失败，本次调用作废: %w", aerr)
		}
		return res, callErr
	}

	if d.cfg.FeatureOn != nil && !d.cfg.FeatureOn(m.Name) {
		return finish(nil, fmt.Errorf("模块 %s 已关闭", m.Name))
	}

	// ── 机器事实 ─────────────────────────────────────────
	// PlaneAgent 工具必须有 machineId；PlaneLocal 但入参里带 machineId 的
	// （script / file）也要取——它们的 Precheck 同样要看白名单与能力，
	// 不取的话 facts 是零值，白名单为空、能力清单为空，调用全被拒。
	var facts MachineFacts
	machineID := machineIDOf(rawArgs)
	if m.Plane == module.PlaneAgent && machineID == "" {
		return finish(nil, module.Deny(module.DenyWhitelist,
			"这个工具需要 machineId，先用 machine.list 查",
			"PlaneAgent 工具的入参里没有 machineId"))
	}
	if machineID != "" {
		entry.MachineID = machineID
		var err error
		facts, err = d.cfg.Machines.Facts(ctx, machineID)
		if err != nil {
			return finish(nil, fmt.Errorf("查机器 %s 失败: %w", machineID, err))
		}
	}

	// ── 闸门：scope → 用户上限 → 能力 ─────────────────────
	gate := module.Gate{
		TokenScopes:  p.Scopes,
		UserCeiling:  p.Ceiling,
		Capabilities: facts.Capabilities,
	}
	if err := gate.Check(m, tool, machineID); err != nil {
		return finish(nil, err)
	}

	// ── 白名单预检 ──────────────────────────────────────
	in, err := tool.Decode(rawArgs)
	if err != nil {
		return finish(nil, err)
	}

	call := module.NewCall(p.UserID, p.TokenID, machineID, facts.Whitelist, nil)
	call.Capabilities = facts.Capabilities
	call.QueryPerms = facts.QueryPerms
	if tool.Precheck != nil {
		if err := tool.Precheck(ctx, call, in); err != nil {
			return finish(nil, err)
		}
	}

	// ── 审批 ────────────────────────────────────────────
	// 需要审批且还没有批准单：建一张 pending 单，把单号告诉调用方。
	// 调用方批准后用 operation.execute 执行——不是当场放行，也不是死路。
	//
	// approvalID 非空说明这次是 CallApproved 发起的，单子已经占用了 nonce。
	if tool.RequiresApproval(ctx, call, in) == module.ApprovalAlways && approvalID == "" {
		id, aerr := d.cfg.Approvals.Create(ctx, ApprovalRequest{
			TokenID:   p.TokenID,
			UserID:    p.UserID,
			MachineID: machineID,
			Tool:      tool.Name,
			Args:      rawArgs,
			TTL:       time.Duration(0), // 由审批存储决定，默认 30 分钟
		})
		if aerr != nil {
			return finish(nil, aerr)
		}
		// 单号必须在 Public 里：调用方（模型）拿不到它就没法 operation.get /
		// operation.execute，整个审批流在 MCP 侧就断了。它不是秘密——这是
		// 调用方自己刚创建的单子。
		return finish(nil, module.Deny(module.DenyApproval,
			fmt.Sprintf("这个操作需要人工批准，审批单 %s；批准后用 operation.execute 执行", id),
			fmt.Sprintf("审批单 %s 已创建，状态 pending", id)))
	}

	// ── 执行前先写一条 started 审计 ─────────────────────
	// 先落审计再产生副作用：审计库不可写时，工具根本不会执行。
	pre := entry
	pre.ResultCode = "started"
	pre.Duration = 0
	if aerr := d.cfg.Auditor.Record(ctx, pre); aerr != nil {
		return nil, fmt.Errorf("写审计失败，本次调用作废: %w", aerr)
	}

	// ── 执行 ────────────────────────────────────────────
	var out any
	ctx = WithPrincipal(ctx, p)
	if m.Plane == module.PlaneLocal {
		out, err = tool.Invoke(ctx, call, rawArgs)
	} else {
		out, err = d.cfg.Tasks.Run(ctx, machineID, tool.Name, rawArgs, d.cfg.Deadline)
	}
	if err != nil {
		return finish(nil, err)
	}

	// ── 组装与脱敏 ──────────────────────────────────────
	res := d.buildResult(out)
	res.Text = d.cfg.Masker.Mask(res.Text)
	res.Structured = maskStructured(res.Structured, d.cfg.Masker)
	if tool.Sensitive {
		res.Text = "***"
		res.Structured = nil
	}

	return finish(res, nil)
}

// buildResult 把模块的 typed output 变成 Result。
//
// 截断信息只从 Paged 接口取，不去猜字段名——模块返回 Page[T] 才有资格说
// "我截断了"，返回裸 struct 一律视为未截断。
func (d *Dispatcher) buildResult(out any) *module.Result {
	if out == nil {
		return &module.Result{}
	}
	if r, ok := out.(*module.Result); ok {
		return r
	}

	res := &module.Result{Structured: out}

	if p, ok := out.(module.Paged); ok {
		res.NextCursor, res.Truncated = p.PageInfo()
	}

	// Text 是给人看的兜底：把结构化结果序列化一份，便于不支持 structuredContent
	// 的客户端。真正的可读摘要在各工具的 Description 与前端里。
	if b, err := json.Marshal(out); err == nil {
		res.Text = string(b)
	}

	if len(res.Text) > module.MaxTextBytes {
		res.Text = truncateUTF8(res.Text, module.MaxTextBytes)
		res.Truncated = true
	}

	return res
}

func (d *Dispatcher) summary(raw []byte) string {
	s := string(raw)
	var v any
	if json.Unmarshal(raw, &v) == nil {
		redactSensitiveFields(v)
		if b, err := json.Marshal(v); err == nil {
			s = string(b)
		}
	}
	if d.cfg.Masker != nil {
		s = d.cfg.Masker.Mask(s)
	}
	return truncateUTF8(s, 512)
}

func redactSensitiveFields(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			lk := strings.ToLower(k)
			switch lk {
			case "content", "data", "zipcontent", "body", "payload":
				x[k] = "<省略>"
				continue
			}
			if strings.Contains(lk, "password") || strings.Contains(lk, "passwd") ||
				strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
				x[k] = "***"
				continue
			}
			redactSensitiveFields(val)
		}
	case []any:
		for _, item := range x {
			redactSensitiveFields(item)
		}
	}
}

func maskStructured(out any, m Masker) any {
	if out == nil || m == nil {
		return out
	}
	b, err := json.Marshal(out)
	if err != nil {
		return out
	}
	var v any
	if json.Unmarshal(b, &v) != nil {
		return out
	}
	return maskJSONValue(v, m)
}

func maskJSONValue(v any, m Masker) any {
	switch x := v.(type) {
	case string:
		return m.Mask(x)
	case []any:
		for i := range x {
			x[i] = maskJSONValue(x[i], m)
		}
		return x
	case map[string]any:
		for k, val := range x {
			x[k] = maskJSONValue(val, m)
		}
		return x
	default:
		return v
	}
}

// machineIDOf 从入参里取 machineId。取不到就返回空串，由调用处决定怎么办。
func machineIDOf(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var v struct {
		MachineID string `json:"machineId"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	return v.MachineID
}

// truncateUTF8 按字节上限截断，但不把多字节字符切成半个。
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

type principalKey struct{}

// WithPrincipal 把调用者塞进 context，供 operation.execute 这类"回调 dispatch"
// 的模块取用。module.Call 只带 userId/tokenId，重跑一遍闸门需要完整 Principal。
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

// PrincipalFrom 从 context 取调用者。
func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
