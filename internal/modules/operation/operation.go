// Package operation 是审批单的调用方入口：get / list / wait / execute / abandon。
//
// **没有 approve**：批准只在管理端。模型能自己批准自己的审批单，就等于没有
// 审批（硬规则 3）。
//
// 调用方看到的是这样一条链路：
//
//	调危险工具 → 被拒，但拒绝里带审批单号 → 人批准 →
//	operation.wait 看到 approved → operation.execute 真正执行
package operation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"paw/internal/module"
)

// Name 同时是工具名前缀与 capability 名。
const Name = "operation"

// SubPerms 是本模块的子权限。
var SubPerms = []string{"get", "list", "wait", "execute", "abandon"}

// Record 是审批单的视图。
type Record struct {
	ApprovalID string    `json:"approvalId"`
	TokenID    string    `json:"tokenId"`
	UserID     string    `json:"userId"`
	MachineID  string    `json:"machineId"`
	Tool       string    `json:"tool"`
	Args       string    `json:"args"`
	ArgsHash   string    `json:"argsHash"`
	State      string    `json:"state"`
	CreatedAt  time.Time `json:"createdAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	DecidedAt  time.Time `json:"decidedAt,omitempty"`
	DecidedBy  string    `json:"decidedBy,omitempty"`
	NonceUsed  bool      `json:"nonceUsed"`
	Result     string    `json:"result,omitempty"`
	FinishedAt time.Time `json:"finishedAt,omitempty"`
}

// Store 是审批单的读取与放弃接口，由 cmd 在启动时注入。
type Store interface {
	Get(ctx context.Context, id string) (Record, bool, error)
	List(ctx context.Context, userID, state string, limit int) ([]Record, error)
	Abandon(ctx context.Context, id string) error
}

// Executor 执行一张已批准的审批单。实现由 dispatch 提供。
type Executor interface {
	ExecuteApproved(ctx context.Context, approvalID string) (*module.Result, error)
}

var (
	store    Store
	executor Executor
)

// Configure 注入存储与执行器。cmd 启动时必须调用。
func Configure(s Store, e Executor) {
	store = s
	executor = e
}

var errNoStore = errors.New("operation 模块未配置存储：cmd 启动时忘了调用 all.Wire")

const (
	defaultLimit  = 20
	maxLimit      = 100
	maxWaitSecond = 10
)

func init() {
	m := &module.Module{
		Name:     Name,
		Plane:    module.PlaneLocal,
		SubPerms: SubPerms,
	}

	module.AddTool(m, module.Tool{
		Name:        "operation.get",
		SubPerm:     "get",
		Description: "查一张审批单的当前状态。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, get)

	module.AddTool(m, module.Tool{
		Name:        "operation.list",
		SubPerm:     "list",
		Description: "列出自己发起的审批单（可按状态过滤）。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, list)

	module.AddTool(m, module.Tool{
		Name:        "operation.wait",
		SubPerm:     "wait",
		Description: "等一张审批单变成终态，最多 10 秒；超时返回当前状态。只读。",
		ReadOnly:    true,
		Approval:    module.ApprovalNone,
	}, wait)

	module.AddTool(m, module.Tool{
		Name:        "operation.execute",
		SubPerm:     "execute",
		Description: "执行一张已批准的审批单。一次性：同一张单只能执行一次。",
		ReadOnly:    false,
		Approval:    module.ApprovalNone, // 批准已经在建单时做过了
	}, execute)

	module.AddTool(m, module.Tool{
		Name:        "operation.abandon",
		SubPerm:     "abandon",
		Description: "放弃一张还没执行的审批单。",
		ReadOnly:    false,
		Approval:    module.ApprovalNone,
	}, abandon)

	module.Register(m)
}

// GetIn 是 operation.get / execute / abandon 的入参。
type GetIn struct {
	ApprovalID string `json:"approvalId"`
}

// ListIn 是 operation.list 的入参。
type ListIn struct {
	State string `json:"state,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

// WaitIn 是 operation.wait 的入参。
type WaitIn struct {
	ApprovalID string `json:"approvalId"`
	Timeout    int    `json:"timeoutSeconds,omitempty"`
}

func get(ctx context.Context, c *module.Call, in GetIn) (Record, error) {
	if store == nil {
		return Record{}, errNoStore
	}
	if in.ApprovalID == "" {
		return Record{}, errors.New("approvalId 不能为空")
	}

	rec, ok, err := store.Get(ctx, in.ApprovalID)
	if err != nil {
		return Record{}, err
	}
	if !ok {
		return Record{}, fmt.Errorf("审批单 %s 不存在", in.ApprovalID)
	}
	if rec.UserID != c.ActorUserID {
		return Record{}, errors.New("只能查自己发起的审批单")
	}
	return rec, nil
}

func list(ctx context.Context, c *module.Call, in ListIn) (module.Page[Record], error) {
	if store == nil {
		return module.Page[Record]{}, errNoStore
	}

	limit := in.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		return module.Page[Record]{}, fmt.Errorf("limit 上限 %d，收到 %d", maxLimit, limit)
	}

	recs, err := store.List(ctx, c.ActorUserID, in.State, limit)
	if err != nil {
		return module.Page[Record]{}, err
	}
	if recs == nil {
		recs = []Record{}
	}
	return module.Page[Record]{Items: recs}, nil
}

// wait 轮询到终态或超时。超时不是错误——返回当前状态，调用方自己决定要不要再等。
func wait(ctx context.Context, c *module.Call, in WaitIn) (Record, error) {
	if store == nil {
		return Record{}, errNoStore
	}
	if in.ApprovalID == "" {
		return Record{}, errors.New("approvalId 不能为空")
	}

	timeout := in.Timeout
	if timeout <= 0 {
		timeout = maxWaitSecond
	}
	if timeout > maxWaitSecond {
		return Record{}, fmt.Errorf("timeoutSeconds 上限 %d，收到 %d", maxWaitSecond, timeout)
	}

	deadline := time.Now().Add(time.Duration(timeout) * time.Second)
	for {
		rec, ok, err := store.Get(ctx, in.ApprovalID)
		if err != nil {
			return Record{}, err
		}
		if !ok {
			return Record{}, fmt.Errorf("审批单 %s 不存在", in.ApprovalID)
		}
		if rec.UserID != c.ActorUserID {
			return Record{}, errors.New("只能查自己发起的审批单")
		}

		switch rec.State {
		case "pending", "approved", "executing":
			// 还要等
		default:
			return rec, nil
		}

		if time.Now().After(deadline) {
			return rec, nil
		}
		select {
		case <-ctx.Done():
			return rec, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func execute(ctx context.Context, c *module.Call, in GetIn) (*module.Result, error) {
	if store == nil || executor == nil {
		return nil, errors.New("operation 模块未配置存储或执行器：cmd 启动时忘了调用 all.Wire")
	}
	if in.ApprovalID == "" {
		return nil, errors.New("approvalId 不能为空")
	}

	rec, ok, err := store.Get(ctx, in.ApprovalID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("审批单 %s 不存在", in.ApprovalID)
	}
	if rec.UserID != c.ActorUserID {
		return nil, module.Deny(module.DenyApproval, "只能执行自己发起的审批单", "审批单属于另一个用户")
	}

	return executor.ExecuteApproved(ctx, in.ApprovalID)
}

func abandon(ctx context.Context, c *module.Call, in GetIn) (Record, error) {
	if store == nil {
		return Record{}, errNoStore
	}
	if in.ApprovalID == "" {
		return Record{}, errors.New("approvalId 不能为空")
	}

	rec, ok, err := store.Get(ctx, in.ApprovalID)
	if err != nil {
		return Record{}, err
	}
	if !ok {
		return Record{}, fmt.Errorf("审批单 %s 不存在", in.ApprovalID)
	}
	if rec.UserID != c.ActorUserID {
		return Record{}, errors.New("只能放弃自己发起的审批单")
	}
	if err := store.Abandon(ctx, in.ApprovalID); err != nil {
		return Record{}, err
	}

	rec.State = "abandoned"
	return rec, nil
}
