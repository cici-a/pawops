// Package audit 是 dispatch 的审计出口。
//
// 它只做两件事：挡住写不全的记录，然后交给 store 落库。真正的 SQL 在
// core/store，这样所有表结构只在一个地方出现。
package audit

import (
	"context"
	"errors"
	"fmt"

	"paw/internal/core/dispatch"
)

// Store 负责落库。真实实现是 core/store。
type Store interface {
	InsertAudit(ctx context.Context, e dispatch.AuditEntry) error
}

// Recorder 实现 dispatch.Auditor。
type Recorder struct {
	store Store
}

// New 构造 Recorder。
func New(store Store) (*Recorder, error) {
	if store == nil {
		return nil, errors.New("audit: 缺 Store")
	}
	return &Recorder{store: store}, nil
}

// Record 写一条审计。
//
// 缺关键字段直接报错而不是补默认值：一条没有 module/tool 的审计，事后查不出
// 是哪个工具干的，等于没记。
func (r *Recorder) Record(ctx context.Context, e dispatch.AuditEntry) error {
	switch {
	case e.Module == "":
		return fmt.Errorf("audit: 记录缺 module，拒绝写入")
	case e.Tool == "":
		return fmt.Errorf("audit: 记录缺 tool，拒绝写入")
	case e.ActorUserID == "":
		return fmt.Errorf("audit: 记录缺 actor_user_id，拒绝写入")
	case e.TokenID == "":
		return fmt.Errorf("audit: 记录缺 token_id，拒绝写入")
	case e.ResultCode == "":
		return fmt.Errorf("audit: 记录缺 result_code，拒绝写入")
	}

	return r.store.InsertAudit(ctx, e)
}
