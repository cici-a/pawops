package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// AuditRow 是控制台事件视图的一行审计。
//
// 为什么不直接复用 dispatch.AuditEntry：那是内部结构，没有 JSON tag，
// 且带 time.Duration / DenyLayer 这些不适合直接喂给前端的类型。这里按
// 展示需要摊平成小驼峰字段，前端不用再猜字段名。
type AuditRow struct {
	ID            int64  `json:"id"`
	At            string `json:"at"`
	ActorUserID   string `json:"actorUserId"`
	TokenID       string `json:"tokenId"`
	MachineID     string `json:"machineId"`
	Module        string `json:"module"`
	Tool          string `json:"tool"`
	ParamsSummary string `json:"paramsSummary"`
	ApprovalID    string `json:"approvalId"`
	DenyLayer     string `json:"denyLayer"`
	ResultCode    string `json:"resultCode"`
	DurationMS    int64  `json:"durationMs"`
	BytesOut      int    `json:"bytesOut"`
}

// AuditFilter 是审计列表的过滤条件。MachineIDs 为 nil 表示不按机器过滤；
// 非 nil 的空切片表示没有匹配的机器（直接返回空列表）。
type AuditFilter struct {
	Limit      int
	From       time.Time
	To         time.Time
	MachineIDs []string
}

// ListAudit 返回最近的审计记录，倒序。
//
// limit 不合法时回落到默认值而不是报错：控制台是只读视图，参数写坏
// 不该让整页拿不到数据。上限截断是为了防止一次拉爆内存。
func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditRow, error) {
	return s.ListAuditFiltered(ctx, AuditFilter{Limit: limit})
}

// ListAuditFiltered 按时间范围与机器集合过滤审计记录，倒序。
func (s *Store) ListAuditFiltered(ctx context.Context, f AuditFilter) ([]AuditRow, error) {
	if f.MachineIDs != nil && len(f.MachineIDs) == 0 {
		return []AuditRow{}, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}

	q := `
		SELECT id, ts, actor_user_id, token_id, COALESCE(machine_id, ''),
		       module, tool, params_summary, COALESCE(approval_id, ''),
		       COALESCE(deny_layer, ''), result_code, duration_ms, bytes_out
		FROM audit WHERE 1=1`
	args := []any{}
	if !f.From.IsZero() {
		q += ` AND julianday(ts) >= julianday(?)`
		args = append(args, f.From.UTC().Format(time.RFC3339Nano))
	}
	if !f.To.IsZero() {
		q += ` AND julianday(ts) <= julianday(?)`
		args = append(args, f.To.UTC().Format(time.RFC3339Nano))
	}
	if f.MachineIDs != nil {
		ph := make([]string, len(f.MachineIDs))
		for i := range f.MachineIDs {
			ph[i] = "?"
			args = append(args, f.MachineIDs[i])
		}
		q += ` AND COALESCE(machine_id, '') IN (` + strings.Join(ph, ",") + `)`
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 读审计失败: %w", err)
	}
	defer rows.Close()

	out := []AuditRow{}
	for rows.Next() {
		var r AuditRow
		if err := rows.Scan(&r.ID, &r.At, &r.ActorUserID, &r.TokenID, &r.MachineID,
			&r.Module, &r.Tool, &r.ParamsSummary, &r.ApprovalID, &r.DenyLayer,
			&r.ResultCode, &r.DurationMS, &r.BytesOut); err != nil {
			return nil, fmt.Errorf("store: 读审计失败: %w", err)
		}
		// 库里存的是 RFC3339Nano；统一成 RFC3339 方便前端按固定格式显示。
		if t, err := time.Parse(time.RFC3339Nano, r.At); err == nil {
			r.At = t.UTC().Format(time.RFC3339)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读审计失败: %w", err)
	}
	return out, nil
}
