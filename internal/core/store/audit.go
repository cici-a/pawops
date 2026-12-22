package store

import (
	"context"
	"fmt"
	"time"

	"paw/internal/core/dispatch"
	"paw/internal/module"
)

// InsertAudit 追加一条审计记录。
//
// 只插入，不更新，不删除。清理靠按时间归档，不是 DELETE——审计能改就等于没有。
func (s *Store) InsertAudit(ctx context.Context, e dispatch.AuditEntry) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit
			(ts, actor_user_id, token_id, machine_id, module, tool,
			 params_summary, deny_layer, result_code, duration_ms, bytes_out, approval_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.At.UTC().Format(time.RFC3339Nano),
		e.ActorUserID,
		e.TokenID,
		nullIfEmpty(e.MachineID),
		e.Module,
		e.Tool,
		e.ParamsSummary,
		nullIfEmpty(string(e.DenyLayer)),
		e.ResultCode,
		e.Duration.Milliseconds(),
		e.BytesOut,
		nullIfEmpty(e.ApprovalID),
	)
	if err != nil {
		return fmt.Errorf("store: 写审计失败: %w", err)
	}
	return nil
}

// AuditCount 返回审计条数，供测试与自检使用。
func (s *Store) AuditCount(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM audit`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: 查审计条数失败: %w", err)
	}
	return n, nil
}

// RecentAudit 取最近 n 条审计，供测试与自检使用。
func (s *Store) RecentAudit(ctx context.Context, n int) ([]dispatch.AuditEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT ts, actor_user_id, token_id, COALESCE(machine_id,''), module, tool,
		       params_summary, COALESCE(deny_layer,''), result_code, duration_ms, bytes_out
		FROM audit ORDER BY id DESC LIMIT ?`, n)
	if err != nil {
		return nil, fmt.Errorf("store: 读审计失败: %w", err)
	}
	defer rows.Close()

	var out []dispatch.AuditEntry
	for rows.Next() {
		var (
			ts, actor, tokenID, machineID, mod, tool string
			summary, denyLayer, code                 string
			durationMS                               int64
			bytesOut                                 int
		)
		if err := rows.Scan(&ts, &actor, &tokenID, &machineID, &mod, &tool,
			&summary, &denyLayer, &code, &durationMS, &bytesOut); err != nil {
			return nil, fmt.Errorf("store: 读审计失败: %w", err)
		}

		at, _ := time.Parse(time.RFC3339Nano, ts)
		out = append(out, dispatch.AuditEntry{
			At:            at,
			ActorUserID:   actor,
			TokenID:       tokenID,
			MachineID:     machineID,
			Module:        mod,
			Tool:          tool,
			ParamsSummary: summary,
			DenyLayer:     denyLayerOf(denyLayer),
			ResultCode:    code,
			Duration:      time.Duration(durationMS) * time.Millisecond,
			BytesOut:      bytesOut,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读审计失败: %w", err)
	}
	return out, nil
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func denyLayerOf(s string) module.DenyLayer {
	if s == "" {
		return ""
	}
	return module.DenyLayer(s)
}
