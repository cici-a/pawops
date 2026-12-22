package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"paw/internal/proto"
)

// MachineTagRow 是按标签筛出来的主机视图。
type MachineTagRow struct {
	MachineID    string `json:"machineId"`
	HostIP       string `json:"hostIp"`
	Platform     string `json:"platform"`
	AgentVersion string `json:"agentVersion"`
	Tag          string `json:"tag"`
	Detail       string `json:"detail"`
	UpdatedAt    string `json:"updatedAt"`
	LastSeenAt   string `json:"lastSeenAt"`
}

// ReplaceMachineTags 用一次心跳上报的标签整体替换某台主机的标签。
// 空切片表示清空：探测失败或失去权限时不能保留旧标签。
func (s *Store) ReplaceMachineTags(ctx context.Context, machineID string, tags []proto.MachineTag) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 更新主机标签开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM machine_tags WHERE machine_id = ?`, machineID); err != nil {
		return fmt.Errorf("store: 清理主机标签失败: %w", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, t := range tags {
		detail := t.Detail
		if detail == "" {
			detail = "{}"
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO machine_tags (machine_id, tag, detail, updated_at) VALUES (?, ?, ?, ?)`,
			machineID, t.Tag, detail, now); err != nil {
			return fmt.Errorf("store: 写主机标签失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 提交主机标签失败: %w", err)
	}
	return nil
}

// MachineHasTag 判断主机当前是否带某个标签。
func (s *Store) MachineHasTag(ctx context.Context, machineID, tag string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx,
		`SELECT 1 FROM machine_tags WHERE machine_id = ? AND tag = ?`, machineID, tag).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: 查主机标签失败: %w", err)
	}
	return true, nil
}

// ListMachineTags 列一台主机当前的全部标签。
func (s *Store) ListMachineTags(ctx context.Context, machineID string) ([]proto.MachineTag, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT tag, detail FROM machine_tags WHERE machine_id = ? ORDER BY tag`, machineID)
	if err != nil {
		return nil, fmt.Errorf("store: 列主机标签失败: %w", err)
	}
	defer rows.Close()
	out := []proto.MachineTag{}
	for rows.Next() {
		var t proto.MachineTag
		if err := rows.Scan(&t.Tag, &t.Detail); err != nil {
			return nil, fmt.Errorf("store: 读主机标签失败: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读主机标签失败: %w", err)
	}
	return out, nil
}

// ListMachinesByTag 列出带指定标签的主机，按 machine_id 排序。
func (s *Store) ListMachinesByTag(ctx context.Context, tag string) ([]MachineTagRow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT m.machine_id, COALESCE(m.host_ip, ''), m.platform, m.agent_version,
		       t.tag, t.detail, t.updated_at, COALESCE(m.last_seen_at, '')
		FROM machine_tags t
		JOIN machines m ON m.machine_id = t.machine_id
		WHERE t.tag = ?
		ORDER BY m.machine_id`, tag)
	if err != nil {
		return nil, fmt.Errorf("store: 按标签列主机失败: %w", err)
	}
	defer rows.Close()
	out := []MachineTagRow{}
	for rows.Next() {
		var r MachineTagRow
		if err := rows.Scan(&r.MachineID, &r.HostIP, &r.Platform, &r.AgentVersion,
			&r.Tag, &r.Detail, &r.UpdatedAt, &r.LastSeenAt); err != nil {
			return nil, fmt.Errorf("store: 读标签主机失败: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读标签主机失败: %w", err)
	}
	return out, nil
}
