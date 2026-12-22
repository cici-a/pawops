package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// ScriptRow 是 scripts 表里的一行。
type ScriptRow struct {
	ID             string
	MachineID      string
	Name           string
	Path           string
	Content        string
	SHA256         string
	Classification string
	Origin         string
	Description    string
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// ListScripts 列出脚本（可按机器过滤），按 machine_id, name 排序。
func (s *Store) ListScripts(ctx context.Context, machineID string) ([]ScriptRow, error) {
	q := `SELECT id, machine_id, name, path, content, sha256, classification, origin,
	             description, created_at, updated_at FROM scripts`
	args := []any{}
	if machineID != "" {
		q += ` WHERE machine_id = ?`
		args = append(args, machineID)
	}
	q += ` ORDER BY machine_id, name`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列脚本失败: %w", err)
	}
	defer rows.Close()

	var out []ScriptRow
	for rows.Next() {
		r, err := scanScript(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 读脚本失败: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读脚本失败: %w", err)
	}
	return out, nil
}

// ScriptByID 查一个脚本。
func (s *Store) ScriptByID(ctx context.Context, id string) (ScriptRow, bool, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, machine_id, name, path, content, sha256, classification, origin,
		       description, created_at, updated_at
		FROM scripts WHERE id = ?`, id)

	r, err := scanScript(row)
	if errors.Is(err, sql.ErrNoRows) {
		return ScriptRow{}, false, nil
	}
	if err != nil {
		return ScriptRow{}, false, fmt.Errorf("store: 读脚本失败: %w", err)
	}
	return r, true, nil
}

// UpsertScript 按 (machine_id, name) 插入或覆盖。
//
// 覆盖时保留原来的 id：脚本的 id 在审批单与审计里被引用，换 id 等于把历史
// 记录指到另一个东西上。
func (s *Store) UpsertScript(ctx context.Context, r ScriptRow) (ScriptRow, error) {
	if r.MachineID == "" || r.Name == "" {
		return ScriptRow{}, errors.New("store: 脚本缺 machineId 或 name")
	}
	if r.ID == "" {
		id, err := newScriptID()
		if err != nil {
			return ScriptRow{}, err
		}
		r.ID = id
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO scripts
			(id, machine_id, name, path, content, sha256, classification, origin,
			 description, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(machine_id, name) DO UPDATE SET
			path           = excluded.path,
			content        = excluded.content,
			sha256         = excluded.sha256,
			classification = excluded.classification,
			description    = excluded.description,
			updated_at     = excluded.updated_at`,
		r.ID, r.MachineID, r.Name, r.Path, r.Content, r.SHA256,
		r.Classification, r.Origin, r.Description, now, now); err != nil {
		return ScriptRow{}, fmt.Errorf("store: 写脚本失败: %w", err)
	}

	var id string
	if err := s.db.QueryRowContext(ctx,
		`SELECT id FROM scripts WHERE machine_id = ? AND name = ?`, r.MachineID, r.Name,
	).Scan(&id); err != nil {
		return ScriptRow{}, fmt.Errorf("store: 回读脚本失败: %w", err)
	}

	got, _, err := s.ScriptByID(ctx, id)
	if err != nil {
		return ScriptRow{}, err
	}
	return got, nil
}

// DeleteScript 删除一个脚本。
func (s *Store) DeleteScript(ctx context.Context, id string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM scripts WHERE id = ?`, id); err != nil {
		return fmt.Errorf("store: 删脚本失败: %w", err)
	}
	return nil
}

type scriptScanner interface {
	Scan(dest ...any) error
}

func scanScript(sc scriptScanner) (ScriptRow, error) {
	var (
		r         ScriptRow
		createdAt string
		updatedAt string
	)
	if err := sc.Scan(&r.ID, &r.MachineID, &r.Name, &r.Path, &r.Content, &r.SHA256,
		&r.Classification, &r.Origin, &r.Description, &createdAt, &updatedAt); err != nil {
		return ScriptRow{}, err
	}
	if t, err := time.Parse(time.RFC3339, createdAt); err == nil {
		r.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339, updatedAt); err == nil {
		r.UpdatedAt = t
	}
	return r, nil
}

func newScriptID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("store: 生成脚本 id 失败: %w", err)
	}
	return "scr_" + hex.EncodeToString(buf), nil
}
