package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"paw/internal/proto"
)

// TaskRow 是在途任务的一行。
type TaskRow struct {
	ID         string
	MachineID  string
	Kind       string
	Payload    []byte
	State      string
	DeadlineAt time.Time
	Result     []byte
}

// CreateTask 落一条待下发任务。
func (s *Store) CreateTask(ctx context.Context, id, machineID, kind string, payload []byte, deadline time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tasks (id, machine_id, kind, payload, state, created_at, deadline_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, machineID, kind, string(payload), proto.TaskPending,
		time.Now().UTC().Format(time.RFC3339Nano),
		deadline.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("store: 建任务 %s 失败: %w", id, err)
	}
	return nil
}

// ClaimTask 取走该机器最早的一条待执行任务并标记为 running。
//
// 选取与标记在同一个事务里：不这样的话两台 agent（同一 machineId 重复部署）
// 会同时领到同一条任务，把同一个命令执行两次。
func (s *Store) ClaimTask(ctx context.Context, machineID string, now time.Time) (TaskRow, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TaskRow{}, false, fmt.Errorf("store: 领任务开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		t        TaskRow
		deadline string
		payload  string
	)
	err = tx.QueryRowContext(ctx, `
		SELECT id, machine_id, kind, payload, state, deadline_at
		FROM tasks
		WHERE machine_id = ? AND state = ? AND deadline_at > ?
		ORDER BY created_at
		LIMIT 1`, machineID, proto.TaskPending, now.UTC().Format(time.RFC3339Nano),
	).Scan(&t.ID, &t.MachineID, &t.Kind, &payload, &t.State, &deadline)

	if errors.Is(err, sql.ErrNoRows) {
		return TaskRow{}, false, nil
	}
	if err != nil {
		return TaskRow{}, false, fmt.Errorf("store: 领任务失败: %w", err)
	}

	res, err := tx.ExecContext(ctx,
		`UPDATE tasks SET state = ? WHERE id = ? AND state = ?`,
		proto.TaskRunning, t.ID, proto.TaskPending)
	if err != nil {
		return TaskRow{}, false, fmt.Errorf("store: 标记任务失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// 被别处抢先了，这一轮当作没领到。
		return TaskRow{}, false, nil
	}

	if err := tx.Commit(); err != nil {
		return TaskRow{}, false, fmt.Errorf("store: 领任务提交失败: %w", err)
	}

	t.Payload = []byte(payload)
	t.DeadlineAt, _ = time.Parse(time.RFC3339Nano, deadline)
	return t, true, nil
}

// FinishTask 记录任务终态。已经是终态的不覆盖——节点重报不该改写历史。
func (s *Store) FinishTask(ctx context.Context, id, state string, result []byte) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE tasks SET state = ?, result = ?, finished_at = ?
		WHERE id = ? AND state IN (?, ?)`,
		state, string(result), time.Now().UTC().Format(time.RFC3339Nano),
		id, proto.TaskPending, proto.TaskRunning)
	if err != nil {
		return fmt.Errorf("store: 记录任务结果失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: 任务 %s 不在可结束状态（可能已超时或已结束）", id)
	}
	return nil
}

// TaskByID 读一条任务，供 task.get 使用。
func (s *Store) TaskByID(ctx context.Context, id string) (TaskRow, bool, error) {
	var (
		t        TaskRow
		deadline string
		payload  sql.NullString
		result   sql.NullString
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT id, machine_id, kind, COALESCE(payload,''), state, deadline_at, COALESCE(result,'')
		FROM tasks WHERE id = ?`, id,
	).Scan(&t.ID, &t.MachineID, &t.Kind, &payload, &t.State, &deadline, &result)

	if errors.Is(err, sql.ErrNoRows) {
		return TaskRow{}, false, nil
	}
	if err != nil {
		return TaskRow{}, false, fmt.Errorf("store: 读任务 %s 失败: %w", id, err)
	}

	t.Payload = []byte(payload.String)
	t.Result = []byte(result.String)
	t.DeadlineAt, _ = time.Parse(time.RFC3339Nano, deadline)
	return t, true, nil
}

// ExpireTasks 把过了截止时间还没结束的任务标成 expired，返回处理条数。
//
// 不标的话，节点永远不回来时这些任务会一直是 running，调用方也永远等不到。
func (s *Store) ExpireTasks(ctx context.Context, now time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE tasks SET state = ?, finished_at = ?
		WHERE state IN (?, ?) AND deadline_at <= ?`,
		proto.TaskExpired, now.UTC().Format(time.RFC3339Nano),
		proto.TaskPending, proto.TaskRunning,
		now.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return 0, fmt.Errorf("store: 过期任务失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
