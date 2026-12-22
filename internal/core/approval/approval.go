// Package approval 是危险操作的两步审批状态机。
//
// 状态机：
//
//	pending ──approve──> approved ──claim──> executing ──> succeeded / failed
//	   │                    │
//	   ├──reject──> rejected│
//	   ├──abandon─> abandoned
//	   └──过期────> expired
//
// 为什么要两步（批准 + 显式 execute）而不是批准即执行：批准的人可能看的是
// 十分钟前的现场；显式 execute 让"什么时候真的动"由发起方决定，也让
// "批准了但没执行"成为一个可观察的状态。
//
// 一次性 nonce：claim 用 UPDATE ... WHERE state='approved' AND nonce_used=0
// 原子占用。同一张单 execute 两次，第二次必然失败——这是并发下唯一靠得住
// 的做法，先 SELECT 再 UPDATE 会有竞态。
package approval

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"paw/internal/core/store"
)

// State 是审批单的状态。
type State string

const (
	Pending   State = "pending"
	Approved  State = "approved"
	Rejected  State = "rejected"
	Executing State = "executing"
	Succeeded State = "succeeded"
	Failed    State = "failed"
	Expired   State = "expired"
	Abandoned State = "abandoned"
)

// TTL 是审批单的默认有效期。
const TTL = 30 * time.Minute

// Request 是创建一张审批单需要的信息。
type Request struct {
	TokenID   string
	UserID    string
	MachineID string
	Tool      string
	Args      []byte
	TTL       time.Duration
}

// Approval 是一张审批单。
type Approval struct {
	ID         string    `json:"approvalId"`
	TokenID    string    `json:"tokenId"`
	UserID     string    `json:"userId"`
	MachineID  string    `json:"machineId"`
	Tool       string    `json:"tool"`
	Args       string    `json:"args"`
	ArgsHash   string    `json:"argsHash"`
	State      State     `json:"state"`
	CreatedAt  time.Time `json:"createdAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	DecidedAt  time.Time `json:"decidedAt,omitempty"`
	DecidedBy  string    `json:"decidedBy,omitempty"`
	NonceUsed  bool      `json:"nonceUsed"`
	Result     string    `json:"result,omitempty"`
	FinishedAt time.Time `json:"finishedAt,omitempty"`
}

// HashArgs 计算参数指纹。
func HashArgs(args []byte) string {
	sum := sha256.Sum256(args)
	return hex.EncodeToString(sum[:])
}

// Store 是审批单的持久化实现。
type Store struct {
	st *store.Store
}

// New 构造 Store。
func New(st *store.Store) (*Store, error) {
	if st == nil {
		return nil, errors.New("approval: 缺 Store")
	}
	return &Store{st: st}, nil
}

// Create 建一张 pending 单，返回单号。
func (s *Store) Create(ctx context.Context, req Request) (string, error) {
	if req.TokenID == "" || req.UserID == "" || req.Tool == "" {
		return "", errors.New("approval: tokenId / userId / tool 都不能为空")
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = TTL
	}

	id, err := newID()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()

	if _, err := s.st.DB().ExecContext(ctx, `
		INSERT INTO approvals
			(id, token_id, user_id, machine_id, tool, args, args_hash, state, created_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, req.TokenID, req.UserID, req.MachineID, req.Tool, string(req.Args),
		HashArgs(req.Args), string(Pending),
		now.Format(time.RFC3339), now.Add(ttl).Format(time.RFC3339)); err != nil {
		return "", fmt.Errorf("approval: 建单失败: %w", err)
	}
	return id, nil
}

// Get 查一张单。过期未决的单在这里就地转成 expired；列表查询与后台定时清理也会处理。
func (s *Store) Get(ctx context.Context, id string) (Approval, bool, error) {
	a, ok, err := s.load(ctx, id)
	if err != nil || !ok {
		return Approval{}, ok, err
	}
	if (a.State == Pending || a.State == Approved) && time.Now().After(a.ExpiresAt) {
		if err := s.markExpired(ctx, id); err == nil {
			a.State = Expired
		}
	}
	return a, true, nil
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	out := make([]byte, 0, n*2-1)
	for i := 0; i < n; i++ {
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, '?')
	}
	return string(out)
}

// ListFilter 是审批单列表的过滤条件。MachineIDs 为 nil 表示不按机器过滤；
// 非 nil 的空切片表示没有匹配的机器（直接返回空列表）。
type ListFilter struct {
	UserID     string
	State      State
	From       time.Time
	To         time.Time
	MachineIDs []string
	Limit      int
}

// List 列审批单。state 为空表示全部。按创建时间倒序。
func (s *Store) List(ctx context.Context, userID string, state State, limit int) ([]Approval, error) {
	return s.ListFiltered(ctx, ListFilter{UserID: userID, State: state, Limit: limit})
}

// ListFiltered 按时间范围、机器集合与状态列审批单。时间比较用 julianday，
// 避免 RFC3339 文本在有无小数秒时按字符串比较出错。
func (s *Store) ListFiltered(ctx context.Context, f ListFilter) ([]Approval, error) {
	if _, err := s.Expire(ctx, time.Now()); err != nil {
		return nil, err
	}
	if f.MachineIDs != nil && len(f.MachineIDs) == 0 {
		return []Approval{}, nil
	}
	q := `SELECT id, token_id, user_id, machine_id, tool, args, args_hash, state,
	             created_at, expires_at, decided_at, decided_by, nonce_used, result, finished_at
	      FROM approvals WHERE 1=1`
	args := []any{}
	if f.UserID != "" {
		q += ` AND user_id = ?`
		args = append(args, f.UserID)
	}
	if f.State != "" {
		q += ` AND state = ?`
		args = append(args, string(f.State))
	}
	if !f.From.IsZero() {
		q += ` AND julianday(created_at) >= julianday(?)`
		args = append(args, f.From.UTC().Format(time.RFC3339Nano))
	}
	if !f.To.IsZero() {
		q += ` AND julianday(created_at) <= julianday(?)`
		args = append(args, f.To.UTC().Format(time.RFC3339Nano))
	}
	if f.MachineIDs != nil {
		q += ` AND machine_id IN (` + placeholders(len(f.MachineIDs)) + `)`
		for _, id := range f.MachineIDs {
			args = append(args, id)
		}
	}
	q += ` ORDER BY created_at DESC, id`
	if f.Limit > 0 {
		q += ` LIMIT ?`
		args = append(args, f.Limit)
	}

	rows, err := s.st.DB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("approval: 列单失败: %w", err)
	}
	defer rows.Close()

	var out []Approval
	for rows.Next() {
		a, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("approval: 读单失败: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("approval: 读单失败: %w", err)
	}
	return out, nil
}

// Approve 批准一张 pending 单。只有 pending 且未过期的单能批。
func (s *Store) Approve(ctx context.Context, id, by string) error {
	return s.decide(ctx, id, Approved, by)
}

// Reject 拒绝一张 pending 单。
func (s *Store) Reject(ctx context.Context, id, by string) error {
	return s.decide(ctx, id, Rejected, by)
}

func (s *Store) decide(ctx context.Context, id string, to State, by string) error {
	a, ok, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("approval: 审批单 %s 不存在", id)
	}
	if a.State != Pending {
		return fmt.Errorf("approval: 审批单 %s 当前是 %s，只有 pending 能改成 %s", id, a.State, to)
	}
	if time.Now().After(a.ExpiresAt) {
		return fmt.Errorf("approval: 审批单 %s 已过期", id)
	}

	res, err := s.st.DB().ExecContext(ctx, `
		UPDATE approvals SET state = ?, decided_at = ?, decided_by = ?
		WHERE id = ? AND state = ?`,
		string(to), time.Now().UTC().Format(time.RFC3339), by, id, string(Pending))
	if err != nil {
		return fmt.Errorf("approval: 改状态失败: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("approval: 审批单 %s 状态已变化，请重试", id)
	}
	return nil
}

// Claim 占用一张已批准的单：approved → executing，同时用掉一次性 nonce。
//
// 返回 false 表示这张单不能被占用（状态不对、已过期、或已被用过）。
func (s *Store) Claim(ctx context.Context, id string) (bool, error) {
	now := time.Now().UTC().Format(time.RFC3339)

	res, err := s.st.DB().ExecContext(ctx, `
		UPDATE approvals SET state = ?, nonce_used = 1
		WHERE id = ? AND state = ? AND nonce_used = 0 AND expires_at > ?`,
		string(Executing), id, string(Approved), now)
	if err != nil {
		return false, fmt.Errorf("approval: 占用审批单失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// Finish 结束一张正在执行的单。
func (s *Store) Finish(ctx context.Context, id string, ok bool, result string) error {
	to := Succeeded
	if !ok {
		to = Failed
	}
	_, err := s.st.DB().ExecContext(ctx, `
		UPDATE approvals SET state = ?, result = ?, finished_at = ? WHERE id = ?`,
		string(to), result, time.Now().UTC().Format(time.RFC3339), id)
	if err != nil {
		return fmt.Errorf("approval: 结束审批单失败: %w", err)
	}
	return nil
}

// Abandon 放弃一张未决或已批准但未执行的单。
func (s *Store) Abandon(ctx context.Context, id string) error {
	res, err := s.st.DB().ExecContext(ctx, `
		UPDATE approvals SET state = ?, finished_at = ?
		WHERE id = ? AND state IN (?, ?) AND nonce_used = 0`,
		string(Abandoned), time.Now().UTC().Format(time.RFC3339),
		id, string(Pending), string(Approved))
	if err != nil {
		return fmt.Errorf("approval: 放弃审批单失败: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("approval: 审批单 %s 当前状态不能放弃（已执行或已终结）", id)
	}
	return nil
}

// Expire 把过期未决的单批量标记为 expired，返回处理条数。
func (s *Store) Expire(ctx context.Context, now time.Time) (int, error) {
	res, err := s.st.DB().ExecContext(ctx, `
		UPDATE approvals SET state = ?
		WHERE state IN (?, ?) AND expires_at <= ?`,
		string(Expired), string(Pending), string(Approved), now.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, fmt.Errorf("approval: 清理过期单失败: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

func (s *Store) markExpired(ctx context.Context, id string) error {
	_, err := s.st.DB().ExecContext(ctx,
		`UPDATE approvals SET state = ? WHERE id = ? AND state IN (?, ?)`,
		string(Expired), id, string(Pending), string(Approved))
	return err
}

func (s *Store) load(ctx context.Context, id string) (Approval, bool, error) {
	row := s.st.DB().QueryRowContext(ctx, `
		SELECT id, token_id, user_id, machine_id, tool, args, args_hash, state,
		       created_at, expires_at, decided_at, decided_by, nonce_used, result, finished_at
		FROM approvals WHERE id = ?`, id)

	a, err := scan(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, false, nil
	}
	if err != nil {
		return Approval{}, false, fmt.Errorf("approval: 读单失败: %w", err)
	}
	return a, true, nil
}

type scanner interface {
	Scan(dest ...any) error
}

func scan(sc scanner) (Approval, error) {
	var (
		a          Approval
		state      string
		createdAt  string
		expiresAt  string
		decidedAt  sql.NullString
		decidedBy  sql.NullString
		nonceUsed  int
		result     sql.NullString
		finishedAt sql.NullString
	)

	if err := sc.Scan(&a.ID, &a.TokenID, &a.UserID, &a.MachineID, &a.Tool, &a.Args,
		&a.ArgsHash, &state, &createdAt, &expiresAt, &decidedAt, &decidedBy,
		&nonceUsed, &result, &finishedAt); err != nil {
		return Approval{}, err
	}

	a.State = State(state)
	a.NonceUsed = nonceUsed != 0
	a.Result = result.String
	a.DecidedBy = decidedBy.String

	if t, err := time.Parse(time.RFC3339, createdAt); err == nil {
		a.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339, expiresAt); err == nil {
		a.ExpiresAt = t
	}
	if decidedAt.Valid {
		if t, err := time.Parse(time.RFC3339, decidedAt.String); err == nil {
			a.DecidedAt = t
		}
	}
	if finishedAt.Valid {
		if t, err := time.Parse(time.RFC3339, finishedAt.String); err == nil {
			a.FinishedAt = t
		}
	}
	return a, nil
}

func newID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("approval: 生成单号失败: %w", err)
	}
	return "apr_" + hex.EncodeToString(buf), nil
}
