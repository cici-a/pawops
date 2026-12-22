package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// User 是 users 表里的一行，连同它的权限上限。
type User struct {
	UserID             string    `json:"userId"`
	Name               string    `json:"name"`
	Scopes             []string  `json:"scopes"`
	RoleID             string    `json:"roleId"`
	RoleIDs            []string  `json:"roleIds"`
	PasswordHash       string    `json:"-"`
	MustChangePassword bool      `json:"mustChangePassword"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
	LastLoginAt        time.Time `json:"lastLoginAt"`
	Disabled           bool      `json:"disabled"`
}

// CreateUser 建一个用户并写入它的权限上限。
//
// 权限上限是用户能拥有的最大权限集合；任何 token 的 scope 都必须是它的子集。
func (s *Store) CreateUser(ctx context.Context, userID, name string, scopes []string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("store: userId 不能为空")
	}
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("store: name 不能为空")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 建用户开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (user_id, name, created_at) VALUES (?, ?, ?)`,
		userID, name, time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("store: 插入用户失败: %w", err)
	}

	for _, sc := range dedupeSorted(scopes) {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO user_scopes (user_id, scope) VALUES (?, ?)`,
			userID, sc); err != nil {
			return fmt.Errorf("store: 写用户权限 %q 失败: %w", sc, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 建用户提交失败: %w", err)
	}
	return nil
}

// UserByID 查一个用户。不存在返回 (零值, false, nil)。
func (s *Store) UserByID(ctx context.Context, userID string) (User, bool, error) {
	var (
		u           User
		createdAt   string
		updatedAt   string
		lastLoginAt string
		mustChange  int
		disabledAt  sql.NullString
	)

	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, name, role_id, password_hash, must_change_password, created_at, updated_at, last_login_at, disabled_at
		 FROM users WHERE user_id = ?`, userID,
	).Scan(&u.UserID, &u.Name, &u.RoleID, &u.PasswordHash, &mustChange, &createdAt, &updatedAt, &lastLoginAt, &disabledAt)

	if errors.Is(err, sql.ErrNoRows) {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, fmt.Errorf("store: 查用户失败: %w", err)
	}

	u.Disabled = disabledAt.Valid && disabledAt.String != ""
	u.MustChangePassword = mustChange != 0
	if t, err := time.Parse(time.RFC3339, createdAt); err == nil {
		u.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339, updatedAt); err == nil {
		u.UpdatedAt = t
	}
	if t, err := time.Parse(time.RFC3339, lastLoginAt); err == nil {
		u.LastLoginAt = t
	}

	scopes, err := s.userScopes(ctx, userID)
	if err != nil {
		return User{}, false, err
	}
	u.Scopes = scopes
	roleIDs, err := s.UserRoleIDs(ctx, userID)
	if err != nil {
		return User{}, false, err
	}
	u.RoleIDs = roleIDs

	return u, true, nil
}

// ListUsers 返回全部用户，按 userId 排序。
func (s *Store) ListUsers(ctx context.Context) ([]User, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT user_id, name, role_id, must_change_password, created_at, updated_at, last_login_at, disabled_at
		 FROM users ORDER BY user_id`)
	if err != nil {
		return nil, fmt.Errorf("store: 列用户失败: %w", err)
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		var (
			u           User
			createdAt   string
			updatedAt   string
			lastLoginAt string
			mustChange  int
			disabledAt  sql.NullString
		)
		if err := rows.Scan(&u.UserID, &u.Name, &u.RoleID, &mustChange, &createdAt, &updatedAt, &lastLoginAt, &disabledAt); err != nil {
			return nil, fmt.Errorf("store: 读用户失败: %w", err)
		}
		u.Disabled = disabledAt.Valid && disabledAt.String != ""
		u.MustChangePassword = mustChange != 0
		if t, err := time.Parse(time.RFC3339, createdAt); err == nil {
			u.CreatedAt = t
		}
		if t, err := time.Parse(time.RFC3339, updatedAt); err == nil {
			u.UpdatedAt = t
		}
		if t, err := time.Parse(time.RFC3339, lastLoginAt); err == nil {
			u.LastLoginAt = t
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读用户失败: %w", err)
	}

	for i := range out {
		scopes, err := s.userScopes(ctx, out[i].UserID)
		if err != nil {
			return nil, err
		}
		out[i].Scopes = scopes
		roleIDs, err := s.UserRoleIDs(ctx, out[i].UserID)
		if err != nil {
			return nil, err
		}
		out[i].RoleIDs = roleIDs
	}
	return out, nil
}

// SetUserScopes 整体替换一个用户的权限上限。
func (s *Store) SetUserScopes(ctx context.Context, userID string, scopes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 改权限开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `DELETE FROM user_scopes WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: 清旧权限失败: %w", err)
	}
	for _, sc := range dedupeSorted(scopes) {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO user_scopes (user_id, scope) VALUES (?, ?)`,
			userID, sc); err != nil {
			return fmt.Errorf("store: 写权限 %q 失败: %w", sc, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 改权限提交失败: %w", err)
	}
	return nil
}

// userScopes 读一个用户的权限上限。没有记录返回空切片，不报错——
// 空权限上限意味着全部拒绝，由 dispatch 处理。
func (s *Store) userScopes(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT scope FROM user_scopes WHERE user_id = ? ORDER BY scope`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 读用户权限失败: %w", err)
	}
	defer rows.Close()

	out := []string{}
	for rows.Next() {
		var sc string
		if err := rows.Scan(&sc); err != nil {
			return nil, fmt.Errorf("store: 读用户权限失败: %w", err)
		}
		out = append(out, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读用户权限失败: %w", err)
	}
	return out, nil
}

// tokenScopes 读一个 token 的 scope。没有记录返回空切片。
func (s *Store) tokenScopes(ctx context.Context, tokenID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT scope FROM token_scopes WHERE token_id = ? ORDER BY scope`, tokenID)
	if err != nil {
		return nil, fmt.Errorf("store: 读 token 权限失败: %w", err)
	}
	defer rows.Close()

	out := []string{}
	for rows.Next() {
		var sc string
		if err := rows.Scan(&sc); err != nil {
			return nil, fmt.Errorf("store: 读 token 权限失败: %w", err)
		}
		out = append(out, sc)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读 token 权限失败: %w", err)
	}
	return out, nil
}

func dedupeSorted(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
