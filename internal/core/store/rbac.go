package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"paw/internal/core/rbac"
	"paw/internal/module"
)

// Role 是一个角色及其菜单权限。
type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Enabled     bool      `json:"enabled"`
	Perms       []string  `json:"perms"`
	UserCount   int       `json:"userCount"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

// CreateRole 建角色。
func (s *Store) CreateRole(ctx context.Context, id, name, description string, enabled bool, perms []string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(name) == "" {
		return errors.New("store: 角色 id 与名称不能为空")
	}
	clean, ok := rbac.CleanPerms(perms)
	if !ok {
		return errors.New("store: 角色权限含非法项")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 建角色开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := nowUTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO roles (id, name, description, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, name, description, boolInt(enabled), now, now); err != nil {
		return fmt.Errorf("store: 插入角色失败: %w", err)
	}
	for _, p := range clean {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO role_permissions (role_id, perm) VALUES (?, ?)`, id, p); err != nil {
			return fmt.Errorf("store: 写角色权限失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 建角色提交失败: %w", err)
	}
	return nil
}

// UpdateRole 修改角色与权限。
func (s *Store) UpdateRole(ctx context.Context, id, name, description string, enabled bool, perms []string) error {
	clean, ok := rbac.CleanPerms(perms)
	if !ok {
		return errors.New("store: 角色权限含非法项")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 改角色开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`UPDATE roles SET name = ?, description = ?, enabled = ?, updated_at = ? WHERE id = ?`,
		name, description, boolInt(enabled), nowUTC(), id)
	if err != nil {
		return fmt.Errorf("store: 更新角色失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: 角色 %s 不存在", id)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = ?`, id); err != nil {
		return fmt.Errorf("store: 清理角色权限失败: %w", err)
	}
	for _, p := range clean {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO role_permissions (role_id, perm) VALUES (?, ?)`, id, p); err != nil {
			return fmt.Errorf("store: 写角色权限失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 改角色提交失败: %w", err)
	}
	return nil
}

// DeleteRole 删除角色；被账号引用时拒绝。
func (s *Store) DeleteRole(ctx context.Context, id string) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE role_id = ?`, id).Scan(&n); err != nil {
		return fmt.Errorf("store: 查角色引用失败: %w", err)
	}
	if n == 0 {
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role_id = ?`, id).Scan(&n)
	}
	if n > 0 {
		return fmt.Errorf("角色仍被 %d 个账号使用，请先改绑", n)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: 删除角色失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("角色 %s 不存在", id)
	}
	return nil
}

// GetRole 查角色。
func (s *Store) GetRole(ctx context.Context, id string) (Role, bool, error) {
	var (
		r         Role
		enabled   int
		createdAt string
		updatedAt string
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, description, enabled, created_at, updated_at FROM roles WHERE id = ?`, id).
		Scan(&r.ID, &r.Name, &r.Description, &enabled, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Role{}, false, nil
	}
	if err != nil {
		return Role{}, false, fmt.Errorf("store: 查角色失败: %w", err)
	}
	r.Enabled = enabled != 0
	if t, err := time.Parse(time.RFC3339, createdAt); err == nil {
		r.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339, updatedAt); err == nil {
		r.UpdatedAt = t
	}
	perms, err := s.rolePerms(ctx, id)
	if err != nil {
		return Role{}, false, err
	}
	r.Perms = perms
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE role_id = ?`, id).Scan(&r.UserCount)
	return r, true, nil
}

func (s *Store) rolePerms(ctx context.Context, roleID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT perm FROM role_permissions WHERE role_id = ? ORDER BY perm`, roleID)
	if err != nil {
		return nil, fmt.Errorf("store: 读角色权限失败: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("store: 读角色权限失败: %w", err)
		}
		out = append(out, p)
	}
	if out == nil {
		out = []string{}
	}
	return out, rows.Err()
}

// ListRoles 返回全部角色。
func (s *Store) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, description, enabled, created_at, updated_at FROM roles ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("store: 列角色失败: %w", err)
	}
	var out []Role
	for rows.Next() {
		var (
			r         Role
			enabled   int
			createdAt string
			updatedAt string
		)
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &enabled, &createdAt, &updatedAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: 读角色失败: %w", err)
		}
		r.Enabled = enabled != 0
		if t, err := time.Parse(time.RFC3339, createdAt); err == nil {
			r.CreatedAt = t
		}
		if t, err := time.Parse(time.RFC3339, updatedAt); err == nil {
			r.UpdatedAt = t
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("store: 读角色失败: %w", err)
	}
	rows.Close()
	if out == nil {
		out = []Role{}
	}
	for i := range out {
		perms, err := s.rolePerms(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Perms = perms
		_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE role_id = ?`, out[i].ID).Scan(&out[i].UserCount)
	}
	return out, nil
}

// normalizeRoleIDs 去重、去空白并排序。
func normalizeRoleIDs(roleIDs []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(roleIDs))
	for _, id := range roleIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// validateRoleIDs 校验角色存在。
func (s *Store) validateRoleIDs(ctx context.Context, roleIDs []string) error {
	for _, id := range roleIDs {
		if _, ok, err := s.GetRole(ctx, id); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("store: 角色 %s 不存在", id)
		}
	}
	return nil
}

// UserRoleIDs 返回账号绑定的角色 ID（按 ID 排序）。
func (s *Store) UserRoleIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT role_id FROM user_roles WHERE user_id = ? ORDER BY role_id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: 读账号角色失败: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("store: 读账号角色失败: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// UserHasEnabledRole 判断账号是否至少有一个启用角色；没有任何角色绑定的旧账号返回 true（走旧 user_scopes）。
func (s *Store) UserHasEnabledRole(ctx context.Context, userID string) (bool, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles WHERE user_id = ?`, userID).Scan(&total); err != nil {
		return false, fmt.Errorf("store: 查账号角色失败: %w", err)
	}
	if total == 0 {
		return true, nil
	}
	var enabled int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_id = ? AND r.enabled = 1`, userID).Scan(&enabled); err != nil {
		return false, fmt.Errorf("store: 查账号启用角色失败: %w", err)
	}
	return enabled > 0, nil
}

// CreateAccount 建一个带多个角色和密码哈希的普通账号。
func (s *Store) CreateAccount(ctx context.Context, userID, name string, roleIDs []string, passwordHash string, mustChange bool) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(name) == "" {
		return errors.New("store: userId 与 name 不能为空")
	}
	if userID == rbac.AdminUserID {
		return errors.New("store: 不能创建与内置管理员同名的账号")
	}
	roleIDs = normalizeRoleIDs(roleIDs)
	if len(roleIDs) == 0 {
		return errors.New("store: 账号至少绑定一个角色")
	}
	if err := s.validateRoleIDs(ctx, roleIDs); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 建账号开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := nowUTC()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (user_id, name, role_id, password_hash, must_change_password, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		userID, name, roleIDs[0], passwordHash, boolInt(mustChange), now, now); err != nil {
		return fmt.Errorf("store: 插入账号失败: %w", err)
	}
	for _, rid := range roleIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)`, userID, rid); err != nil {
			return fmt.Errorf("store: 写账号角色失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 建账号提交失败: %w", err)
	}
	return nil
}

// UpdateAccount 修改账号名称、角色集合、首次改密标记。
func (s *Store) UpdateAccount(ctx context.Context, userID, name string, roleIDs []string, mustChange bool) error {
	if userID == rbac.AdminUserID {
		return errors.New("store: 内置管理员账号不可修改")
	}
	roleIDs = normalizeRoleIDs(roleIDs)
	if err := s.validateRoleIDs(ctx, roleIDs); err != nil {
		return err
	}
	first := ""
	if len(roleIDs) > 0 {
		first = roleIDs[0]
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 改账号开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx,
		`UPDATE users SET name = ?, role_id = ?, must_change_password = ?, updated_at = ? WHERE user_id = ?`,
		name, first, boolInt(mustChange), nowUTC(), userID)
	if err != nil {
		return fmt.Errorf("store: 更新账号失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: 账号 %s 不存在", userID)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = ?`, userID); err != nil {
		return fmt.Errorf("store: 清理账号角色失败: %w", err)
	}
	for _, rid := range roleIDs {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO user_roles (user_id, role_id) VALUES (?, ?)`, userID, rid); err != nil {
			return fmt.Errorf("store: 写账号角色失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 改账号提交失败: %w", err)
	}
	return nil
}

// SetUserDisabled 启用/禁用账号。
func (s *Store) SetUserDisabled(ctx context.Context, userID string, disabled bool) error {
	if userID == rbac.AdminUserID {
		return errors.New("store: 内置管理员账号不可禁用")
	}
	var disabledAt any
	if disabled {
		disabledAt = nowUTC()
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET disabled_at = ?, updated_at = ? WHERE user_id = ?`, disabledAt, nowUTC(), userID)
	if err != nil {
		return fmt.Errorf("store: 改账号状态失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: 账号 %s 不存在", userID)
	}
	if disabled {
		_ = s.RevokeUserSessions(ctx, userID)
	}
	return nil
}

// DeleteAccount 删除普通账号并吊销会话与 token。
func (s *Store) DeleteAccount(ctx context.Context, userID string) error {
	if userID == rbac.AdminUserID {
		return errors.New("store: 内置管理员账号不可删除")
	}
	if _, ok, err := s.UserByID(ctx, userID); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("store: 账号 %s 不存在", userID)
	}
	_ = s.RevokeUserSessions(ctx, userID)
	_, _ = s.db.ExecContext(ctx, `UPDATE tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, nowUTC(), userID)
	res, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE user_id = ?`, userID)
	if err != nil {
		return fmt.Errorf("store: 删除账号失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: 账号 %s 不存在", userID)
	}
	return nil
}

// SetUserPassword 更新密码哈希并吊销该账号全部会话。
func (s *Store) SetUserPassword(ctx context.Context, userID, hash string, mustChange bool) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash = ?, must_change_password = ?, updated_at = ? WHERE user_id = ?`,
		hash, boolInt(mustChange), nowUTC(), userID)
	if err != nil {
		return fmt.Errorf("store: 更新密码失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: 账号 %s 不存在", userID)
	}
	_ = s.RevokeUserSessions(ctx, userID)
	return nil
}

// EffectiveMenuPerms 计算账号最大菜单权限：所有启用角色的权限并集。
// 内置管理员拥有全部菜单权限；没有任何角色绑定的旧账号按旧 user_scopes 映射。
func (s *Store) EffectiveMenuPerms(ctx context.Context, userID string) ([]string, error) {
	if userID == rbac.AdminUserID {
		return rbac.AllPerms(), nil
	}
	u, ok, err := s.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !ok || u.Disabled {
		return []string{}, nil
	}
	roleIDs, err := s.UserRoleIDs(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 && u.RoleID != "" {
		roleIDs = []string{u.RoleID}
	}
	if len(roleIDs) == 0 {
		return rbac.PermsForScopes(u.Scopes), nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, rid := range roleIDs {
		role, ok, err := s.GetRole(ctx, rid)
		if err != nil {
			return nil, err
		}
		if !ok || !role.Enabled {
			continue
		}
		for _, p := range role.Perms {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// EffectiveMCPScopes 把账号最大菜单权限展开成 MCP 模块子权限。
// 没有角色绑定的旧账号继续用 user_scopes（过渡兼容）。
func (s *Store) EffectiveMCPScopes(ctx context.Context, userID string) ([]string, error) {
	if userID == rbac.AdminUserID {
		seen := map[string]bool{}
		var out []string
		for _, m := range module.All() {
			for _, sub := range m.SubPerms {
				sc := module.Scope(m.Name, sub)
				if !seen[sc] {
					seen[sc] = true
					out = append(out, sc)
				}
			}
		}
		sort.Strings(out)
		return out, nil
	}
	u, ok, err := s.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if !ok || u.Disabled {
		return []string{}, nil
	}
	roleIDs, err := s.UserRoleIDs(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(roleIDs) == 0 && u.RoleID == "" {
		return u.Scopes, nil
	}
	perms, err := s.EffectiveMenuPerms(ctx, userID)
	if err != nil {
		return nil, err
	}
	return rbac.ScopesForPerms(perms), nil
}

// AdminPasswordHash 读取管理员新哈希；没有记录返回空串。
func (s *Store) AdminPasswordHash(ctx context.Context, userID string) (string, error) {
	var h string
	err := s.db.QueryRowContext(ctx, `SELECT password_hash FROM admin_credentials WHERE user_id = ?`, userID).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("store: 读管理员密码失败: %w", err)
	}
	return h, nil
}

// SetAdminPasswordHash 保存管理员新哈希。
func (s *Store) SetAdminPasswordHash(ctx context.Context, userID, hash string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO admin_credentials (user_id, password_hash, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(user_id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at`,
		userID, hash, nowUTC())
	if err != nil {
		return fmt.Errorf("store: 保存管理员密码失败: %w", err)
	}
	return nil
}

// CreateSession 创建会话，返回 Cookie 明文与过期时间；库里只存哈希。
func (s *Store) CreateSession(ctx context.Context, userID string, ttl time.Duration) (string, time.Time, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", time.Time{}, fmt.Errorf("store: 生成会话失败: %w", err)
	}
	plain := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(plain))
	hash := hex.EncodeToString(sum[:])
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)`,
		hash, userID, now.Format(time.RFC3339), exp.Format(time.RFC3339), now.Format(time.RFC3339))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("store: 写会话失败: %w", err)
	}
	return plain, exp, nil
}

// SessionIdleTimeout 是登录会话的无操作超时时间；超时后会话被吊销。
const SessionIdleTimeout = 4 * time.Hour

// SessionByHash 校验会话，返回用户 ID。过期、吊销或空闲超时返回 false；
// touch 为 true 时刷新 last_seen_at。
func (s *Store) SessionByHash(ctx context.Context, plain string, touch bool) (string, bool, error) {
	if strings.TrimSpace(plain) == "" {
		return "", false, nil
	}
	sum := sha256.Sum256([]byte(plain))
	hash := hex.EncodeToString(sum[:])
	var (
		userID     string
		expiresAt  string
		lastSeenAt string
		revokedAt  sql.NullString
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT user_id, expires_at, last_seen_at, revoked_at FROM sessions WHERE token_hash = ?`, hash).
		Scan(&userID, &expiresAt, &lastSeenAt, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("store: 查会话失败: %w", err)
	}
	if revokedAt.Valid && revokedAt.String != "" {
		return "", false, nil
	}
	now := time.Now().UTC()
	exp, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil || now.After(exp) {
		return "", false, nil
	}
	if lastSeenAt != "" {
		if lastSeen, perr := time.Parse(time.RFC3339, lastSeenAt); perr == nil && now.Sub(lastSeen) > SessionIdleTimeout {
			_, _ = s.db.ExecContext(ctx,
				`UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, nowUTC(), hash)
			return "", false, nil
		}
	}
	if touch {
		_, _ = s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?`, nowUTC(), hash)
	}
	return userID, true, nil
}

// RevokeSession 吊销单个会话。
func (s *Store) RevokeSession(ctx context.Context, plain string) error {
	sum := sha256.Sum256([]byte(plain))
	hash := hex.EncodeToString(sum[:])
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`, nowUTC(), hash)
	return err
}

// RevokeUserSessions 吊销某账号全部会话。
func (s *Store) RevokeUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, nowUTC(), userID)
	return err
}
