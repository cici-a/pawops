package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/rbac"
)

// TokenByHash 按 SHA-256 查 token。查不到返回 (零值, false, nil)——"没有"
// 不是错误，由调用方决定怎么回。
//
// Scopes 从 token_scopes 读，Ceiling 从 user_scopes 读，都按 token_scopes /
// user_scopes 这两张表来，不回落到 tokens.scopes 的 JSON 列。回落会让
// "迁移没跑"变成"看起来正常，其实权限来源不一致"。
//
// 用户不存在或已被禁用时一律当作无效 token：token 是挂在用户身上的，
// 用户没了它就不该继续能用。
func (s *Store) TokenByHash(ctx context.Context, hash string) (auth.Token, bool, error) {
	var (
		id, userID string
		expiresAt  sql.NullString
		revokedAt  sql.NullString
		permVer    int
		legacy     int
	)

	err := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, expires_at, revoked_at, perm_version, legacy
		FROM tokens
		WHERE hash = ?`, hash,
	).Scan(&id, &userID, &expiresAt, &revokedAt, &permVer, &legacy)

	if errors.Is(err, sql.ErrNoRows) {
		return auth.Token{}, false, nil
	}
	if err != nil {
		return auth.Token{}, false, fmt.Errorf("store: 查 token 失败: %w", err)
	}

	user, ok, err := s.UserByID(ctx, userID)
	if err != nil {
		return auth.Token{}, false, err
	}
	if !ok || user.Disabled {
		return auth.Token{}, false, nil
	}

	var scopes []string
	if permVer >= 2 {
		perms, err := s.tokenPerms(ctx, id)
		if err != nil {
			return auth.Token{}, false, err
		}
		scopes = rbac.ScopesForPerms(perms)
	} else {
		scopes, err = s.tokenScopes(ctx, id)
		if err != nil {
			return auth.Token{}, false, err
		}
	}
	ceiling, err := s.EffectiveMCPScopes(ctx, userID)
	if err != nil {
		return auth.Token{}, false, err
	}

	tok := auth.Token{
		ID:      id,
		UserID:  userID,
		Scopes:  scopes,
		Ceiling: ceiling,
		Revoked: revokedAt.Valid && revokedAt.String != "",
	}
	_ = legacy

	if expiresAt.Valid && expiresAt.String != "" {
		t, err := time.Parse(time.RFC3339, expiresAt.String)
		if err != nil {
			return auth.Token{}, false, fmt.Errorf("store: token %s 的 expires_at 不是 RFC3339: %w", id, err)
		}
		tok.ExpiresAt = t
	}

	return tok, true, nil
}

// CreateToken 插入一条 token。hash 由 auth.Hash 算出，明文不落库。
//
// scopes 同时写 tokens.scopes（JSON 列，过渡期双写）与 token_scopes 表。
// 调用方必须先确认 user 存在且 scopes 是其权限上限的子集。
func (s *Store) CreateToken(ctx context.Context, id, name, prefix, hash string, scopes []string, userID string, expiresAt time.Time) error {
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return fmt.Errorf("store: 序列化 scopes 失败: %w", err)
	}

	var exp any
	if !expiresAt.IsZero() {
		exp = expiresAt.UTC().Format(time.RFC3339)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 插 token 开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO tokens (id, name, prefix, hash, scopes, user_id, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, name, prefix, hash, string(scopesJSON), userID, exp,
		time.Now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("store: 插入 token 失败: %w", err)
	}

	for _, sc := range dedupeSorted(scopes) {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO token_scopes (token_id, scope) VALUES (?, ?)`,
			id, sc); err != nil {
			return fmt.Errorf("store: 写 token 权限 %q 失败: %w", sc, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 插 token 提交失败: %w", err)
	}
	return nil
}

// TokenRow 是 token 列表里的一行。**不含 hash**：列表永远不返回密文。
type TokenRow struct {
	ID          string    `json:"tokenId"`
	Name        string    `json:"name"`
	Prefix      string    `json:"prefix"`
	UserID      string    `json:"userId"`
	UserName    string    `json:"userName,omitempty"`
	Scopes      []string  `json:"scopes"`
	Perms       []string  `json:"perms"`
	PermVersion int       `json:"permVersion"`
	Legacy      bool      `json:"legacy"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"`
	Revoked     bool      `json:"revoked"`
}

// ListTokens 返回全部 token（可按 userID 过滤），按创建时间倒序。
func (s *Store) ListTokens(ctx context.Context, userID string) ([]TokenRow, error) {
	q := `SELECT id, name, prefix, user_id, created_at, expires_at, revoked_at, perm_version, legacy FROM tokens`
	args := []any{}
	if userID != "" {
		q += ` WHERE user_id = ?`
		args = append(args, userID)
	}
	q += ` ORDER BY created_at DESC, id`

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("store: 列 token 失败: %w", err)
	}
	defer rows.Close()

	var out []TokenRow
	for rows.Next() {
		var (
			t         TokenRow
			createdAt string
			expiresAt sql.NullString
			revokedAt sql.NullString
		)
		var legacy int
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.UserID, &createdAt, &expiresAt, &revokedAt, &t.PermVersion, &legacy); err != nil {
			return nil, fmt.Errorf("store: 读 token 失败: %w", err)
		}
		if v, err := time.Parse(time.RFC3339, createdAt); err == nil {
			t.CreatedAt = v
		}
		if expiresAt.Valid && expiresAt.String != "" {
			if v, err := time.Parse(time.RFC3339, expiresAt.String); err == nil {
				t.ExpiresAt = v
			}
		}
		t.Revoked = revokedAt.Valid && revokedAt.String != ""
		t.Legacy = legacy != 0 || t.PermVersion < 2
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 读 token 失败: %w", err)
	}

	for i := range out {
		scopes, err := s.tokenScopes(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Scopes = scopes
		if out[i].PermVersion >= 2 {
			perms, err := s.tokenPerms(ctx, out[i].ID)
			if err != nil {
				return nil, err
			}
			out[i].Perms = perms
		} else {
			out[i].Perms = rbac.PermsForScopes(scopes)
		}
	}
	return out, nil
}

// RevokeToken 吊销一个 token。已经吊销过的不报错，返回 nil（幂等）。
func (s *Store) RevokeToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		time.Now().UTC().Format(time.RFC3339), id)
	if err != nil {
		return fmt.Errorf("store: 吊销 token 失败: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		// 没改动只有两种情况：不存在，或已经吊销。后者幂等；前者要报错。
		var exists int
		err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens WHERE id = ?`, id).Scan(&exists)
		if err != nil {
			return fmt.Errorf("store: 查 token 是否存在失败: %w", err)
		}
		if exists == 0 {
			return fmt.Errorf("store: token %s 不存在", id)
		}
	}
	return nil
}

// tokenPerms 读取新模型 token 的菜单权限。
func (s *Store) tokenPerms(ctx context.Context, tokenID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT perm FROM token_permissions WHERE token_id = ? ORDER BY perm`, tokenID)
	if err != nil {
		return nil, fmt.Errorf("store: 读 token 菜单权限失败: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("store: 读 token 菜单权限失败: %w", err)
		}
		out = append(out, p)
	}
	if out == nil {
		out = []string{}
	}
	return out, rows.Err()
}

// TokenPerms 返回 token 的菜单权限（legacy token 按旧 scope 映射）。
func (s *Store) TokenPerms(ctx context.Context, tokenID string) ([]string, error) {
	var ver int
	err := s.db.QueryRowContext(ctx, `SELECT perm_version FROM tokens WHERE id = ?`, tokenID).Scan(&ver)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("store: token %s 不存在", tokenID)
	}
	if err != nil {
		return nil, fmt.Errorf("store: 读 token 失败: %w", err)
	}
	if ver >= 2 {
		return s.tokenPerms(ctx, tokenID)
	}
	scopes, err := s.tokenScopes(ctx, tokenID)
	if err != nil {
		return nil, err
	}
	return rbac.PermsForScopes(scopes), nil
}

// CreateAccountToken 为账号创建新模型 token：同一事务吊销该账号全部旧 token，
// 新 token 绑定菜单权限并固定一年有效期。
func (s *Store) CreateAccountToken(ctx context.Context, id, name, prefix, hash, userID string, perms []string, expiresAt time.Time) error {
	clean, ok := rbac.CleanPerms(perms)
	if !ok || len(clean) == 0 {
		return fmt.Errorf("store: token 权限不能为空或含非法项")
	}
	scopes := rbac.ScopesForPerms(clean)
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return fmt.Errorf("store: 序列化 scopes 失败: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 建 token 开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := tx.ExecContext(ctx,
		`UPDATE tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, now, userID); err != nil {
		return fmt.Errorf("store: 吊销旧 token 失败: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO tokens (id, name, prefix, hash, scopes, user_id, expires_at, created_at, perm_version, legacy)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 2, 0)`,
		id, name, prefix, hash, string(scopesJSON), userID, expiresAt.UTC().Format(time.RFC3339), now); err != nil {
		return fmt.Errorf("store: 插入 token 失败: %w", err)
	}
	for _, sc := range dedupeSorted(scopes) {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO token_scopes (token_id, scope) VALUES (?, ?)`, id, sc); err != nil {
			return fmt.Errorf("store: 写 token 旧权限失败: %w", err)
		}
	}
	for _, p := range clean {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO token_permissions (token_id, perm) VALUES (?, ?)`, id, p); err != nil {
			return fmt.Errorf("store: 写 token 菜单权限失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 建 token 提交失败: %w", err)
	}
	return nil
}

// UpdateTokenPerms 修改 token 菜单权限；只允许改属于该账号且未吊销的 token。
func (s *Store) UpdateTokenPerms(ctx context.Context, tokenID, userID string, perms []string) error {
	clean, ok := rbac.CleanPerms(perms)
	if !ok || len(clean) == 0 {
		return fmt.Errorf("store: token 权限不能为空或含非法项")
	}
	var owner string
	var revokedAt sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT user_id, revoked_at FROM tokens WHERE id = ?`, tokenID).Scan(&owner, &revokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("store: token %s 不存在", tokenID)
	}
	if err != nil {
		return fmt.Errorf("store: 查 token 失败: %w", err)
	}
	if owner != userID {
		return fmt.Errorf("store: token 不属于当前账号")
	}
	if revokedAt.Valid && revokedAt.String != "" {
		return fmt.Errorf("store: token 已失效")
	}
	scopes := rbac.ScopesForPerms(clean)
	scopesJSON, _ := json.Marshal(scopes)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: 改 token 权限开启事务失败: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE tokens SET scopes = ?, perm_version = 2, legacy = 0 WHERE id = ?`, string(scopesJSON), tokenID); err != nil {
		return fmt.Errorf("store: 更新 token 失败: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM token_scopes WHERE token_id = ?`, tokenID); err != nil {
		return fmt.Errorf("store: 清理旧 token 权限失败: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM token_permissions WHERE token_id = ?`, tokenID); err != nil {
		return fmt.Errorf("store: 清理 token 菜单权限失败: %w", err)
	}
	for _, sc := range dedupeSorted(scopes) {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO token_scopes (token_id, scope) VALUES (?, ?)`, tokenID, sc); err != nil {
			return fmt.Errorf("store: 写 token 旧权限失败: %w", err)
		}
	}
	for _, p := range clean {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO token_permissions (token_id, perm) VALUES (?, ?)`, tokenID, p); err != nil {
			return fmt.Errorf("store: 写 token 菜单权限失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: 改 token 权限提交失败: %w", err)
	}
	return nil
}

// RevokeUserToken 吊销属于指定账号的 token。
func (s *Store) RevokeUserToken(ctx context.Context, tokenID, userID string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL`, nowUTC(), tokenID, userID)
	if err != nil {
		return fmt.Errorf("store: 吊销 token 失败: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("store: token 不存在、已失效或不属于当前账号")
	}
	return nil
}
