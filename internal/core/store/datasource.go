package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// DataSource 是控制面保存的数据库连接配置。
//
// PasswordCipher 是加密后的密文，不是明文；控制台与 MCP 输出都不能带它。
type DataSource struct {
	ID             string
	Name           string
	Dialect        string // mysql / postgres / oracle
	Host           string
	Port           int
	Database       string
	Username       string
	PasswordCipher string
	TLSMode        string
	Params         string // JSON object
	Enabled        bool
	CreatedAt      string
	UpdatedAt      string
}

// CreateDataSource 插入一条数据源配置。
func (s *Store) CreateDataSource(ctx context.Context, ds DataSource) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO datasources
		  (id, name, dialect, host, port, database, username, password_cipher, tls_mode, params, enabled, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ds.ID, ds.Name, ds.Dialect, ds.Host, ds.Port, ds.Database, ds.Username,
		ds.PasswordCipher, ds.TLSMode, ds.Params, boolInt(ds.Enabled), ds.CreatedAt, ds.UpdatedAt)
	if err != nil {
		return fmt.Errorf("store: 新增数据源失败: %w", err)
	}
	return nil
}

// UpdateDataSource 按 id 更新数据源配置；不存在返回 false。
func (s *Store) UpdateDataSource(ctx context.Context, ds DataSource) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE datasources SET
		  name = ?, dialect = ?, host = ?, port = ?, database = ?, username = ?,
		  password_cipher = ?, tls_mode = ?, params = ?, enabled = ?, updated_at = ?
		WHERE id = ?`,
		ds.Name, ds.Dialect, ds.Host, ds.Port, ds.Database, ds.Username,
		ds.PasswordCipher, ds.TLSMode, ds.Params, boolInt(ds.Enabled), ds.UpdatedAt, ds.ID)
	if err != nil {
		return false, fmt.Errorf("store: 更新数据源失败: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: 更新数据源失败: %w", err)
	}
	return n > 0, nil
}

// DeleteDataSource 按 id 删除数据源配置；不存在返回 false。
func (s *Store) DeleteDataSource(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM datasources WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("store: 删除数据源失败: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("store: 删除数据源失败: %w", err)
	}
	return n > 0, nil
}

// GetDataSource 按 id 读取数据源配置。
func (s *Store) GetDataSource(ctx context.Context, id string) (DataSource, bool, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, name, dialect, host, port, database, username, password_cipher,
		       tls_mode, params, enabled, created_at, updated_at
		FROM datasources WHERE id = ?`, id)
	ds, err := scanDataSource(row)
	if err == sql.ErrNoRows {
		return DataSource{}, false, nil
	}
	if err != nil {
		return DataSource{}, false, fmt.Errorf("store: 读数据源失败: %w", err)
	}
	return ds, true, nil
}

// ListDataSources 列出全部数据源配置，按名称排序。
func (s *Store) ListDataSources(ctx context.Context) ([]DataSource, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, dialect, host, port, database, username, password_cipher,
		       tls_mode, params, enabled, created_at, updated_at
		FROM datasources ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("store: 列数据源失败: %w", err)
	}
	defer rows.Close()

	var out []DataSource
	for rows.Next() {
		ds, err := scanDataSource(rows)
		if err != nil {
			return nil, fmt.Errorf("store: 读数据源失败: %w", err)
		}
		out = append(out, ds)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: 列数据源失败: %w", err)
	}
	return out, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDataSource(row rowScanner) (DataSource, error) {
	var ds DataSource
	var enabled int
	err := row.Scan(
		&ds.ID, &ds.Name, &ds.Dialect, &ds.Host, &ds.Port, &ds.Database, &ds.Username,
		&ds.PasswordCipher, &ds.TLSMode, &ds.Params, &enabled, &ds.CreatedAt, &ds.UpdatedAt,
	)
	if err != nil {
		return DataSource{}, err
	}
	ds.Enabled = enabled != 0
	return ds, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// NowUTC 统一时间格式，store 内各表保持一致。
func NowUTC() string { return time.Now().UTC().Format(time.RFC3339) }
