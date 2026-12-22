// Package store 是控制面的持久层。
//
// 用 modernc.org/sqlite（纯 Go，无 cgo）——cgo 会毁掉交叉编译，而 agent 要出
// linux/amd64 与 linux/arm64 两个架构。
package store

import (
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

// Store 包住一个 SQLite 连接池。
type Store struct {
	db *sql.DB
}

// Open 打开（必要时创建）数据库。
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("store: 数据库路径为空")
	}

	db, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, fmt.Errorf("store: 打开 %s 失败: %w", path, err)
	}

	// SQLite 只有一个写者。把连接数压到 1，避免"database is locked"在并发下
	// 随机出现。50 台机 30 秒一次心跳约 1.7 qps，串行完全够；等真的不够了，
	// 再拆成读连接池 + 单写连接，不要现在提前优化。
	db.SetMaxOpenConns(1)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: 连接 %s 失败: %w", path, err)
	}

	return &Store{db: db}, nil
}

// dsn 拼 SQLite 连接串。
//
// WAL 让读不阻塞写；busy_timeout 给并发写一点重试余量；foreign_keys 默认是
// 关的，必须显式打开，否则外键约束形同虚设。
func dsn(path string) string {
	if path == ":memory:" || strings.HasPrefix(path, "file:") {
		return path
	}
	return "file:" + path +
		"?_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(WAL)" +
		"&_pragma=foreign_keys(1)"
}

// DB 暴露底层连接，供各模块的存储代码使用。
func (s *Store) DB() *sql.DB { return s.db }

// Close 关闭连接。
func (s *Store) Close() error { return s.db.Close() }
