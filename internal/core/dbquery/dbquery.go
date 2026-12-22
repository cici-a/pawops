// Package dbquery 是控制面直连数据库的只读查询编排层。
//
// 它只做 CP 侧查询：数据源配置存 CP 的 datasources 表，密码用 dbcrypto 加密；
// 不经过 agent，也不向 agent 下发任何数据库信息。所有查询先过 sqlgate，再在
// 只读事务中执行，并限制并发、超时、行数和结果字节数。
package dbquery

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	mysql "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	go_ora "github.com/sijms/go-ora/v2"

	"paw/internal/core/dbcrypto"
	"paw/internal/core/sqlgate"
	"paw/internal/core/store"
)

const (
	MaxRows        = 5000
	MaxResultBytes = 4 << 20
	MaxColumns     = 256
	MaxSQLLen      = 64 << 10
	QueryTimeout   = 30 * time.Second
	TestTimeout    = 10 * time.Second
	MaxConcurrent  = 4
)

// QueryError 带层次：config（数据源/密钥/参数）、sql（闸门）、db（数据库/执行）。
type QueryError struct {
	Layer   string
	Message string
}

func (e *QueryError) Error() string { return e.Message }

func qerr(layer, format string, args ...any) error {
	return &QueryError{Layer: layer, Message: fmt.Sprintf(format, args...)}
}

// LayerOf 取错误的层次；不是 QueryError 时返回 "db"。
func LayerOf(err error) string {
	var qe *QueryError
	if errors.As(err, &qe) {
		return qe.Layer
	}
	return "db"
}

// SourceView 是给控制台/MCP 看的数据源信息，绝不含密码密文或明文。
type SourceView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Dialect     string `json:"dialect"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Database    string `json:"database"`
	Username    string `json:"username"`
	TLSMode     string `json:"tlsMode"`
	Enabled     bool   `json:"enabled"`
	HasPassword bool   `json:"hasPassword"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// SourceInput 是控制台新增/修改数据源的入参。Password 为空表示修改时保留原密码。
type SourceInput struct {
	Name     string            `json:"name"`
	Dialect  string            `json:"dialect"`
	Host     string            `json:"host"`
	Port     int               `json:"port"`
	Database string            `json:"database"`
	Username string            `json:"username"`
	Password string            `json:"password"`
	TLSMode  string            `json:"tlsMode"`
	Params   map[string]string `json:"params,omitempty"`
	Enabled  bool              `json:"enabled"`
}

// Result 是一次只读查询的结果。
type Result struct {
	SourceID   string   `json:"sourceId"`
	SourceName string   `json:"sourceName"`
	Dialect    string   `json:"dialect"`
	Kind       string   `json:"kind"` // query / explain
	Columns    []string `json:"columns"`
	Rows       [][]any  `json:"rows"`
	RowCount   int      `json:"rowCount"`
	Truncated  bool     `json:"truncated"`
	DurationMs int64    `json:"durationMs"`
	At         string   `json:"at"`
}

// Service 是数据源与查询的共享服务，控制台与 MCP 都用它。
type Service struct {
	st  *store.Store
	key []byte
	sem chan struct{}
}

// NewService 构造服务。key 为空表示未配置密钥：可以列表/查询已配置数据源时会
// 报错，保存数据源会被拒绝；key 非空但格式不对直接报错。
func NewService(st *store.Store, key string) (*Service, error) {
	if st == nil {
		return nil, errors.New("dbquery: 缺 Store")
	}
	var kb []byte
	if strings.TrimSpace(key) != "" {
		k, err := dbcrypto.ParseKey(key)
		if err != nil {
			return nil, err
		}
		kb = k
	}
	return &Service{st: st, key: kb, sem: make(chan struct{}, MaxConcurrent)}, nil
}

func (s *Service) requireKey() error {
	if len(s.key) == 0 {
		return qerr("config", "%s", dbcrypto.ErrNoKey.Error())
	}
	return nil
}

// List 列出全部数据源（脱敏视图）。
func (s *Service) List(ctx context.Context) ([]SourceView, error) {
	rows, err := s.st.ListDataSources(ctx)
	if err != nil {
		return nil, qerr("db", "列数据源失败: %v", err)
	}
	out := make([]SourceView, 0, len(rows))
	for _, r := range rows {
		out = append(out, sourceView(r))
	}
	return out, nil
}

// Get 读取一个数据源视图。
func (s *Service) Get(ctx context.Context, id string) (SourceView, bool, error) {
	row, ok, err := s.st.GetDataSource(ctx, strings.TrimSpace(id))
	if err != nil {
		return SourceView{}, false, qerr("db", "读数据源失败: %v", err)
	}
	if !ok {
		return SourceView{}, false, nil
	}
	return sourceView(row), true, nil
}

// Create 新增数据源，密码加密落库。
func (s *Service) Create(ctx context.Context, in SourceInput) (SourceView, error) {
	if err := s.requireKey(); err != nil {
		return SourceView{}, err
	}
	ds, password, err := s.normalizeInput(in, "")
	if err != nil {
		return SourceView{}, err
	}
	if password == "" {
		return SourceView{}, qerr("config", "密码不能为空")
	}
	cipher, err := dbcrypto.Encrypt(s.key, password)
	if err != nil {
		return SourceView{}, qerr("config", "加密数据源密码失败: %v", err)
	}
	id, err := newID()
	if err != nil {
		return SourceView{}, qerr("config", "生成数据源 ID 失败: %v", err)
	}
	now := store.NowUTC()
	ds.ID = id
	ds.PasswordCipher = cipher
	ds.CreatedAt = now
	ds.UpdatedAt = now
	if err := s.st.CreateDataSource(ctx, ds); err != nil {
		return SourceView{}, qerr("db", "%v", err)
	}
	return sourceView(ds), nil
}

// Update 修改数据源。Password 为空时保留原密文。
func (s *Service) Update(ctx context.Context, id string, in SourceInput) (SourceView, error) {
	old, ok, err := s.st.GetDataSource(ctx, strings.TrimSpace(id))
	if err != nil {
		return SourceView{}, qerr("db", "读数据源失败: %v", err)
	}
	if !ok {
		return SourceView{}, qerr("config", "数据源不存在")
	}
	ds, password, err := s.normalizeInput(in, old.ID)
	if err != nil {
		return SourceView{}, err
	}
	if password != "" {
		if err := s.requireKey(); err != nil {
			return SourceView{}, err
		}
		cipher, err := dbcrypto.Encrypt(s.key, password)
		if err != nil {
			return SourceView{}, qerr("config", "加密数据源密码失败: %v", err)
		}
		ds.PasswordCipher = cipher
	} else {
		ds.PasswordCipher = old.PasswordCipher
	}
	ds.ID = old.ID
	ds.CreatedAt = old.CreatedAt
	ds.UpdatedAt = store.NowUTC()
	updated, err := s.st.UpdateDataSource(ctx, ds)
	if err != nil {
		return SourceView{}, qerr("db", "%v", err)
	}
	if !updated {
		return SourceView{}, qerr("config", "数据源不存在")
	}
	return sourceView(ds), nil
}

// Delete 删除数据源。
func (s *Service) Delete(ctx context.Context, id string) (bool, error) {
	ok, err := s.st.DeleteDataSource(ctx, strings.TrimSpace(id))
	if err != nil {
		return false, qerr("db", "%v", err)
	}
	return ok, nil
}

// Test 用已保存的数据源测试连接。
func (s *Service) Test(ctx context.Context, id string) error {
	ds, password, err := s.loadForConnect(ctx, id)
	if err != nil {
		return err
	}
	dsn, driver, err := buildDSN(ds, password)
	if err != nil {
		return qerr("config", "构造连接串失败: %v", err)
	}
	tctx, cancel := context.WithTimeout(ctx, TestTimeout)
	defer cancel()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return qerr("db", "打开数据库失败: %s", sanitize(err.Error(), password))
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := db.PingContext(tctx); err != nil {
		return qerr("db", "连接数据库失败: %s", sanitize(err.Error(), password))
	}
	return nil
}

// Validate 只做数据源存在/启用与 SQL 闸门校验，不连数据库。MCP Precheck 用。
func (s *Service) Validate(ctx context.Context, sourceID, sqlText string, explain bool) error {
	sqlText = normalizeSQLForMode(sqlText, explain)
	_, _, err := s.validate(ctx, sourceID, sqlText, explain)
	return err
}

// normalizeSQLForMode 把 EXPLAIN 模式的 SELECT/WITH 自动包装成 EXPLAIN 语句；
// 已显式带 EXPLAIN 的保持原样，其余语句交给 sqlgate 拒绝。
func normalizeSQLForMode(sqlText string, explain bool) string {
	if !explain {
		return sqlText
	}
	return normalizeExplainSQL(sqlText)
}

func normalizeExplainSQL(sqlText string) string {
	s := strings.TrimSpace(sqlText)
	if s == "" {
		return s
	}
	if startsSQLWord(s, "EXPLAIN") {
		return s
	}
	if startsSQLWord(s, "SELECT") || startsSQLWord(s, "WITH") {
		return "EXPLAIN " + s
	}
	return s
}

func startsSQLWord(s, word string) bool {
	if len(s) < len(word) || !strings.EqualFold(s[:len(word)], word) {
		return false
	}
	if len(s) == len(word) {
		return true
	}
	c := s[len(word)]
	return !(c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')
}

func (s *Service) validate(ctx context.Context, sourceID, sqlText string, explain bool) (store.DataSource, string, error) {
	ds, ok, err := s.st.GetDataSource(ctx, strings.TrimSpace(sourceID))
	if err != nil {
		return store.DataSource{}, "", qerr("db", "读数据源失败: %v", err)
	}
	if !ok {
		return store.DataSource{}, "", qerr("config", "数据源不存在，先用 db.source.list 查看可用数据源")
	}
	if !ds.Enabled {
		return store.DataSource{}, "", qerr("config", "数据源已禁用")
	}
	mode := sqlgate.ModeQuery
	if explain {
		mode = sqlgate.ModeExplain
	}
	if err := sqlgate.Check(ds.Dialect, sqlText, mode); err != nil {
		return store.DataSource{}, "", qerr("sql", "%v", err)
	}
	if err := s.requireKey(); err != nil {
		return store.DataSource{}, "", err
	}
	password, err := dbcrypto.Decrypt(s.key, ds.PasswordCipher)
	if err != nil {
		return store.DataSource{}, "", qerr("config", "数据源密码解密失败，请检查加密密钥是否变更")
	}
	return ds, password, nil
}

// Query 执行只读 DQL。
func (s *Service) Query(ctx context.Context, sourceID, sqlText string) (Result, error) {
	return s.run(ctx, sourceID, sqlText, false)
}

// Explain 执行只读 EXPLAIN（Oracle 不支持，会在闸门被拒）。
func (s *Service) Explain(ctx context.Context, sourceID, sqlText string) (Result, error) {
	return s.run(ctx, sourceID, sqlText, true)
}

func (s *Service) run(ctx context.Context, sourceID, sqlText string, explain bool) (Result, error) {
	sqlText = normalizeSQLForMode(sqlText, explain)
	ds, password, err := s.validate(ctx, sourceID, sqlText, explain)
	if err != nil {
		return Result{}, err
	}
	if len(sqlText) > MaxSQLLen {
		return Result{}, qerr("sql", "SQL 过长（上限 64 KiB）")
	}

	qctx, cancel := context.WithTimeout(ctx, QueryTimeout)
	defer cancel()
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-qctx.Done():
		return Result{}, qerr("db", "查询排队超时")
	}

	dsn, driver, err := buildDSN(ds, password)
	if err != nil {
		return Result{}, qerr("config", "构造连接串失败: %v", err)
	}
	start := time.Now()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return Result{}, qerr("db", "打开数据库失败: %s", sanitize(err.Error(), password))
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	tx, err := beginReadOnly(qctx, db, ds.Dialect)
	if err != nil {
		return Result{}, qerr("db", "开启只读事务失败: %s", sanitize(err.Error(), password))
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(qctx, sqlText)
	if err != nil {
		if qctx.Err() == context.DeadlineExceeded {
			return Result{}, qerr("db", "查询超时（%s）", QueryTimeout)
		}
		return Result{}, qerr("db", "执行查询失败: %s", sanitize(err.Error(), password))
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return Result{}, qerr("db", "读取结果列失败: %s", sanitize(err.Error(), password))
	}
	if len(cols) > MaxColumns {
		return Result{}, qerr("db", "结果列数 %d 超过上限 %d", len(cols), MaxColumns)
	}
	out := Result{
		SourceID: ds.ID, SourceName: ds.Name, Dialect: ds.Dialect,
		Kind: "query", Columns: cols, Rows: make([][]any, 0),
	}
	if explain {
		out.Kind = "explain"
	}

	totalBytes := 0
	for i, c := range cols {
		totalBytes += len(c)
		if i < len(cols)-1 {
			totalBytes++
		}
	}
	for rows.Next() {
		if len(out.Rows) >= MaxRows {
			out.Truncated = true
			break
		}
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return Result{}, qerr("db", "读取结果行失败: %s", sanitize(err.Error(), password))
		}
		row := make([]any, len(cols))
		for i, v := range vals {
			row[i] = normalizeValue(v)
		}
		raw, _ := json.Marshal(row)
		if totalBytes+len(raw) > MaxResultBytes {
			out.Truncated = true
			break
		}
		totalBytes += len(raw)
		out.Rows = append(out.Rows, row)
	}
	if err := rows.Err(); err != nil {
		if qctx.Err() == context.DeadlineExceeded {
			return Result{}, qerr("db", "查询超时（%s）", QueryTimeout)
		}
		return Result{}, qerr("db", "读取结果失败: %s", sanitize(err.Error(), password))
	}
	out.RowCount = len(out.Rows)
	out.DurationMs = time.Since(start).Milliseconds()
	out.At = time.Now().UTC().Format(time.RFC3339)
	return out, nil
}

func (s *Service) loadForConnect(ctx context.Context, id string) (store.DataSource, string, error) {
	ds, ok, err := s.st.GetDataSource(ctx, strings.TrimSpace(id))
	if err != nil {
		return store.DataSource{}, "", qerr("db", "读数据源失败: %v", err)
	}
	if !ok {
		return store.DataSource{}, "", qerr("config", "数据源不存在")
	}
	if err := s.requireKey(); err != nil {
		return store.DataSource{}, "", err
	}
	password, err := dbcrypto.Decrypt(s.key, ds.PasswordCipher)
	if err != nil {
		return store.DataSource{}, "", qerr("config", "数据源密码解密失败，请检查加密密钥是否变更")
	}
	return ds, password, nil
}

func beginReadOnly(ctx context.Context, db *sql.DB, dialect string) (*sql.Tx, error) {
	if dialect == sqlgate.DialectOracle {
		// go-ora 不支持 database/sql 的 ReadOnly 事务选项，显式设置只读事务。
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, "SET TRANSACTION READ ONLY"); err != nil {
			_ = tx.Rollback()
			return nil, err
		}
		return tx, nil
	}
	return db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
}

func (s *Service) normalizeInput(in SourceInput, existingID string) (store.DataSource, string, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 100 {
		return store.DataSource{}, "", qerr("config", "名称不能为空且不超过 100 字符")
	}
	dialect := strings.ToLower(strings.TrimSpace(in.Dialect))
	if dialect != sqlgate.DialectMySQL && dialect != sqlgate.DialectPostgres && dialect != sqlgate.DialectOracle {
		return store.DataSource{}, "", qerr("config", "数据库类型只能是 mysql / postgres / oracle")
	}
	host := strings.TrimSpace(in.Host)
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n/") {
		return store.DataSource{}, "", qerr("config", "主机地址不能为空，且不能包含空白或斜杠")
	}
	if in.Port < 1 || in.Port > 65535 {
		return store.DataSource{}, "", qerr("config", "端口必须在 1~65535 之间")
	}
	database := strings.TrimSpace(in.Database)
	if database == "" || len(database) > 128 {
		return store.DataSource{}, "", qerr("config", "数据库名/服务名不能为空且不超过 128 字符")
	}
	username := strings.TrimSpace(in.Username)
	if username == "" || len(username) > 128 {
		return store.DataSource{}, "", qerr("config", "用户名不能为空且不超过 128 字符")
	}
	tlsMode := strings.ToLower(strings.TrimSpace(in.TLSMode))
	if tlsMode == "" {
		tlsMode = "disable"
	}
	switch tlsMode {
	case "disable", "require", "skip-verify", "preferred", "prefer", "verify-full":
	default:
		return store.DataSource{}, "", qerr("config", "TLS 模式只能是 disable / require / skip-verify / preferred / verify-full")
	}
	if tlsMode == "prefer" {
		tlsMode = "preferred"
	}
	params := map[string]string{}
	for k, v := range in.Params {
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if k != "sid" {
			return store.DataSource{}, "", qerr("config", "不支持的参数 %q（目前只支持 oracle 的 sid）", k)
		}
		if len(v) > 64 || strings.ContainsAny(v, " \t\r\n;\"'\\") {
			return store.DataSource{}, "", qerr("config", "参数 sid 格式不合法")
		}
		params[k] = v
	}
	if dialect != sqlgate.DialectOracle && len(params) > 0 {
		return store.DataSource{}, "", qerr("config", "sid 参数只适用于 oracle")
	}
	rawParams, err := json.Marshal(params)
	if err != nil || len(rawParams) > 4096 {
		return store.DataSource{}, "", qerr("config", "参数过大")
	}
	ds := store.DataSource{
		Name: name, Dialect: dialect, Host: host, Port: in.Port, Database: database,
		Username: username, TLSMode: tlsMode, Params: string(rawParams), Enabled: in.Enabled,
	}
	return ds, in.Password, nil
}

func sourceView(ds store.DataSource) SourceView {
	return SourceView{
		ID: ds.ID, Name: ds.Name, Dialect: ds.Dialect, Host: ds.Host, Port: ds.Port,
		Database: ds.Database, Username: ds.Username, TLSMode: ds.TLSMode,
		Enabled: ds.Enabled, HasPassword: ds.PasswordCipher != "",
		CreatedAt: ds.CreatedAt, UpdatedAt: ds.UpdatedAt,
	}
}

func newID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "ds_" + hex.EncodeToString(b), nil
}

func normalizeValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case []byte:
		if utf8.Valid(x) {
			return string(x)
		}
		return base64.StdEncoding.EncodeToString(x)
	case time.Time:
		return x.UTC().Format(time.RFC3339Nano)
	case int64, float64, bool, string:
		return x
	default:
		return fmt.Sprint(x)
	}
}

func sanitize(msg, password string) string {
	if password != "" {
		msg = strings.ReplaceAll(msg, password, "***")
	}
	if len(msg) > 600 {
		msg = msg[:600] + "…"
	}
	return msg
}

func buildDSN(ds store.DataSource, password string) (string, string, error) {
	switch ds.Dialect {
	case sqlgate.DialectMySQL:
		return buildMySQLDSN(ds, password), "mysql", nil
	case sqlgate.DialectPostgres:
		return buildPGDSN(ds, password)
	case sqlgate.DialectOracle:
		return buildOracleDSN(ds, password)
	default:
		return "", "", fmt.Errorf("不支持的数据库方言 %q", ds.Dialect)
	}
}

func buildMySQLDSN(ds store.DataSource, password string) string {
	cfg := mysql.NewConfig()
	cfg.User = ds.Username
	cfg.Passwd = password
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(ds.Host, strconv.Itoa(ds.Port))
	cfg.DBName = ds.Database
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.MultiStatements = false
	cfg.Timeout = 5 * time.Second
	cfg.ReadTimeout = QueryTimeout
	cfg.WriteTimeout = QueryTimeout
	cfg.Params = map[string]string{"charset": "utf8mb4"}
	switch ds.TLSMode {
	case "require", "verify-full":
		cfg.TLSConfig = "true"
	case "skip-verify":
		cfg.TLSConfig = "skip-verify"
	case "preferred":
		cfg.TLSConfig = "preferred"
	}
	return cfg.FormatDSN()
}

func buildPGDSN(ds store.DataSource, password string) (string, string, error) {
	u := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(ds.Username, password),
		Host:   net.JoinHostPort(ds.Host, strconv.Itoa(ds.Port)),
		Path:   "/" + ds.Database,
	}
	q := url.Values{}
	switch ds.TLSMode {
	case "disable":
		q.Set("sslmode", "disable")
	case "require":
		q.Set("sslmode", "require")
	case "skip-verify", "preferred":
		q.Set("sslmode", "require")
	case "verify-full":
		q.Set("sslmode", "verify-full")
	}
	q.Set("connect_timeout", "5")
	q.Set("application_name", "paw-cp")
	u.RawQuery = q.Encode()
	return u.String(), "pgx", nil
}

func buildOracleDSN(ds store.DataSource, password string) (string, string, error) {
	var params map[string]string
	if strings.TrimSpace(ds.Params) != "" {
		if err := json.Unmarshal([]byte(ds.Params), &params); err != nil {
			return "", "", fmt.Errorf("Oracle 参数不是合法 JSON")
		}
	}
	opts := map[string]string{
		"CONNECT TIMEOUT": "5",
		"TIMEOUT":         "30",
	}
	if ds.TLSMode != "disable" {
		opts["SSL"] = "enable"
		if ds.TLSMode == "verify-full" {
			opts["SSL VERIFY"] = "true"
		} else {
			opts["SSL VERIFY"] = "false"
		}
	}
	service := ds.Database
	if sid := strings.TrimSpace(params["sid"]); sid != "" {
		opts["SID"] = sid
		service = ""
	}
	return go_ora.BuildUrl(ds.Host, ds.Port, service, ds.Username, password, opts), "oracle", nil
}
