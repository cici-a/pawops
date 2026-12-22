// Package sqlgate 是只读查库的 SQL 安全闸门。
//
// 三层防线中的第一层：
//  1. 本包：只允许单条 DQL（SELECT/WITH/EXPLAIN/SHOW/DESC），拒绝多语句、写操作、
//     危险函数与锁定子句；MySQL/PostgreSQL 走 AST 校验，Oracle 只有词法校验；
//  2. 执行器：只读事务；
//  3. 数据库账号：只读账号（部署前置，主防线）。
//
// 词法检查对三种方言都先跑一遍，确保 Oracle 也有基本拦截；AST 解析失败一律拒绝。
package sqlgate

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	pgparser "github.com/auxten/postgresql-parser/pkg/sql/parser"
	pgtree "github.com/auxten/postgresql-parser/pkg/sql/sem/tree"
	"vitess.io/vitess/go/vt/sqlparser"
)

const (
	DialectMySQL    = "mysql"
	DialectPostgres = "postgres"
	DialectOracle   = "oracle"

	ModeQuery   = "query"
	ModeExplain = "explain"
)

// Error 是闸门拒绝。Layer 固定为 "sql"，便于控制台/MCP 显示是哪一层拦下的。
type Error struct {
	Message string
}

func (e *Error) Error() string { return e.Message }

func deny(format string, args ...any) error {
	return &Error{Message: fmt.Sprintf(format, args...)}
}

// Check 校验一条 SQL 是否允许执行。mode 为 query 或 explain。
func Check(dialect, sql, mode string) error {
	dialect = strings.ToLower(strings.TrimSpace(dialect))
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		mode = ModeQuery
	}
	if mode != ModeQuery && mode != ModeExplain {
		return deny("不支持的查询模式: %s", mode)
	}
	switch dialect {
	case DialectMySQL, DialectPostgres, DialectOracle:
	default:
		return deny("不支持的数据库方言: %s", dialect)
	}
	if strings.TrimSpace(sql) == "" {
		return deny("SQL 不能为空")
	}
	if len(sql) > 64<<10 {
		return deny("SQL 过长（上限 64 KiB）")
	}

	tokens, err := lexSQL(sql, dialect)
	if err != nil {
		return err
	}
	if err := checkTokens(dialect, mode, tokens); err != nil {
		return err
	}

	switch dialect {
	case DialectMySQL:
		return checkMySQL(sql, mode)
	case DialectPostgres:
		return checkPostgres(sql, mode)
	case DialectOracle:
		// Oracle 没有纯 Go AST 解析器：词法闸门 + 只读事务 + 只读账号。
		return nil
	}
	return nil
}

// ── 词法检查 ──────────────────────────────

var forbiddenTokens = map[string]string{
	"INSERT": "写操作", "UPDATE": "写操作", "DELETE": "写操作", "MERGE": "写操作",
	"REPLACE": "写操作", "CREATE": "DDL", "ALTER": "DDL", "DROP": "DDL",
	"TRUNCATE": "DDL", "RENAME": "DDL", "GRANT": "权限操作", "REVOKE": "权限操作",
	"COMMIT": "事务控制", "ROLLBACK": "事务控制", "SAVEPOINT": "事务控制",
	"BEGIN": "事务/PLSQL", "DECLARE": "PLSQL", "CALL": "过程调用",
	"EXEC": "过程调用", "EXECUTE": "过程调用", "DO": "过程调用",
	"LOCK": "锁定", "UNLOCK": "锁定", "COPY": "COPY",
	"VACUUM": "维护操作", "ANALYZE": "维护操作",
	"INTO": "INTO 导出/赋值", "OUTFILE": "文件导出", "DUMPFILE": "文件导出",
	"LOAD_FILE": "文件读取", "SLEEP": "休眠函数", "BENCHMARK": "基准函数",
	"GET_LOCK": "锁函数", "RELEASE_LOCK": "锁函数",
	"UPDATEXML": "危险函数", "EXTRACTVALUE": "危险函数",
	"PG_SLEEP": "休眠函数", "SET_CONFIG": "配置修改", "NEXTVAL": "序列写",
	"CURRVAL": "序列访问", "DBLINK": "外部连接", "PG_READ_FILE": "文件读取",
	"PG_LS_DIR": "文件读取", "LO_IMPORT": "大对象导入", "LO_EXPORT": "大对象导出",
	"PREPARE": "预处理语句", "DEALLOCATE": "预处理语句", "PROCEDURE": "过程调用",
	"HANDLER": "处理器语句", "LOAD": "数据加载", "SET": "会话修改",
}

func checkTokens(dialect, mode string, tokens []string) error {
	if len(tokens) == 0 {
		return deny("SQL 为空")
	}
	// 允许且只允许末尾一个分号；多语句一律拒绝。
	semi := -1
	for i, t := range tokens {
		if t == ";" {
			if semi >= 0 || i != len(tokens)-1 {
				return deny("只允许单条 SQL，禁止多语句")
			}
			semi = i
		}
	}
	if semi >= 0 {
		tokens = tokens[:semi]
	}
	if len(tokens) == 0 {
		return deny("SQL 为空")
	}

	first := tokens[0]
	if mode == ModeExplain {
		if dialect == DialectOracle {
			return deny("Oracle 不支持只读 EXPLAIN（EXPLAIN PLAN 会写 PLAN_TABLE）")
		}
		if first != "EXPLAIN" {
			return deny("EXPLAIN 模式只接受 EXPLAIN 语句")
		}
	}
	allowedFirst := map[string]bool{"SELECT": true, "WITH": true}
	switch dialect {
	case DialectMySQL:
		allowedFirst["EXPLAIN"] = true
		allowedFirst["SHOW"] = true
		allowedFirst["DESC"] = true
		allowedFirst["DESCRIBE"] = true
		allowedFirst["TABLE"] = true
		allowedFirst["VALUES"] = true
	case DialectPostgres:
		allowedFirst["EXPLAIN"] = true
		allowedFirst["SHOW"] = true
		allowedFirst["TABLE"] = true
		allowedFirst["VALUES"] = true
	}
	if !allowedFirst[first] {
		return deny("只允许只读查询（SELECT/WITH/EXPLAIN/SHOW/DESC），当前语句以 %s 开头", first)
	}
	// SHOW 是只读元数据语句；SHOW CREATE TABLE 里的 CREATE 不是写操作。
	if first == "SHOW" {
		return nil
	}

	for i, t := range tokens {
		if reason, bad := forbiddenTokens[t]; bad {
			return deny("SQL 含禁止的关键字 %s（%s）", t, reason)
		}
		if strings.HasPrefix(t, "DBMS_") || strings.HasPrefix(t, "UTL_") {
			return deny("SQL 含禁止的数据库包 %s", t)
		}
		if t == "FOR" && i+1 < len(tokens) {
			switch tokens[i+1] {
			case "UPDATE", "SHARE", "NO", "KEY":
				return deny("禁止锁定查询（FOR %s）", tokens[i+1])
			}
		}
	}
	return nil
}

// lexSQL 只保留关键字/标识符与分号，跳过字符串、数字、注释与标点。
// 字符串内容不参与检查，避免把 SELECT 'delete' 误判成写操作。
func lexSQL(sql, dialect string) ([]string, error) {
	var tokens []string
	rs := []rune(sql)
	n := len(rs)
	for i := 0; i < n; {
		c := rs[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == '-' && i+1 < n && rs[i+1] == '-':
			i += 2
			for i < n && rs[i] != '\n' {
				i++
			}
		case c == '#' && dialect == DialectMySQL:
			i++
			for i < n && rs[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && rs[i+1] == '*':
			if i+2 < n && rs[i+2] == '!' && dialect == DialectMySQL {
				return nil, deny("禁止 MySQL 可执行注释 /*! ... */")
			}
			i += 2
			closed := false
			for i+1 < n {
				if rs[i] == '*' && rs[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return nil, deny("SQL 注释未闭合")
			}
		case c == '\'':
			next, err := skipQuoted(rs, i, '\'')
			if err != nil {
				return nil, deny("SQL 字符串未闭合")
			}
			i = next
		case c == '"':
			next, content, err := readQuoted(rs, i, '"')
			if err != nil {
				return nil, deny("SQL 标识符未闭合")
			}
			if dialect != DialectMySQL {
				if content != "" {
					tokens = append(tokens, strings.ToUpper(content))
				}
			}
			i = next
		case c == '`':
			next, content, err := readQuoted(rs, i, '`')
			if err != nil {
				return nil, deny("SQL 标识符未闭合")
			}
			if dialect == DialectMySQL && content != "" {
				tokens = append(tokens, strings.ToUpper(content))
			}
			i = next
		case c == '$' && dialect == DialectPostgres:
			// PostgreSQL dollar-quoted string：$tag$...$tag$
			j := i + 1
			for j < n && (unicode.IsLetter(rs[j]) || unicode.IsDigit(rs[j]) || rs[j] == '_') {
				j++
			}
			if j < n && rs[j] == '$' {
				tag := string(rs[i : j+1])
				end := strings.Index(string(rs[j+1:]), tag)
				if end < 0 {
					return nil, deny("SQL dollar-quoted 字符串未闭合")
				}
				i = j + 1 + len([]rune(string(rs[j+1:])[:end])) + len([]rune(tag))
				continue
			}
			i++
		case unicode.IsLetter(c) || c == '_':
			j := i + 1
			for j < n && (unicode.IsLetter(rs[j]) || unicode.IsDigit(rs[j]) || rs[j] == '_' || rs[j] == '$' || rs[j] == '#') {
				j++
			}
			tokens = append(tokens, strings.ToUpper(string(rs[i:j])))
			i = j
		case unicode.IsDigit(c):
			j := i + 1
			for j < n && (unicode.IsDigit(rs[j]) || unicode.IsLetter(rs[j]) || rs[j] == '.') {
				j++
			}
			i = j
		case c == ';':
			tokens = append(tokens, ";")
			i++
		default:
			i++
		}
	}
	return tokens, nil
}

func skipQuoted(rs []rune, start int, quote rune) (int, error) {
	_, _, next, err := readQuotedFull(rs, start, quote)
	return next, err
}

func readQuoted(rs []rune, start int, quote rune) (int, string, error) {
	content, _, next, err := readQuotedFull(rs, start, quote)
	return next, content, err
}

func readQuotedFull(rs []rune, start int, quote rune) (string, bool, int, error) {
	n := len(rs)
	var b strings.Builder
	i := start + 1
	for i < n {
		if rs[i] == '\\' && i+1 < n {
			// 保守处理反斜杠转义；跳过被转义字符。
			b.WriteRune(rs[i+1])
			i += 2
			continue
		}
		if rs[i] == quote {
			if i+1 < n && rs[i+1] == quote {
				b.WriteRune(quote)
				i += 2
				continue
			}
			return b.String(), true, i + 1, nil
		}
		b.WriteRune(rs[i])
		i++
	}
	return "", false, n, errors.New("unterminated quote")
}

// ── MySQL AST ─────────────────────────────

var mysqlFuncBlacklist = map[string]bool{
	"LOAD_FILE": true, "SLEEP": true, "BENCHMARK": true, "GET_LOCK": true,
	"RELEASE_LOCK": true, "UPDATEXML": true, "EXTRACTVALUE": true,
	"MASTER_POS_WAIT": true, "WAIT_FOR_EXECUTED_GTID_SET": true,
	"SOURCE_POS_WAIT": true, "IS_FREE_LOCK": true, "IS_USED_LOCK": true,
}

func checkMySQL(sql, mode string) error {
	stmt, err := sqlparser.NewTestParser().Parse(sql)
	if err != nil {
		return deny("MySQL SQL 解析失败: %v", err)
	}
	if stmt == nil {
		return deny("MySQL SQL 解析为空")
	}
	switch st := stmt.(type) {
	case *sqlparser.Select, *sqlparser.Union:
		// 下面 Walk 检查锁定/INTO/危险函数。
	case *sqlparser.ExplainStmt:
		if st.Type == sqlparser.AnalyzeType {
			return deny("禁止 EXPLAIN ANALYZE")
		}
		if !isMySQLSelectStmt(st.Statement) {
			return deny("EXPLAIN 只能解释只读 SELECT/UNION")
		}
	case *sqlparser.ExplainTab:
		// DESCRIBE table / EXPLAIN table
	case *sqlparser.Show:
		// SHOW 是只读元数据查询
	default:
		return deny("MySQL 只允许只读查询，当前语句类型 %T", stmt)
	}

	err = sqlparser.Walk(func(node sqlparser.SQLNode) (bool, error) {
		switch n := node.(type) {
		case *sqlparser.Select:
			if n.Into != nil {
				return false, deny("禁止 SELECT ... INTO")
			}
			if n.Lock != 0 {
				return false, deny("禁止锁定查询（FOR UPDATE/SHARE）")
			}
		case *sqlparser.Union:
			if n.Into != nil {
				return false, deny("禁止 SELECT ... INTO")
			}
			if n.Lock != 0 {
				return false, deny("禁止锁定查询（FOR UPDATE/SHARE）")
			}
		case *sqlparser.FuncExpr:
			name := strings.ToUpper(n.Name.String())
			if mysqlFuncBlacklist[name] || strings.HasPrefix(name, "DBMS_") || strings.HasPrefix(name, "UTL_") {
				return false, deny("禁止调用危险函数 %s", name)
			}
		}
		return true, nil
	}, stmt)
	if err != nil {
		var se *Error
		if errors.As(err, &se) {
			return se
		}
		return deny("MySQL SQL 校验失败: %v", err)
	}
	return nil
}

func isMySQLSelectStmt(stmt sqlparser.Statement) bool {
	switch stmt.(type) {
	case *sqlparser.Select, *sqlparser.Union:
		return true
	}
	return false
}

// ── PostgreSQL AST ────────────────────────

var pgShowTypes = map[string]bool{
	"*tree.ShowVar": true, "*tree.ShowColumns": true, "*tree.ShowDatabases": true,
	"*tree.ShowTables": true, "*tree.ShowSchemas": true, "*tree.ShowSequences": true,
	"*tree.ShowIndexes": true, "*tree.ShowCreate": true, "*tree.ShowConstraints": true,
	"*tree.ShowTableStats": true, "*tree.ShowPartitions": true, "*tree.ShowSyntax": true,
	"*tree.ShowTransactionStatus": true,
}

func checkPostgres(sql, mode string) error {
	stmts, err := pgparser.Parse(sql)
	if err != nil {
		return deny("PostgreSQL SQL 解析失败: %v", err)
	}
	if len(stmts) != 1 {
		return deny("只允许单条 SQL，实际 %d 条", len(stmts))
	}
	st := stmts[0].AST
	if mode == ModeExplain {
		ex, ok := st.(*pgtree.Explain)
		if !ok {
			return deny("EXPLAIN 模式只接受 EXPLAIN 语句")
		}
		if !isPGSelect(ex.Statement) {
			return deny("EXPLAIN 只能解释只读 SELECT")
		}
		return nil
	}
	if isPGSelect(st) {
		return nil
	}
	if pgShowTypes[fmt.Sprintf("%T", st)] {
		return nil
	}
	return deny("PostgreSQL 只允许只读查询（SELECT/WITH/EXPLAIN/SHOW），当前语句类型 %T", st)
}

func isPGSelect(stmt pgtree.Statement) bool {
	switch s := stmt.(type) {
	case *pgtree.Select:
		return checkPGSelect(s) == nil
	case *pgtree.ParenSelect:
		return s.Select != nil && checkPGSelect(s.Select) == nil
	case *pgtree.Explain:
		return isPGSelect(s.Statement)
	}
	return false
}

func checkPGSelect(s *pgtree.Select) error {
	if s == nil {
		return deny("PostgreSQL SELECT 为空")
	}
	if len(s.Locking) > 0 {
		return deny("禁止锁定查询（FOR UPDATE/SHARE）")
	}
	if s.With != nil {
		for _, cte := range s.With.CTEList {
			if !isPGSelect(cte.Stmt) {
				return deny("WITH 子句只允许 SELECT")
			}
		}
	}
	switch inner := s.Select.(type) {
	case *pgtree.SelectClause:
		return nil
	case *pgtree.ValuesClause:
		return nil
	case *pgtree.ParenSelect:
		return checkPGSelect(inner.Select)
	case *pgtree.UnionClause:
		if err := checkPGSelect(inner.Left); err != nil {
			return err
		}
		return checkPGSelect(inner.Right)
	default:
		return deny("PostgreSQL SELECT 含不允许的子句 %T", s.Select)
	}
}
