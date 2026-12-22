package sqlgate

import (
	"strings"
	"testing"
)

func TestMySQLGate(t *testing.T) {
	ok := []string{
		"SELECT 1",
		"SELECT 1;",
		"WITH x AS (SELECT 1) SELECT * FROM x",
		"SELECT 'delete' AS x",
		"SELECT 'a;b' AS x",
		"SELECT * FROM users WHERE name = 'DROP TABLE'",
		"SHOW TABLES",
		"SHOW CREATE TABLE users",
		"DESC users",
		"EXPLAIN SELECT 1",
	}
	for _, sql := range ok {
		if err := Check(DialectMySQL, sql, ModeQuery); err != nil {
			t.Errorf("MySQL 应放行 %q: %v", sql, err)
		}
	}
	bad := []string{
		"SELECT 1; SELECT 2",
		"SELECT 1; DROP TABLE t",
		"SELECT * INTO OUTFILE '/tmp/x' FROM t",
		"SELECT * FROM t FOR UPDATE",
		"UPDATE t SET a=1",
		"DELETE FROM t",
		"INSERT INTO t VALUES (1)",
		"/*!50000 DROP TABLE t */",
		"SELECT load_file('/etc/passwd')",
		"SELECT SLEEP(10)",
		"SELECT * FROM t LOCK IN SHARE MODE",
		"EXPLAIN ANALYZE SELECT 1",
	}
	for _, sql := range bad {
		if err := Check(DialectMySQL, sql, ModeQuery); err == nil {
			t.Errorf("MySQL 应拒绝 %q", sql)
		}
	}
	if err := Check(DialectMySQL, "EXPLAIN SELECT 1", ModeExplain); err != nil {
		t.Errorf("MySQL EXPLAIN 模式应放行: %v", err)
	}
	if err := Check(DialectMySQL, "EXPLAIN DELETE FROM t", ModeExplain); err == nil {
		t.Error("MySQL EXPLAIN DELETE 应拒绝")
	}
}

func TestPostgresGate(t *testing.T) {
	ok := []string{
		"SELECT 1",
		"WITH x AS (SELECT 1) SELECT * FROM x",
		"SELECT 'delete' AS x",
		"SELECT 'a;b' AS x",
		"SHOW work_mem",
		"SELECT now()",
		"SELECT id, count(*) FROM t GROUP BY id HAVING count(*) > 1 ORDER BY id LIMIT 10 OFFSET 5",
		"SELECT DISTINCT ON (a) a, b FROM t",
		"SELECT a::text FROM t",
		"SELECT * FROM t WHERE name ILIKE '%x%'",
		"SELECT generate_series(1, 3)",
	}
	for _, sql := range ok {
		if err := Check(DialectPostgres, sql, ModeQuery); err != nil {
			t.Errorf("PG 应放行 %q: %v", sql, err)
		}
	}
	bad := []string{
		"SELECT 1; SELECT 2",
		"SELECT * FROM t FOR UPDATE",
		"UPDATE t SET a=1",
		"SELECT pg_sleep(10)",
		"COPY t TO '/tmp/x'",
		"WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
		"SELECT * INTO new_table FROM t",
		"/*!50000 DROP TABLE t */",
	}
	for _, sql := range bad {
		if err := Check(DialectPostgres, sql, ModeQuery); err == nil {
			t.Errorf("PG 应拒绝 %q", sql)
		}
	}
	if err := Check(DialectPostgres, "EXPLAIN SELECT 1", ModeExplain); err != nil {
		t.Errorf("PG EXPLAIN 模式应放行: %v", err)
	}
	if err := Check(DialectPostgres, "EXPLAIN DELETE FROM t", ModeExplain); err == nil {
		t.Error("PG EXPLAIN DELETE 应拒绝")
	}
}

func TestOracleGate(t *testing.T) {
	ok := []string{
		"SELECT 1 FROM dual",
		"WITH x AS (SELECT 1 FROM dual) SELECT * FROM x",
		"SELECT 'delete' FROM dual",
		"SELECT * FROM v$session",
	}
	for _, sql := range ok {
		if err := Check(DialectOracle, sql, ModeQuery); err != nil {
			t.Errorf("Oracle 应放行 %q: %v", sql, err)
		}
	}
	bad := []string{
		"SELECT 1 FROM dual; DROP TABLE t",
		"SELECT * FROM t FOR UPDATE",
		"UPDATE t SET a=1",
		"DELETE FROM t",
		"BEGIN dbms_output.put_line('x'); END;",
		"SELECT dbms_random.value FROM dual",
		"SELECT utl_http.request('http://x') FROM dual",
		"SELECT * INTO v FROM t",
		"SELECT * FROM t WHERE x = 1 FOR SHARE",
	}
	for _, sql := range bad {
		if err := Check(DialectOracle, sql, ModeQuery); err == nil {
			t.Errorf("Oracle 应拒绝 %q", sql)
		}
	}
	if err := Check(DialectOracle, "EXPLAIN SELECT 1 FROM dual", ModeExplain); err == nil {
		t.Error("Oracle EXPLAIN 应拒绝")
	}
}

func TestGateRejectsBadDialectAndEmpty(t *testing.T) {
	if err := Check("sqlite", "SELECT 1", ModeQuery); err == nil || !strings.Contains(err.Error(), "方言") {
		t.Errorf("未知方言应拒绝: %v", err)
	}
	if err := Check(DialectMySQL, "  ", ModeQuery); err == nil {
		t.Error("空 SQL 应拒绝")
	}
}
