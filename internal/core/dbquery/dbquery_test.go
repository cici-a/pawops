package dbquery

import (
	"context"
	"strings"
	"testing"

	"paw/internal/core/sqlgate"
	"paw/internal/core/store"
)

func newTestService(t *testing.T, key string) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/paw.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(nil); err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(st, key)
	if err != nil {
		t.Fatal(err)
	}
	return svc, st
}

func TestSourceCRUDAndPasswordEncryption(t *testing.T) {
	key := strings.Repeat("ab", 32)
	svc, st := newTestService(t, key)
	ctx := context.Background()

	in := SourceInput{
		Name: "订单库", Dialect: "mysql", Host: "127.0.0.1", Port: 3306,
		Database: "orders", Username: "readonly", Password: "p@ss", TLSMode: "disable", Enabled: true,
	}
	view, err := svc.Create(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(view.ID, "ds_") || !view.HasPassword {
		t.Fatalf("创建视图不对: %+v", view)
	}
	raw, ok, err := st.GetDataSource(ctx, view.ID)
	if err != nil || !ok {
		t.Fatal(err)
	}
	if raw.PasswordCipher == "p@ss" || strings.Contains(raw.PasswordCipher, "p@ss") {
		t.Fatalf("密码不能明文落库: %q", raw.PasswordCipher)
	}
	ds, password, err := svc.loadForConnect(ctx, view.ID)
	if err != nil || password != "p@ss" || ds.Dialect != "mysql" {
		t.Fatalf("解密不对: %q err=%v", password, err)
	}

	// 编辑时密码留空保留原密码。
	in.Name = "订单库-改"
	in.Password = ""
	updated, err := svc.Update(ctx, view.ID, in)
	if err != nil || updated.Name != "订单库-改" {
		t.Fatalf("更新失败: %+v err=%v", updated, err)
	}
	_, password, err = svc.loadForConnect(ctx, view.ID)
	if err != nil || password != "p@ss" {
		t.Fatalf("留空密码应保留原密码: %q err=%v", password, err)
	}

	// 修改密码。
	in.Password = "newpass"
	if _, err := svc.Update(ctx, view.ID, in); err != nil {
		t.Fatal(err)
	}
	_, password, _ = svc.loadForConnect(ctx, view.ID)
	if password != "newpass" {
		t.Fatalf("新密码不对: %q", password)
	}

	list, err := svc.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "订单库-改" {
		t.Fatalf("列表不对: %+v err=%v", list, err)
	}
	if _, err := svc.Delete(ctx, view.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Get(ctx, view.ID); ok {
		t.Error("删除后仍能读到")
	}
}

func TestCreateRequiresKeyAndValidation(t *testing.T) {
	svc, _ := newTestService(t, "")
	ctx := context.Background()
	_, err := svc.Create(ctx, SourceInput{
		Name: "x", Dialect: "mysql", Host: "127.0.0.1", Port: 3306,
		Database: "x", Username: "u", Password: "p", Enabled: true,
	})
	if err == nil || LayerOf(err) != "config" || !strings.Contains(err.Error(), "密钥") {
		t.Fatalf("无密钥应拒绝保存: %v", err)
	}

	svc2, _ := newTestService(t, strings.Repeat("cd", 32))
	bad := []SourceInput{
		{Name: "", Dialect: "mysql", Host: "127.0.0.1", Port: 3306, Database: "x", Username: "u", Password: "p"},
		{Name: "x", Dialect: "sqlite", Host: "127.0.0.1", Port: 3306, Database: "x", Username: "u", Password: "p"},
		{Name: "x", Dialect: "mysql", Host: "127.0.0.1", Port: 0, Database: "x", Username: "u", Password: "p"},
		{Name: "x", Dialect: "mysql", Host: "127.0.0.1", Port: 3306, Database: "x", Username: "u", Password: ""},
		{Name: "x", Dialect: "oracle", Host: "127.0.0.1", Port: 1521, Database: "ORCL", Username: "u", Password: "p", Params: map[string]string{"bad": "1"}},
	}
	for _, in := range bad {
		if _, err := svc2.Create(ctx, in); err == nil || LayerOf(err) != "config" {
			t.Errorf("非法配置应拒绝: %+v err=%v", in, err)
		}
	}
}

func TestValidateRejectsUnsafeSQLAndDisabledSource(t *testing.T) {
	svc, st := newTestService(t, strings.Repeat("ef", 32))
	ctx := context.Background()
	view, err := svc.Create(ctx, SourceInput{
		Name: "db1", Dialect: "postgres", Host: "127.0.0.1", Port: 5432,
		Database: "app", Username: "u", Password: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Validate(ctx, view.ID, "SELECT 1", false); err != nil {
		t.Fatalf("只读 SQL 应通过预检: %v", err)
	}
	for _, sql := range []string{"DELETE FROM t", "SELECT pg_sleep(1)", "SELECT 1; SELECT 2"} {
		err := svc.Validate(ctx, view.ID, sql, false)
		if err == nil || LayerOf(err) != "sql" {
			t.Errorf("应被 sql 层拒绝 %q: %v", sql, err)
		}
	}
	if err := svc.Validate(ctx, "nope", "SELECT 1", false); err == nil || LayerOf(err) != "config" {
		t.Errorf("不存在的数据源应 config 层拒绝: %v", err)
	}
	// 禁用后预检拒绝。
	raw, _, _ := st.GetDataSource(ctx, view.ID)
	raw.Enabled = false
	if _, err := st.UpdateDataSource(ctx, raw); err != nil {
		t.Fatal(err)
	}
	if err := svc.Validate(ctx, view.ID, "SELECT 1", false); err == nil || !strings.Contains(err.Error(), "禁用") {
		t.Errorf("禁用数据源应拒绝: %v", err)
	}
}

func TestQueryConnectFailureIsDBSanitized(t *testing.T) {
	svc, _ := newTestService(t, strings.Repeat("12", 32))
	ctx := context.Background()
	view, err := svc.Create(ctx, SourceInput{
		Name: "down", Dialect: "mysql", Host: "127.0.0.1", Port: 1,
		Database: "x", Username: "u", Password: "secretpw", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.Query(ctx, view.ID, "SELECT 1")
	if err == nil {
		t.Fatal("连接不可达应报错")
	}
	if LayerOf(err) != "db" || strings.Contains(err.Error(), "secretpw") {
		t.Fatalf("错误层次或脱敏不对: layer=%s err=%v", LayerOf(err), err)
	}
	if err := svc.Test(ctx, view.ID); err == nil {
		t.Fatal("测试连接应失败")
	}
}

func TestBuildDSNs(t *testing.T) {
	ds := store.DataSource{Dialect: sqlgate.DialectMySQL, Host: "127.0.0.1", Port: 3306, Database: "orders", Username: "u", TLSMode: "disable"}
	dsn, driver, err := buildDSN(ds, "p@ss")
	if err != nil || driver != "mysql" || !strings.Contains(dsn, "orders") || !strings.Contains(dsn, "parseTime=true") {
		t.Fatalf("MySQL DSN 不对: %s %s %v", driver, dsn, err)
	}
	ds.Dialect = sqlgate.DialectPostgres
	ds.TLSMode = "require"
	dsn, driver, err = buildDSN(ds, "p@ss")
	if err != nil || driver != "pgx" || !strings.Contains(dsn, "sslmode=require") {
		t.Fatalf("PG DSN 不对: %s %s %v", driver, dsn, err)
	}
	ds.Dialect = sqlgate.DialectOracle
	ds.Database = "ORCLPDB1"
	ds.TLSMode = "disable"
	ds.Params = `{}`
	dsn, driver, err = buildDSN(ds, "p@ss")
	if err != nil || driver != "oracle" || !strings.Contains(dsn, "ORCLPDB1") {
		t.Fatalf("Oracle DSN 不对: %s %s %v", driver, dsn, err)
	}
	ds.Params = `{"sid":"ORCL"}`
	dsn, _, err = buildDSN(ds, "p@ss")
	if err != nil || !strings.Contains(dsn, "SID=ORCL") {
		t.Fatalf("Oracle SID DSN 不对: %s %v", dsn, err)
	}
}

func TestExplainNormalizesSelectForMySQLAndPostgres(t *testing.T) {
	svc, _ := newTestService(t, strings.Repeat("34", 32))
	ctx := context.Background()
	mysqlView, err := svc.Create(ctx, SourceInput{
		Name: "mysql", Dialect: "mysql", Host: "127.0.0.1", Port: 3306,
		Database: "app", Username: "u", Password: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	pgView, err := svc.Create(ctx, SourceInput{
		Name: "pg", Dialect: "postgres", Host: "127.0.0.1", Port: 5432,
		Database: "app", Username: "u", Password: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	oracleView, err := svc.Create(ctx, SourceInput{
		Name: "ora", Dialect: "oracle", Host: "127.0.0.1", Port: 1521,
		Database: "ORCLPDB1", Username: "u", Password: "p", Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{"SELECT 1", "WITH x AS (SELECT 1) SELECT * FROM x", "EXPLAIN SELECT 1"} {
		if err := svc.Validate(ctx, mysqlView.ID, sql, true); err != nil {
			t.Errorf("MySQL EXPLAIN 预检应放行 %q: %v", sql, err)
		}
		if err := svc.Validate(ctx, pgView.ID, sql, true); err != nil {
			t.Errorf("PostgreSQL EXPLAIN 预检应放行 %q: %v", sql, err)
		}
	}
	for _, sql := range []string{"DELETE FROM t", "SELECT 1; SELECT 2"} {
		if err := svc.Validate(ctx, mysqlView.ID, sql, true); err == nil || LayerOf(err) != "sql" {
			t.Errorf("EXPLAIN 预检应拒绝 %q: %v", sql, err)
		}
	}
	if err := svc.Validate(ctx, oracleView.ID, "SELECT 1 FROM dual", true); err == nil || LayerOf(err) != "sql" {
		t.Errorf("Oracle EXPLAIN 应被 sql 层拒绝: %v", err)
	}
	if got := normalizeExplainSQL(" select 1 "); got != "EXPLAIN select 1" {
		t.Errorf("normalizeExplainSQL 结果不对: %q", got)
	}
	if got := normalizeExplainSQL("explain select 1"); got != "explain select 1" {
		t.Errorf("已带 EXPLAIN 不应重复添加: %q", got)
	}
}
