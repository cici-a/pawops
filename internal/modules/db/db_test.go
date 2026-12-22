package db

import (
	"context"
	"strings"
	"testing"

	"paw/internal/core/dbquery"
	"paw/internal/module"
	"paw/internal/module/modtest"
)

func TestContract(t *testing.T) { modtest.RunContract(t, Name) }

type fakeService struct {
	sources  []dbquery.SourceView
	validate func(sourceID, sql string, explain bool) error
	queries  []string
	explains []string
	result   dbquery.Result
}

func (f *fakeService) List(ctx context.Context) ([]dbquery.SourceView, error) {
	return f.sources, nil
}

func (f *fakeService) Validate(ctx context.Context, sourceID, sqlText string, explain bool) error {
	if f.validate != nil {
		return f.validate(sourceID, sqlText, explain)
	}
	return nil
}

func (f *fakeService) Query(ctx context.Context, sourceID, sqlText string) (dbquery.Result, error) {
	f.queries = append(f.queries, sourceID+"|"+sqlText)
	return f.result, nil
}

func (f *fakeService) Explain(ctx context.Context, sourceID, sqlText string) (dbquery.Result, error) {
	f.explains = append(f.explains, sourceID+"|"+sqlText)
	return f.result, nil
}

func useService(t *testing.T, s Service) {
	t.Helper()
	Configure(s)
	t.Cleanup(func() { Configure(nil) })
}

func TestModuleShape(t *testing.T) {
	m, ok := module.Get(Name)
	if !ok {
		t.Fatal("db 模块没有注册")
	}
	want := map[string]bool{
		"db.source.list": true, "db.query": true, "db.explain": true,
	}
	if len(m.Tools) != len(want) {
		t.Fatalf("应当 %d 个工具，实际 %d", len(want), len(m.Tools))
	}
	for _, tool := range m.Tools {
		if !want[tool.Name] {
			t.Errorf("多出工具 %s", tool.Name)
		}
		if !tool.ReadOnly || tool.Approval != module.ApprovalNone || tool.Destructive {
			t.Errorf("%s 应当是只读免审批: %+v", tool.Name, tool)
		}
		if tool.Precheck == nil {
			t.Errorf("%s 缺 Precheck", tool.Name)
		}
	}
}

func TestSourceListAndQuery(t *testing.T) {
	f := &fakeService{
		sources: []dbquery.SourceView{{ID: "ds_1", Name: "订单库", Dialect: "mysql", Host: "db", Port: 3306}},
		result:  dbquery.Result{SourceID: "ds_1", SourceName: "订单库", Columns: []string{"id"}, Rows: [][]any{{1}}, RowCount: 1},
	}
	useService(t, f)
	ctx := context.Background()
	out, err := sourceList(ctx, nil, SourceListIn{})
	if err != nil || len(out.Sources) != 1 || out.Sources[0].Name != "订单库" {
		t.Fatalf("source list 不对: %+v err=%v", out, err)
	}
	res, err := query(ctx, nil, QueryIn{SourceID: "ds_1", SQL: "SELECT 1"})
	if err != nil || res.RowCount != 1 || len(f.queries) != 1 || f.queries[0] != "ds_1|SELECT 1" {
		t.Fatalf("query 不对: %+v err=%v calls=%v", res, err, f.queries)
	}
	if _, err := explain(ctx, nil, ExplainIn{SourceID: "ds_1", SQL: "EXPLAIN SELECT 1"}); err != nil {
		t.Fatal(err)
	}
	if len(f.explains) != 1 {
		t.Fatalf("explain 未调用: %v", f.explains)
	}
}

func TestPrecheckMapsValidateErrorsToDeny(t *testing.T) {
	f := &fakeService{validate: func(sourceID, sql string, explain bool) error {
		if strings.Contains(sql, "DELETE") {
			return &dbquery.QueryError{Layer: "sql", Message: "禁止写操作"}
		}
		if sourceID == "missing" {
			return &dbquery.QueryError{Layer: "config", Message: "数据源不存在"}
		}
		return nil
	}}
	useService(t, f)
	c := module.NewCall("u", "t", "", module.Whitelist{}, nil)
	ctx := context.Background()
	err := checkQuery(false)(ctx, c, QueryIn{SourceID: "ds_1", SQL: "DELETE FROM t"})
	if err == nil {
		t.Fatal("非法 SQL 预检应拒绝")
	}
	d, ok := module.As(err)
	if !ok || d.Layer != module.DenyWhitelist {
		t.Fatalf("应返回 whitelist 拒绝: %v", err)
	}
	if err := checkQuery(false)(ctx, c, QueryIn{SourceID: "missing", SQL: "SELECT 1"}); err == nil {
		t.Fatal("不存在数据源应拒绝")
	}
	if err := checkQuery(false)(ctx, c, QueryIn{SourceID: "ds_1", SQL: "SELECT 1"}); err != nil {
		t.Fatalf("合法查询预检不应拒绝: %v", err)
	}
	if err := checkService(ctx, c, SourceListIn{}); err != nil {
		t.Fatalf("source list 预检不应拒绝: %v", err)
	}
}
