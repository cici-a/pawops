package web

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"paw/internal/core/dbquery"
)

func TestConsoleDBRequiresAuth(t *testing.T) {
	_, _, h := consoleRig(t)
	paths := []string{
		"/console/api/db/sources",
		"/console/api/db/sources/ds_x",
		"/console/api/db/sources/ds_x/test",
		"/console/api/db/query",
		"/console/api/db/explain",
	}
	for _, p := range paths {
		method := http.MethodGet
		if strings.HasSuffix(p, "/test") || strings.HasSuffix(p, "/query") || strings.HasSuffix(p, "/explain") {
			method = http.MethodPost
		}
		w := doConsole(t, h, method, p, "", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s 未认证应 401，实际 %d", p, w.Code)
		}
	}
}

func TestConsoleDBSourceCRUDAndQueryGate(t *testing.T) {
	_, st, h := consoleRig(t)
	createBody := `{"name":"订单库","dialect":"mysql","host":"127.0.0.1","port":1,"database":"orders","username":"ro","password":"super-secret","tlsMode":"disable","enabled":true}`
	w := doConsoleBody(t, h, http.MethodPost, "/console/api/db/sources", "boss", "secret", createBody)
	if w.Code != http.StatusOK {
		t.Fatalf("新增数据源失败: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "super-secret") || strings.Contains(w.Body.String(), "passwordCipher") {
		t.Fatalf("响应泄露密码: %s", w.Body.String())
	}
	var view dbquery.SourceView
	if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(view.ID, "ds_") || !view.HasPassword || view.Name != "订单库" {
		t.Fatalf("视图不对: %+v", view)
	}

	// 列表不回显密码。
	w = doConsole(t, h, http.MethodGet, "/console/api/db/sources", "boss", "secret")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), view.ID) || strings.Contains(w.Body.String(), "super-secret") {
		t.Fatalf("列表不对: %d %s", w.Code, w.Body.String())
	}

	// 修改不传密码，保持原密码。
	updateBody := `{"name":"订单库-改","dialect":"mysql","host":"127.0.0.1","port":1,"database":"orders","username":"ro","password":"","tlsMode":"disable","enabled":true}`
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/db/sources/"+view.ID, "boss", "secret", updateBody)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "订单库-改") {
		t.Fatalf("更新失败: %d %s", w.Code, w.Body.String())
	}

	// 写 SQL 被 sql 层拒绝。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/db/query", "boss", "secret", `{"sourceId":"`+view.ID+`","sql":"DELETE FROM orders"}`)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"layer":"sql"`) {
		t.Fatalf("写 SQL 应 400 sql: %d %s", w.Code, w.Body.String())
	}

	// 只读 SQL 走到数据库层，连接不可达返回 502。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/db/query", "boss", "secret", `{"sourceId":"`+view.ID+`","sql":"SELECT 1"}`)
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"layer":"db"`) || strings.Contains(w.Body.String(), "super-secret") {
		t.Fatalf("不可达查询应 502 db 且脱敏: %d %s", w.Code, w.Body.String())
	}

	// 测试连接失败。
	w = doConsole(t, h, http.MethodPost, "/console/api/db/sources/"+view.ID+"/test", "boss", "secret")
	if w.Code != http.StatusBadGateway {
		t.Fatalf("测试连接应 502: %d %s", w.Code, w.Body.String())
	}

	// 审计：有创建/查询记录，且不含密码。
	rows, err := st.RecentAudit(t.Context(), 20)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range rows {
		seen[a.Tool] = true
		if strings.Contains(a.ParamsSummary, "super-secret") {
			t.Errorf("审计泄露密码: %+v", a)
		}
	}
	for _, tool := range []string{"db.source.create", "db.source.update", "db.query", "db.source.test"} {
		if !seen[tool] {
			t.Errorf("缺审计 %s，已有 %v", tool, seen)
		}
	}

	// 删除。
	w = doConsole(t, h, http.MethodDelete, "/console/api/db/sources/"+view.ID, "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("删除失败: %d %s", w.Code, w.Body.String())
	}
	w = doConsole(t, h, http.MethodGet, "/console/api/db/sources", "boss", "secret")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), view.ID) {
		t.Fatalf("删除后列表仍有: %d %s", w.Code, w.Body.String())
	}
}
