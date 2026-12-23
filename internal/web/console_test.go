package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/core/approval"
	"paw/internal/core/auth"
	"paw/internal/core/dbquery"
	"paw/internal/core/dispatch"
	"paw/internal/core/store"
)

func consoleRig(t *testing.T) (*Console, *store.Store, http.Handler) {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}

	dbSvc, err := dbquery.NewService(st, strings.Repeat("ab", 32))
	if err != nil {
		t.Fatalf("dbquery.NewService 失败: %v", err)
	}
	c, err := NewConsole(st, "boss", sha256Hex("secret"), nil, dbSvc, nil)
	if err != nil {
		t.Fatalf("NewConsole 失败: %v", err)
	}
	return c, st, c.Handler()
}

func doConsole(t *testing.T, h http.Handler, method, path string, user, pass string) *httptest.ResponseRecorder {
	t.Helper()

	var cookie *http.Cookie
	if user != "" {
		w, c := cachedLoginCookie(t, h, user, pass)
		if c == nil {
			return w
		}
		cookie = c
	}
	r := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestConsoleRequiresAuth(t *testing.T) {
	_, _, h := consoleRig(t)

	paths := []string{
		"/console",
		"/console/",
		"/console/api/approvals",
		"/console/api/approvals/apr_x/approve",
		"/console/api/approvals/apr_x/reject",
		"/console/api/machines",
		"/console/api/events",
		"/console/api/scripts",
		"/console/api/tokens",
		"/console/api/accounts",
	}
	for _, path := range paths {
		method := http.MethodGet
		if strings.HasSuffix(path, "/approve") || strings.HasSuffix(path, "/reject") {
			method = http.MethodPost
		}
		w := doConsole(t, h, method, path, "", "")
		if path == "/console" || path == "/console/" {
			if w.Code != http.StatusOK {
				t.Errorf("%s 未登录应返回登录页 200，实际 %d", path, w.Code)
			}
			if !strings.Contains(w.Body.String(), "PawOps 控制台登录") {
				t.Errorf("%s 未返回登录页", path)
			}
			continue
		}
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s 未认证应当 401，实际 %d", path, w.Code)
		}
	}
}

func TestConsoleRequiresWrongPassword(t *testing.T) {
	_, _, h := consoleRig(t)

	w, cookie := loginCookie(t, h, "boss", "wrong")
	if w.Code != http.StatusUnauthorized || cookie != nil {
		t.Errorf("口令不对应当 401 且不下发会话，实际 %d cookie=%v", w.Code, cookie)
	}
}

// 用户 token 只能走 /mcp 的 Bearer 认证，拿来当 Basic 口令必须被拒。
func TestConsoleRejectsTokenAsBasicAuth(t *testing.T) {
	_, st, h := consoleRig(t)

	ctx := context.Background()
	if err := st.CreateUser(ctx, "alice", "Alice", []string{"fs.read"}); err != nil {
		t.Fatalf("CreateUser 失败: %v", err)
	}
	sec, err := auth.NewSecret("paw_")
	if err != nil {
		t.Fatalf("NewSecret 失败: %v", err)
	}
	if err := st.CreateToken(ctx, "tok_1", "alice-token", sec.Display, sec.Hash,
		[]string{"fs.read"}, "alice", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateToken 失败: %v", err)
	}

	basicStatus := func(user, pass string) int {
		r := httptest.NewRequest(http.MethodGet, "/console/api/machines", nil)
		r.SetBasicAuth(user, pass)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	// 控制台已移除 Basic Auth 回退：管理员口令或 token 都不能直接换到身份。
	if code := basicStatus("boss", "secret"); code != http.StatusUnauthorized {
		t.Errorf("Basic 管理员凭据应当 401，实际 %d", code)
	}
	if code := basicStatus("boss", sec.Plain); code != http.StatusUnauthorized {
		t.Errorf("token 当管理员口令应当 401，实际 %d", code)
	}
	if code := basicStatus("alice", sec.Plain); code != http.StatusUnauthorized {
		t.Errorf("用户 token 当 Basic 凭据应当 401，实际 %d", code)
	}
}

func TestConsoleBasicAuthFallsBackToLoginPage(t *testing.T) {
	_, _, h := consoleRig(t)

	r := httptest.NewRequest(http.MethodGet, "/console/api/auth/me", nil)
	r.SetBasicAuth("boss", "secret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Basic Auth 访问 API 应 401，实际 %d: %s", w.Code, w.Body.String())
	}

	for _, path := range []string{"/console", "/console/"} {
		r = httptest.NewRequest(http.MethodGet, path, nil)
		r.SetBasicAuth("boss", "secret")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("Basic Auth 访问页面 %s 应返回登录页 200，实际 %d", path, w.Code)
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("%s 登录页 content-type 应是 text/html，实际 %q", path, ct)
		}
		if !strings.Contains(w.Body.String(), "PawOps 控制台登录") {
			t.Errorf("%s 应返回登录页而不是控制台页面: %s", path, w.Body.String())
		}
	}
}

func TestConsolePageAndAPIsWithAdminAuth(t *testing.T) {
	_, _, h := consoleRig(t)

	w := doConsole(t, h, http.MethodGet, "/console/", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("/console/ 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("页面 content-type 应当是 text/html，实际 %q", ct)
	}

	// 资源同样内嵌且可访问，不引任何外部 URL。
	for _, path := range []string{"/console/assets/console.css", "/console/assets/console.js"} {
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusOK {
			t.Errorf("%s 应当 200，实际 %d", path, w.Code)
		}
	}
}

func TestConsoleApprovalsListAndApprove(t *testing.T) {
	_, st, h := consoleRig(t)

	ap, err := approval.New(st)
	if err != nil {
		t.Fatalf("approval.New 失败: %v", err)
	}
	id, err := ap.Create(context.Background(), approval.Request{
		TokenID:   "tok_1",
		UserID:    "alice",
		MachineID: "m1",
		Tool:      "fs.read",
		Args:      []byte(`{"path":"/etc/hosts"}`),
	})
	if err != nil {
		t.Fatalf("Create 审批单失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/approvals", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("列审批单应当 200，实际 %d", w.Code)
	}
	var list []approval.Approval
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("审批单响应不是 JSON 数组: %v (%s)", err, w.Body.String())
	}
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("审批单列表不符: %+v", list)
	}

	w = doConsole(t, h, http.MethodPost, "/console/api/approvals/"+id+"/approve", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("批准应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	got, ok, err := ap.Get(context.Background(), id)
	if err != nil || !ok {
		t.Fatalf("Get 审批单失败: %v ok=%v", err, ok)
	}
	if got.State != approval.Approved {
		t.Errorf("批准后状态应当是 approved，实际 %s", got.State)
	}
	if got.DecidedBy != "boss" {
		t.Errorf("decidedBy 应当是管理员用户名 boss，实际 %q", got.DecidedBy)
	}
}

func TestConsoleApprovalsFilterAndReject(t *testing.T) {
	_, st, h := consoleRig(t)

	ap, _ := approval.New(st)
	id, err := ap.Create(context.Background(), approval.Request{
		TokenID: "tok_1", UserID: "alice", MachineID: "m1",
		Tool: "script.execute", Args: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Create 失败: %v", err)
	}

	w := doConsole(t, h, http.MethodPost, "/console/api/approvals/"+id+"/reject", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("拒绝应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	w = doConsole(t, h, http.MethodGet, "/console/api/approvals?state=rejected", "boss", "secret")
	var list []approval.Approval
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(list) != 1 || list[0].ID != id || list[0].State != approval.Rejected {
		t.Fatalf("按 rejected 过滤结果不符: %+v", list)
	}
}

func TestConsoleTokensNeverExposeSecretOrHash(t *testing.T) {
	_, st, h := consoleRig(t)

	ctx := context.Background()
	if err := st.CreateUser(ctx, "alice", "Alice", []string{"fs.read"}); err != nil {
		t.Fatalf("CreateUser 失败: %v", err)
	}
	sec, err := auth.NewSecret("paw_")
	if err != nil {
		t.Fatalf("NewSecret 失败: %v", err)
	}
	if err := st.CreateToken(ctx, "tok_1", "alice-token", sec.Display, sec.Hash,
		[]string{"fs.read"}, "alice", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateToken 失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/tokens", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("列 token 应当 200，实际 %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, sec.Plain) {
		t.Error("token 列表里出现了明文")
	}
	if strings.Contains(body, sec.Hash) {
		t.Error("token 列表里出现了 hash")
	}
	if !strings.Contains(body, sec.Display) {
		t.Errorf("token 列表里应当包含前缀 %q", sec.Display)
	}
	if strings.Contains(body, `"scopes"`) {
		t.Errorf("token 列表不应返回旧兼容字段 scopes: %s", body)
	}
	if !strings.Contains(body, `"perms"`) {
		t.Errorf("token 列表应返回 perms 字段: %s", body)
	}
}

func TestConsoleScriptsMissingTableReturnsEmptyArray(t *testing.T) {
	_, _, h := consoleRig(t)

	w := doConsole(t, h, http.MethodGet, "/console/api/scripts", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("scripts 表不存在时应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []scriptView
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("响应不是 JSON 数组: %v (%s)", err, w.Body.String())
	}
	if len(rows) != 0 {
		t.Errorf("应当返回空数组，实际 %d 条", len(rows))
	}
}

func TestConsoleEventsReturnsAudit(t *testing.T) {
	_, st, h := consoleRig(t)

	ctx := context.Background()
	if err := st.InsertAudit(ctx, dispatch.AuditEntry{
		At:            time.Now(),
		ActorUserID:   "alice",
		TokenID:       "tok_1",
		MachineID:     "m1",
		Module:        "fs",
		Tool:          "fs.read",
		ParamsSummary: `{"path":"/etc/hosts"}`,
		ApprovalID:    "apr_1",
		ResultCode:    "ok",
		Duration:      12 * time.Millisecond,
		BytesOut:      34,
	}); err != nil {
		t.Fatalf("InsertAudit 失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/events?limit=10", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("事件接口应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []store.AuditRow
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("解析审计响应失败: %v (%s)", err, w.Body.String())
	}
	if len(rows) != 1 {
		t.Fatalf("应当返回 1 条审计，实际 %d", len(rows))
	}
	if rows[0].Tool != "fs.read" || rows[0].ApprovalID != "apr_1" || rows[0].ResultCode != "ok" {
		t.Errorf("审计字段不符: %+v", rows[0])
	}
	if !strings.Contains(w.Body.String(), `"approvalId":"apr_1"`) {
		t.Errorf("JSON tag 应当是小驼峰 approvalId: %s", w.Body.String())
	}
}

func TestConsoleMachinesAndUsersList(t *testing.T) {
	_, st, h := consoleRig(t)

	ctx := context.Background()
	if err := st.CreateUser(ctx, "alice", "Alice", []string{"fs.read"}); err != nil {
		t.Fatalf("CreateUser 失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/accounts", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("账号接口应当 200，实际 %d", w.Code)
	}
	var accounts []accountView
	if err := json.Unmarshal(w.Body.Bytes(), &accounts); err != nil {
		t.Fatalf("解析账号响应失败: %v", err)
	}
	found := false
	for _, u := range accounts {
		if u.UserID == "alice" {
			found = true
		}
	}
	if !found {
		t.Errorf("账号列表里应当有 alice: %+v", accounts)
	}

	w = doConsole(t, h, http.MethodGet, "/console/api/machines", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("机器接口应当 200，实际 %d", w.Code)
	}
	var machines []machineView
	if err := json.Unmarshal(w.Body.Bytes(), &machines); err != nil {
		t.Fatalf("机器响应不是 JSON 数组: %v (%s)", err, w.Body.String())
	}
}

// 脚本列表来自 crontab 解析：一条脚本一行，同一脚本多个调度拼在一起；
// 机器列显示 IP；支持按名称与主机（IP）模糊组合查询。
func TestConsoleScriptsFromCron(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()

	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "10.0.0.5", time.Now()); err != nil {
		t.Fatal(err)
	}

	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO cron_entries
		  (id, machine_id, source, source_file, run_as, schedule, command, script_path,
		   log_path, args, description, enabled, raw, raw_hash, line_no, notes, collected_at)
		VALUES
		  ('c1', 'host-a', 'user_crontab', '', '', '6 6,12 * * *', 'cd /data/x;bash clear.sh >clear.log',
		   '/data/x/clear.sh', '/data/x/clear.log', '', '清理', 1, 'raw1', 'h1', 1, '[]', '2026-12-15T00:00:00Z'),
		  ('c2', 'host-a', 'user_crontab', '', '', '0 1 * * *', 'cd /data/x;bash clear.sh >clear.log',
		   '/data/x/clear.sh', '/data/x/clear.log', '', '清理', 1, 'raw2', 'h2', 2, '[]', '2026-12-15T00:00:00Z'),
		  ('c3', 'host-a', 'user_crontab', '', '', '30 6 * * *', 'cd /data/x;bash sync.sh t1 >sync.log',
		   '/data/x/sync.sh', '/data/x/sync.log', 't1', '', 1, 'raw3', 'h3', 3, '[]', '2026-12-15T00:00:00Z'),
		  ('c4', 'host-a', 'user_crontab', '', '', '0 2 * * *', 'cd /data/x;bash old.sh',
		   '/data/x/old.sh', '', '', '', 0, 'raw4', 'h4', 4, '[]', '2026-12-15T00:00:00Z')`); err != nil {
		t.Fatalf("插 cron_entries 失败: %v", err)
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/scripts", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []scriptView
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("响应不是 JSON 数组: %v", err)
	}
	// 禁用任务不算；clear.sh 两条调度合成一行。
	if len(rows) != 2 {
		t.Fatalf("应当 2 条脚本，实际 %d: %+v", len(rows), rows)
	}
	if rows[0].Name != "clear.sh" {
		t.Fatalf("第一条应当是 clear.sh，实际 %q", rows[0].Name)
	}
	if rows[0].HostIP != "10.0.0.5" {
		t.Errorf("机器列应当是 IP，实际 %q", rows[0].HostIP)
	}
	if rows[0].Description != "清理" {
		t.Errorf("描述应当取 crontab 标签注释，实际 %q", rows[0].Description)
	}
	if !strings.Contains(rows[0].Schedule, "6 6,12 * * *") || !strings.Contains(rows[0].Schedule, "0 1 * * *") {
		t.Errorf("多个调度应当拼在一起: %q", rows[0].Schedule)
	}
	if rows[1].Name != "sync.sh" || rows[1].Args != "t1" || rows[1].LogPath != "/data/x/sync.log" {
		t.Errorf("第二条字段不对: %+v", rows[1])
	}

	// 按名称模糊。
	w = doConsole(t, h, http.MethodGet, "/console/api/scripts?name=CLEAR", "boss", "secret")
	rows = nil
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Name != "clear.sh" {
		t.Errorf("按名称模糊查询不对: %+v", rows)
	}

	// 按主机 IP 模糊。
	w = doConsole(t, h, http.MethodGet, "/console/api/scripts?host=10.0.0", "boss", "secret")
	rows = nil
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Errorf("按 IP 模糊查询应当命中 2 条，实际 %d", len(rows))
	}

	// 组合查询：名称 + 主机同时生效。
	w = doConsole(t, h, http.MethodGet, "/console/api/scripts?name=sync&host=10.0.0.5", "boss", "secret")
	rows = nil
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Name != "sync.sh" {
		t.Errorf("组合查询不对: %+v", rows)
	}

	// 名称与主机对不上时为空。
	w = doConsole(t, h, http.MethodGet, "/console/api/scripts?name=sync&host=10.9.9.9", "boss", "secret")
	rows = nil
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Errorf("组合查询不该命中，实际 %+v", rows)
	}
}

// 描述可以人为更新，更新后覆盖 crontab 里的标签注释。
func TestConsoleScriptMeta(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO cron_entries
		  (id, machine_id, source, source_file, run_as, schedule, command, script_path,
		   log_path, args, description, enabled, raw, raw_hash, line_no, notes, collected_at)
		VALUES ('c1', 'host-a', 'user_crontab', '', '', '0 1 * * *', 'bash a.sh',
		        '/data/x/a.sh', '', '', '原注释', 1, 'raw1', 'h1', 1, '[]', '2026-12-15T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	w := doConsoleBody(t, h, http.MethodPut, "/console/api/scripts/meta", "boss", "secret",
		`{"machineId":"host-a","scriptPath":"/data/x/a.sh","description":"新的描述"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("更新描述应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	w = doConsole(t, h, http.MethodGet, "/console/api/scripts", "boss", "secret")
	var rows []scriptView
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Description != "新的描述" {
		t.Errorf("描述没更新: %+v", rows)
	}

	// 缺字段要 400。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/scripts/meta", "boss", "secret", `{}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("缺字段应当 400，实际 %d", w.Code)
	}
}

// 重跑：只能跑 crontab 里解析出来的脚本，参数交给节点。
func TestConsoleScriptRun(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO cron_entries
		  (id, machine_id, source, source_file, run_as, schedule, command, script_path,
		   log_path, args, description, enabled, raw, raw_hash, line_no, notes, collected_at)
		VALUES ('c1', 'host-a', 'user_crontab', '', '', '0 1 * * *', 'bash a.sh',
		        '/data/x/a.sh', '', 'p1', '', 1, 'raw1', 'h1', 1, '[]', '2026-12-15T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	node := &fakeNode{out: map[string]any{
		"command": "cd /data/x && bash a.sh p1 p2",
		"logPath": "/data/x/log/a.sh_20261215.log",
		"pid":     4242,
	}}
	c.node = node

	w := doConsoleBody(t, h, http.MethodPost, "/console/api/scripts/run", "boss", "secret",
		`{"machineId":"host-a","scriptPath":"/data/x/a.sh","args":"p1 p2"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("重跑应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if len(node.got) != 1 || node.got[0] != "host-a:script.rerun" {
		t.Errorf("应当向节点下发 script.rerun，实际 %v", node.got)
	}
	if !strings.Contains(w.Body.String(), "4242") || !strings.Contains(w.Body.String(), "a.sh_20261215.log") {
		t.Errorf("响应缺启动信息: %s", w.Body.String())
	}

	// crontab 里没有的脚本不能跑。
	w = doConsoleBody(t, h, http.MethodPost, "/console/api/scripts/run", "boss", "secret",
		`{"machineId":"host-a","scriptPath":"/etc/passwd","args":""}`)
	if w.Code != http.StatusNotFound {
		t.Errorf("不在 crontab 里的路径应当 404，实际 %d", w.Code)
	}
}

// 主机详情：系统信息（含白名单）+ 一段时间窗内的资源曲线。
func TestConsoleMachineDetail(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()

	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64",
		AgentVersion: "1.0", Capabilities: []string{"fs", "exec"},
	}, "secret-hash"); err != nil {
		t.Fatalf("登记机器失败: %v", err)
	}
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE machines SET whitelist = ? WHERE machine_id = ?`,
		`{"read":["/data"],"write":["/up"],"exec":["/bin/echo"],"deny":["*.pem"],"scriptDir":"/scripts"}`,
		"host-a"); err != nil {
		t.Fatalf("写白名单失败: %v", err)
	}

	if _, _, err := st.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "10.0.0.5", time.Now()); err != nil {
		t.Fatalf("心跳失败: %v", err)
	}

	now := time.Now().Unix()
	for i, v := range []float64{10, 20} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO metrics (machine_id, bucket_ts, step, metric, dim, min, max, avg, samples)
			VALUES (?, ?, 60, 'cpu.usage', '', ?, ?, ?, 1)`,
			"host-a", now-int64(i*3600), v, v, v); err != nil {
			t.Fatalf("插指标失败: %v", err)
		}
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/host-a", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	var d machineDetail
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatalf("响应不是主机详情: %v", err)
	}
	if d.Machine.ID != "host-a" || d.Machine.Platform != "linux/amd64" {
		t.Errorf("系统信息不对: %+v", d.Machine)
	}
	if d.Machine.HostIP != "10.0.0.5" {
		t.Errorf("通信 IP 没带上: %q", d.Machine.HostIP)
	}
	if len(d.Machine.Whitelist.Read) != 1 || d.Machine.Whitelist.Read[0] != "/data" {
		t.Errorf("白名单没带上: %+v", d.Machine.Whitelist)
	}
	if d.Machine.Whitelist.ScriptDir != "/scripts" {
		t.Errorf("managedScriptDir 不对: %q", d.Machine.Whitelist.ScriptDir)
	}
	if d.Range != "7d" || d.WindowSeconds != 7*24*3600 {
		t.Errorf("默认时间窗应当是一周，实际 range=%q window=%d", d.Range, d.WindowSeconds)
	}

	var cpu *metricSeries
	for i := range d.Series {
		if d.Series[i].Metric == "cpu.usage" {
			cpu = &d.Series[i]
		}
	}
	if cpu == nil {
		t.Fatalf("没有 cpu.usage 曲线: %+v", d.Series)
	}
	if cpu.Unit != "%" {
		t.Errorf("cpu.usage 的单位应当是 %%，实际 %q", cpu.Unit)
	}
	// 两个点隔了 1 小时，7 天窗口的桶宽是 28 分钟，不会并到一起。
	if len(cpu.Points) != 2 {
		t.Errorf("应当 2 个点，实际 %d", len(cpu.Points))
	}
}

func TestConsoleMachineDetailUnknown(t *testing.T) {
	_, _, h := consoleRig(t)

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/nope", "boss", "secret")
	if w.Code != http.StatusNotFound {
		t.Errorf("不存在的机器应当 404，实际 %d", w.Code)
	}
}

func TestConsoleMachineDetailBadRange(t *testing.T) {
	_, _, h := consoleRig(t)

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/host-a?range=30d", "boss", "secret")
	if w.Code != http.StatusBadRequest {
		t.Errorf("不支持的 range 应当 400，实际 %d", w.Code)
	}
}

// fakeNode 返回预置的节点结果，用来测控制台的节点调用路径。
type fakeNode struct {
	out any
	err error
	got []string
}

func (f *fakeNode) Run(ctx context.Context, machineID, kind string, payload []byte, deadline time.Duration) (any, error) {
	f.got = append(f.got, machineID+":"+kind)
	return f.out, f.err
}

func TestConsoleMachineDisk(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()

	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	node := &fakeNode{out: map[string]any{"rows": []map[string]any{{
		"filesystem": "/dev/sda1", "type": "xfs", "size": 10737418240,
		"used": 4294967296, "avail": 6442450944, "usePct": 40, "mountPoint": "/",
	}}}}
	c.node = node

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/host-a/disk", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	var res diskResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatalf("响应不是 diskResult: %v", err)
	}
	if len(res.Rows) != 1 || res.Rows[0].MountPoint != "/" || res.Rows[0].UsePct != 40 {
		t.Errorf("df 行不对: %+v", res.Rows)
	}
	if res.Error != "" {
		t.Errorf("不该有错误: %q", res.Error)
	}
	if len(node.got) != 1 || node.got[0] != "host-a:fs.df" {
		t.Errorf("应当向节点要 fs.df，实际 %v", node.got)
	}
}

// 节点离线时磁盘区块给 200 + error，页面照常渲染，不整页 500。
func TestConsoleMachineDiskNodeOffline(t *testing.T) {
	c, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	c.node = &fakeNode{err: errors.New("节点离线")}

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/host-a/disk", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("节点离线时仍应 200，实际 %d", w.Code)
	}
	var res diskResult
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Error == "" {
		t.Error("应当带上 error 说明")
	}
	if len(res.Rows) != 0 {
		t.Errorf("离线时不该有行: %+v", res.Rows)
	}
}

func TestConsoleMachineDiskUnknown(t *testing.T) {
	_, _, h := consoleRig(t)

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/nope/disk", "boss", "secret")
	if w.Code != http.StatusNotFound {
		t.Errorf("不存在的机器应当 404，实际 %d", w.Code)
	}
}

// 磁盘不进历史曲线：详情接口的 series 里不该出现 disk.*。
func TestConsoleMachineDetailExcludesDiskSeries(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, m := range []string{"cpu.usage", "disk.used_pct"} {
		if _, err := st.DB().ExecContext(ctx, `
			INSERT INTO metrics (machine_id, bucket_ts, step, metric, dim, min, max, avg, samples)
			VALUES (?, ?, 60, ?, '', 1, 1, 1, 1)`, "host-a", now-60, m); err != nil {
			t.Fatal(err)
		}
	}

	w := doConsole(t, h, http.MethodGet, "/console/api/machines/host-a", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("应当 200，实际 %d", w.Code)
	}
	var d machineDetail
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	for _, s := range d.Series {
		if strings.HasPrefix(s.Metric, "disk.") {
			t.Errorf("磁盘不该出现在历史曲线里: %s", s.Metric)
		}
	}
	found := false
	for _, s := range d.Series {
		if s.Metric == "cpu.usage" {
			found = true
		}
	}
	if !found {
		t.Error("cpu.usage 应当还在")
	}
}

// doConsoleBody 是带 JSON body 的版本，用来测 PUT/POST。
func doConsoleBody(t *testing.T, h http.Handler, method, path, user, pass string, body string) *httptest.ResponseRecorder {
	t.Helper()

	var cookie *http.Cookie
	if user != "" {
		w, c := cachedLoginCookie(t, h, user, pass)
		if c == nil {
			return w
		}
		cookie = c
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestConsoleQueryPerms(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}

	// 默认全勾。
	w := doConsole(t, h, http.MethodGet, "/console/api/machines/host-a/query-perms", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("GET 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var state queryPermsState
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.Total == 0 || state.Allowed != state.Total {
		t.Fatalf("默认应当全部勾选: %d/%d", state.Allowed, state.Total)
	}

	// 改成只勾 df、ps。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/query-perms",
		"boss", "secret", `{"allowed":["ps","df","df"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("PUT 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.Allowed != 2 {
		t.Errorf("应当剩 2 条，实际 %d", state.Allowed)
	}
	checked := map[string]bool{}
	for _, g := range state.Groups {
		for _, e := range g.Entries {
			if e.Checked {
				checked[e.Cmd] = true
			}
		}
	}
	if !checked["df"] || !checked["ps"] || checked["ls"] {
		t.Errorf("勾选状态不对: %v", checked)
	}

	// 详情里的摘要要跟着变。
	w = doConsole(t, h, http.MethodGet, "/console/api/machines/host-a", "boss", "secret")
	var d machineDetail
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Machine.QueryPerms.Allowed != 2 || d.Machine.QueryPerms.Total != state.Total {
		t.Errorf("详情摘要不对: %+v", d.Machine.QueryPerms)
	}

	// 目录外的命令要拒。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/query-perms",
		"boss", "secret", `{"allowed":["rm"]}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("未知命令应当 400，实际 %d", w.Code)
	}

	// 缺 allowed 字段也要拒（不能当成"清空"）。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/query-perms",
		"boss", "secret", `{}`)
	if w.Code != http.StatusBadRequest {
		t.Errorf("缺 allowed 应当 400，实际 %d", w.Code)
	}
}

// 跨站写请求（Origin 不匹配或 Sec-Fetch-Site: cross-site）与表单 Content-Type 必须被拒。
func TestConsoleRejectsCrossSiteWrites(t *testing.T) {
	_, _, h := consoleRig(t)
	_, cookie := loginCookie(t, h, "boss", "secret")
	if cookie == nil {
		t.Fatal("管理员登录失败")
	}

	mk := func(origin, site, ct string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/console/api/approvals/apr_x/approve", nil)
		r.AddCookie(cookie)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if site != "" {
			r.Header.Set("Sec-Fetch-Site", site)
		}
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := mk("http://evil.example", "", ""); w.Code != http.StatusForbidden {
		t.Errorf("跨站 Origin 应当 403，实际 %d", w.Code)
	}
	if w := mk("", "cross-site", ""); w.Code != http.StatusForbidden {
		t.Errorf("Sec-Fetch-Site: cross-site 应当 403，实际 %d", w.Code)
	}
	if w := mk("", "", "application/x-www-form-urlencoded"); w.Code != http.StatusForbidden {
		t.Errorf("表单 Content-Type 应当 403，实际 %d", w.Code)
	}
	// 同源 JSON 写请求放行到审批逻辑（这里审批单不存在，会返回 409/404 而不是 403）。
	if w := mk("http://example.com", "same-origin", "application/json"); w.Code == http.StatusForbidden {
		t.Errorf("同源 JSON 写请求不该被 CSRF 层拒绝: %d %s", w.Code, w.Body.String())
	}
}

func TestConsoleApprovalsIncludeHostIP(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0"}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "10.0.0.5", time.Now()); err != nil {
		t.Fatal(err)
	}
	ap, _ := approval.New(st)
	if _, err := ap.Create(ctx, approval.Request{
		TokenID: "tok_1", UserID: "alice", MachineID: "host-a",
		Tool: "fs.read", Args: []byte(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	w := doConsole(t, h, http.MethodGet, "/console/api/approvals", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("列审批单应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []struct {
		MachineID string `json:"machineId"`
		HostIP    string `json:"hostIp"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(rows) != 1 || rows[0].MachineID != "host-a" || rows[0].HostIP != "10.0.0.5" {
		t.Fatalf("审批单应附带机器 IP: %+v", rows)
	}
}

func TestConsoleEventsIncludeHostIP(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{ID: "host-a", IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0"}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TouchMachine(ctx, "host-a", "1.0", []string{"fs"}, 0, "10.0.0.5", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertAudit(ctx, dispatch.AuditEntry{
		At: time.Now(), ActorUserID: "alice", TokenID: "tok_1", MachineID: "host-a",
		Module: "fs", Tool: "fs.read", ResultCode: "ok",
	}); err != nil {
		t.Fatal(err)
	}
	w := doConsole(t, h, http.MethodGet, "/console/api/events?limit=10", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("事件接口应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var rows []struct {
		MachineID string `json:"machineId"`
		HostIP    string `json:"hostIp"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
		t.Fatalf("解析失败: %v", err)
	}
	if len(rows) != 1 || rows[0].MachineID != "host-a" || rows[0].HostIP != "10.0.0.5" {
		t.Fatalf("事件应附带机器 IP: %+v", rows)
	}
}
