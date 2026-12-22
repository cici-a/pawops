package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"paw/internal/core/approval"
	"paw/internal/core/dbquery"
	"paw/internal/core/dispatch"
	"paw/internal/core/store"
	"paw/internal/proto"
)

func seedQueryMachine(t *testing.T, st *store.Store, id, hostIP string, tags []proto.MachineTag) {
	t.Helper()
	ctx := context.Background()
	if err := st.EnrollMachine(ctx, store.MachineRow{
		ID: id, IDSource: "declared", Platform: "linux/amd64", AgentVersion: "1.0",
	}, "h"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.TouchMachine(ctx, id, "1.0", []string{"container"}, 0, hostIP, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceMachineTags(ctx, id, tags); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleApprovalQueryFilters(t *testing.T) {
	_, st, h := consoleRig(t)
	seedQueryMachine(t, st, "m1", "10.0.0.5", nil)
	seedQueryMachine(t, st, "m2", "192.0.2.20", nil)
	ap, err := approval.New(st)
	if err != nil {
		t.Fatal(err)
	}
	id1, err := ap.Create(context.Background(), approval.Request{
		TokenID: "tok_1", UserID: "alice", MachineID: "m1", Tool: "fs.read", Args: []byte(`{"path":"/a"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := ap.Create(context.Background(), approval.Request{
		TokenID: "tok_1", UserID: "alice", MachineID: "m2", Tool: "fs.read", Args: []byte(`{"path":"/b"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	getIDs := func(path string) []string {
		t.Helper()
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusOK {
			t.Fatalf("%s 应当 200，实际 %d: %s", path, w.Code, w.Body.String())
		}
		var rows []approvalRow
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatalf("%s 解析失败: %v", path, err)
		}
		ids := make([]string, 0, len(rows))
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
		return ids
	}

	if ids := getIDs("/console/api/approvals?ip=192.0.2"); len(ids) != 1 || ids[0] != id2 {
		t.Errorf("按机器 IP 模糊查询结果不对: %v", ids)
	}
	if ids := getIDs("/console/api/approvals?ip=10.0.0.5"); len(ids) != 1 || ids[0] != id1 {
		t.Errorf("按完整 IP 查询结果不对: %v", ids)
	}
	if ids := getIDs("/console/api/approvals?ip=no-such-host"); len(ids) != 0 {
		t.Errorf("无匹配 IP 应返回空: %v", ids)
	}

	now := time.Now().UTC()
	past := url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339))
	future := url.QueryEscape(now.Add(time.Hour).Format(time.RFC3339))
	if ids := getIDs("/console/api/approvals?from=" + past + "&to=" + future); len(ids) != 2 {
		t.Errorf("时间范围内的审批单应全部返回: %v", ids)
	}
	if ids := getIDs("/console/api/approvals?from=" + future); len(ids) != 0 {
		t.Errorf("未来开始时间应无结果: %v", ids)
	}
	if ids := getIDs("/console/api/approvals?to=" + past); len(ids) != 0 {
		t.Errorf("过去结束时间应无结果: %v", ids)
	}
	if ids := getIDs("/console/api/approvals?from=" + past + "&to=" + future + "&ip=192.0.2"); len(ids) != 1 || ids[0] != id2 {
		t.Errorf("IP 与时间组合查询结果不对: %v", ids)
	}

	for _, path := range []string{
		"/console/api/approvals?from=bad",
		"/console/api/approvals?from=" + future + "&to=" + past,
	} {
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s 应当 400，实际 %d", path, w.Code)
		}
	}
}

func TestConsoleEventQueryFilters(t *testing.T) {
	_, st, h := consoleRig(t)
	seedQueryMachine(t, st, "m1", "10.0.0.5", nil)
	seedQueryMachine(t, st, "m2", "192.0.2.20", nil)
	now := time.Now().UTC()
	insert := func(machineID string, at time.Time, tool string) {
		t.Helper()
		if err := st.InsertAudit(context.Background(), dispatch.AuditEntry{
			At: at, ActorUserID: "alice", TokenID: "tok_1", MachineID: machineID,
			Module: "fs", Tool: tool, ParamsSummary: `{}`, ResultCode: "ok",
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("m1", now.Add(-2*time.Hour), "fs.read")
	insert("m2", now.Add(-10*time.Minute), "fs.list")

	getRows := func(path string) []eventRow {
		t.Helper()
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusOK {
			t.Fatalf("%s 应当 200，实际 %d: %s", path, w.Code, w.Body.String())
		}
		var rows []eventRow
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatalf("%s 解析失败: %v", path, err)
		}
		return rows
	}

	rows := getRows("/console/api/events?ip=192.0.2")
	if len(rows) != 1 || rows[0].MachineID != "m2" {
		t.Errorf("按机器 IP 模糊查询事件不对: %+v", rows)
	}
	rows = getRows("/console/api/events?ip=no-such-host")
	if len(rows) != 0 {
		t.Errorf("无匹配 IP 应返回空: %+v", rows)
	}
	from := url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339))
	rows = getRows("/console/api/events?from=" + from)
	if len(rows) != 1 || rows[0].MachineID != "m2" {
		t.Errorf("按开始时间查询事件不对: %+v", rows)
	}
	to := url.QueryEscape(now.Add(-time.Hour).Format(time.RFC3339))
	rows = getRows("/console/api/events?to=" + to)
	if len(rows) != 1 || rows[0].MachineID != "m1" {
		t.Errorf("按结束时间查询事件不对: %+v", rows)
	}
	rows = getRows("/console/api/events?from=" + from + "&ip=10.0.0")
	if len(rows) != 0 {
		t.Errorf("IP 与时间组合查询应无结果: %+v", rows)
	}
	w := doConsole(t, h, http.MethodGet, "/console/api/events?from=bad", "boss", "secret")
	if w.Code != http.StatusBadRequest {
		t.Errorf("非法时间应当 400，实际 %d", w.Code)
	}
}

func TestConsoleMachineQueryFilter(t *testing.T) {
	_, st, h := consoleRig(t)
	seedQueryMachine(t, st, "m1", "10.0.0.5", nil)
	seedQueryMachine(t, st, "m2", "192.0.2.20", nil)

	get := func(path string) []machineView {
		t.Helper()
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusOK {
			t.Fatalf("%s 应当 200，实际 %d: %s", path, w.Code, w.Body.String())
		}
		var rows []machineView
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if rows := get("/console/api/machines?ip=192.0.2"); len(rows) != 1 || rows[0].ID != "m2" {
		t.Errorf("按机器 IP 模糊查询不对: %+v", rows)
	}
	if rows := get("/console/api/machines?ip=10.0.0.5"); len(rows) != 1 || rows[0].ID != "m1" {
		t.Errorf("按完整 IP 查询不对: %+v", rows)
	}
	if rows := get("/console/api/machines?ip=no-such-host"); len(rows) != 0 {
		t.Errorf("无匹配 IP 应返回空: %+v", rows)
	}
}

func TestConsoleContainerHostQueryFilter(t *testing.T) {
	_, st, h := consoleRig(t)
	tag := []proto.MachineTag{{Tag: proto.TagContainerDocker, Detail: `{"version":"24.0.7"}`}}
	seedQueryMachine(t, st, "m1", "10.0.0.5", tag)
	seedQueryMachine(t, st, "m2", "192.0.2.20", tag)

	get := func(path string) []containerHost {
		t.Helper()
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusOK {
			t.Fatalf("%s 应当 200，实际 %d: %s", path, w.Code, w.Body.String())
		}
		var rows []containerHost
		if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	if rows := get("/console/api/container/docker/hosts?ip=192.0.2"); len(rows) != 1 || rows[0].MachineID != "m2" {
		t.Errorf("按主机 IP 模糊查询不对: %+v", rows)
	}
	if rows := get("/console/api/container/docker/hosts?ip=10.0.0"); len(rows) != 1 || rows[0].MachineID != "m1" {
		t.Errorf("按主机 IP 查询不对: %+v", rows)
	}
	if rows := get("/console/api/container/docker/hosts?ip=no-such-host"); len(rows) != 0 {
		t.Errorf("无匹配 IP 应返回空: %+v", rows)
	}
}

func TestConsoleDBSourceQueryFilters(t *testing.T) {
	_, _, h := consoleRig(t)
	bodies := []string{
		`{"name":"本地 MySQL","dialect":"mysql","host":"127.0.0.1","port":3306,"database":"orders","username":"ro","password":"p","tlsMode":"disable","enabled":true}`,
		`{"name":"远端 PG","dialect":"postgres","host":"10.0.0.9","port":5432,"database":"app","username":"ro","password":"p","tlsMode":"disable","enabled":true}`,
	}
	for _, body := range bodies {
		w := doConsoleBody(t, h, http.MethodPost, "/console/api/db/sources", "boss", "secret", body)
		if w.Code != http.StatusOK {
			t.Fatalf("新增数据源失败: %d %s", w.Code, w.Body.String())
		}
	}

	get := func(path string) []dbquery.SourceView {
		t.Helper()
		w := doConsole(t, h, http.MethodGet, path, "boss", "secret")
		if w.Code != http.StatusOK {
			t.Fatalf("%s 应当 200，实际 %d: %s", path, w.Code, w.Body.String())
		}
		var res struct {
			Sources []dbquery.SourceView `json:"sources"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res.Sources
	}
	if rows := get("/console/api/db/sources?dialect=my"); len(rows) != 1 || rows[0].Dialect != "mysql" {
		t.Errorf("按类型模糊查询不对: %+v", rows)
	}
	if rows := get("/console/api/db/sources?address=10.0.0"); len(rows) != 1 || rows[0].Host != "10.0.0.9" {
		t.Errorf("按地址模糊查询不对: %+v", rows)
	}
	if rows := get("/console/api/db/sources?address=3306"); len(rows) != 1 || rows[0].Port != 3306 {
		t.Errorf("按端口模糊查询不对: %+v", rows)
	}
	if rows := get("/console/api/db/sources?address=127&dialect=post"); len(rows) != 0 {
		t.Errorf("地址与类型组合查询应无结果: %+v", rows)
	}
	if rows := get("/console/api/db/sources?address=127&dialect=MY"); len(rows) != 1 || rows[0].Dialect != "mysql" {
		t.Errorf("地址与类型组合查询结果不对: %+v", rows)
	}
}
