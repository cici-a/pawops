package web

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"paw/internal/core/store"
	"paw/internal/module"
)

// seedWhitelist 给测试机写入一份完整白名单，返回写入后的版本号。
func seedWhitelist(t *testing.T, st *store.Store, id string, wl module.Whitelist) int {
	t.Helper()
	m, ok, err := st.SetWhitelist(context.Background(), id, wl)
	if err != nil || !ok {
		t.Fatalf("写初始白名单失败: err=%v ok=%v", err, ok)
	}
	return m.WhitelistVersion
}

func TestConsoleMachineWhitelistUpdate(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	before := seedWhitelist(t, st, "host-a", module.Whitelist{
		Read: []string{"/old/read"}, Write: []string{"/old/write"},
		Exec: []string{"/bin/echo"}, Deny: []string{"*.pem"}, ScriptDir: "/srv/scripts",
	})

	w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret",
		`{"read":["/opt/paw-demo/data/"],"write":["/opt/paw-demo/up","/opt/paw-demo/up2"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("保存白名单应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var res struct {
		Whitelist        module.Whitelist `json:"whitelist"`
		WhitelistVersion int              `json:"whitelistVersion"`
		AppliedVersion   int              `json:"appliedVersion"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	// 尾斜杠被 path.Clean 去掉。
	if len(res.Whitelist.Read) != 1 || res.Whitelist.Read[0] != "/opt/paw-demo/data" {
		t.Errorf("read 不对: %+v", res.Whitelist.Read)
	}
	if len(res.Whitelist.Write) != 2 || res.Whitelist.Write[1] != "/opt/paw-demo/up2" {
		t.Errorf("write 不对: %+v", res.Whitelist.Write)
	}
	if res.WhitelistVersion != before+1 {
		t.Errorf("版本号应当 +1：%d → %d", before, res.WhitelistVersion)
	}
	// 其它字段保持原样。
	if len(res.Whitelist.Exec) != 1 || res.Whitelist.Exec[0] != "/bin/echo" ||
		len(res.Whitelist.Deny) != 1 || res.Whitelist.ScriptDir != "/srv/scripts" {
		t.Errorf("其它白名单字段不该被改: %+v", res.Whitelist)
	}

	// 落库了，详情接口能读到新值。
	w = doConsole(t, h, http.MethodGet, "/console/api/machines/host-a", "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("详情应当 200，实际 %d", w.Code)
	}
	var detail machineDetail
	if err := json.Unmarshal(w.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if len(detail.Machine.Whitelist.Read) != 1 || detail.Machine.Whitelist.Read[0] != "/opt/paw-demo/data" {
		t.Errorf("详情里的 read 应是新值: %+v", detail.Machine.Whitelist.Read)
	}
	if detail.Machine.WhitelistVersion != before+1 {
		t.Errorf("详情里的版本号应是 %d，实际 %d", before+1, detail.Machine.WhitelistVersion)
	}
}

// 根目录与系统常规目录一律拒绝；相对路径、带 ".."、空串也拒。
func TestConsoleMachineWhitelistRejectsTooBroadRoots(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	before := seedWhitelist(t, st, "host-a", module.Whitelist{Read: []string{"/old/read"}})

	bad := []string{"/", "/bin", "/sbin", "/root", "/etc", "/usr", "/usr/bin", "/var", "/tmp", "/home",
		"relative/dir", "/root/../etc", "/opt/paw-demo/../..", "",
		"/etc/ssh", "/etc/shadow", "/root/.ssh", "/home/app/.ssh", "/var/lib/docker"}
	for _, p := range bad {
		body, _ := json.Marshal(map[string]any{"read": []string{p}, "write": []string{"/up"}})
		w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret", string(body))
		if w.Code != http.StatusBadRequest {
			t.Errorf("paths.read=%q 应当 400，实际 %d: %s", p, w.Code, w.Body.String())
		}
		body, _ = json.Marshal(map[string]any{"read": []string{"/rd"}, "write": []string{p}})
		w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret", string(body))
		if w.Code != http.StatusBadRequest {
			t.Errorf("writeRoots=%q 应当 400，实际 %d: %s", p, w.Code, w.Body.String())
		}
	}

	// 被拒的请求不该改动已存的白名单与版本号。
	m, _, _ := st.MachineByID(context.Background(), "host-a")
	if m.WhitelistVersion != before || len(m.Whitelist.Read) != 1 || m.Whitelist.Read[0] != "/old/read" {
		t.Errorf("被拒的请求不该改白名单: v=%d %+v", m.WhitelistVersion, m.Whitelist.Read)
	}

	// 系统目录下的具体业务子目录照常可以配（现有的 e2e 白名单就在 /root 下）。
	w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret",
		`{"read":["/opt/paw-demo/data"],"write":["/opt/paw-demo/up"]}`)
	if w.Code != http.StatusOK {
		t.Errorf("系统目录下的业务子目录应当允许，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestConsoleMachineWhitelistValidation(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	// 两个字段都必须给。
	for _, body := range []string{
		`{"read":["/rd"]}`,
		`{"write":["/up"]}`,
		`{"read":null,"write":["/up"]}`,
		`not-json`,
	} {
		w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s 应当 400，实际 %d", body, w.Code)
		}
	}

	// 空数组表示清空，合法。
	w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret",
		`{"read":[],"write":[]}`)
	if w.Code != http.StatusOK {
		t.Errorf("清空应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	// 不存在的机器 404；GET 405；未认证 401。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/ghost/whitelist", "boss", "secret",
		`{"read":["/rd"],"write":["/up"]}`)
	if w.Code != http.StatusNotFound {
		t.Errorf("不存在的机器应当 404，实际 %d", w.Code)
	}
	w = doConsole(t, h, http.MethodGet, "/console/api/machines/host-a/whitelist", "boss", "secret")
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET 应当 405，实际 %d", w.Code)
	}
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "", "",
		`{"read":["/rd"],"write":["/up"]}`)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("未认证应当 401，实际 %d", w.Code)
	}
}

// 去重保序：重复的目录只留一份。
func TestConsoleMachineWhitelistDedupes(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")

	w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret",
		`{"read":["/rd/a","/rd/a/","/rd/b"],"write":["/up/a"]}`)
	if w.Code != http.StatusOK {
		t.Fatalf("应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var res struct {
		Whitelist module.Whitelist `json:"whitelist"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Whitelist.Read) != 2 || res.Whitelist.Read[0] != "/rd/a" || res.Whitelist.Read[1] != "/rd/b" {
		t.Errorf("去重保序不对: %+v", res.Whitelist.Read)
	}
}

func TestConsoleMachineWhitelistConflictAndAudit(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	before := seedWhitelist(t, st, "host-a", module.Whitelist{Read: []string{"/old/read"}, Write: []string{"/old/write"}})

	// 旧版本号保存应当 409，不落库。
	body, _ := json.Marshal(map[string]any{
		"read": []string{"/new/read"}, "write": []string{"/new/write"}, "version": before - 1,
	})
	w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret", string(body))
	if w.Code != http.StatusConflict {
		t.Fatalf("旧版本号应当 409，实际 %d: %s", w.Code, w.Body.String())
	}
	m, _, _ := st.MachineByID(context.Background(), "host-a")
	if m.WhitelistVersion != before || len(m.Whitelist.Read) != 1 || m.Whitelist.Read[0] != "/old/read" {
		t.Errorf("409 不应改白名单: v=%d %+v", m.WhitelistVersion, m.Whitelist.Read)
	}

	// 正确版本号保存成功，并写审计。
	body, _ = json.Marshal(map[string]any{
		"read": []string{"/new/read"}, "write": []string{"/new/write"}, "version": before,
	})
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret", string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("正确版本号应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	rows, err := st.RecentAudit(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rows {
		if r.Module == "console" && r.Tool == "whitelist.set" && r.ResultCode == "ok" && r.MachineID == "host-a" {
			found = true
		}
	}
	if !found {
		t.Errorf("白名单保存应写 console 审计: %+v", rows)
	}
}

func TestConsoleMachineWhitelistUpdateExecDenyScriptDir(t *testing.T) {
	_, st, h := consoleRig(t)
	enrollTestMachine(t, st, "host-a")
	before := seedWhitelist(t, st, "host-a", module.Whitelist{
		Read: []string{"/rd"}, Write: []string{"/wr"},
		Exec: []string{"/bin/echo"}, Deny: []string{"*.pem"}, ScriptDir: "/srv/scripts",
	})

	w := doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret",
		`{"read":["/rd"],"write":["/wr"],"exec":["/bin/echo","/usr/bin/id/"],"deny":["*.pem","id_rsa*","id_rsa"],"scriptDir":"/opt/paw-demo/scripts/"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("保存 exec/deny/scriptDir 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var res struct {
		Whitelist        module.Whitelist `json:"whitelist"`
		WhitelistVersion int              `json:"whitelistVersion"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Whitelist.Exec) != 2 || res.Whitelist.Exec[0] != "/bin/echo" || res.Whitelist.Exec[1] != "/usr/bin/id" {
		t.Errorf("exec 不对: %+v", res.Whitelist.Exec)
	}
	if len(res.Whitelist.Deny) != 3 || res.Whitelist.Deny[0] != "*.pem" || res.Whitelist.Deny[2] != "id_rsa" {
		t.Errorf("deny 不对: %+v", res.Whitelist.Deny)
	}
	if res.Whitelist.ScriptDir != "/opt/paw-demo/scripts" {
		t.Errorf("scriptDir 不对: %q", res.Whitelist.ScriptDir)
	}
	if res.WhitelistVersion != before+1 {
		t.Errorf("版本号应当 +1：%d → %d", before, res.WhitelistVersion)
	}

	badBodies := []string{
		`{"read":["/rd"],"write":["/wr"],"exec":["relative/bin"]}`,
		`{"read":["/rd"],"write":["/wr"],"exec":["/bin/../etc/passwd"]}`,
		`{"read":["/rd"],"write":["/wr"],"exec":["/"]}`,
		`{"read":["/rd"],"write":["/wr"],"exec":[""]}`,
		`{"read":["/rd"],"write":["/wr"],"deny":[""]}`,
		`{"read":["/rd"],"write":["/wr"],"deny":["/a/../b"]}`,
		`{"read":["/rd"],"write":["/wr"],"scriptDir":"relative/scripts"}`,
		`{"read":["/rd"],"write":["/wr"],"scriptDir":"/"}`,
		`{"read":["/rd"],"write":["/wr"],"scriptDir":"/etc/ssh"}`,
		`{"read":["/rd"],"write":["/wr"],"scriptDir":"/root/.ssh"}`,
	}
	for _, body := range badBodies {
		w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s 应当 400，实际 %d: %s", body, w.Code, w.Body.String())
		}
	}
	m, _, _ := st.MachineByID(context.Background(), "host-a")
	if m.WhitelistVersion != before+1 || len(m.Whitelist.Exec) != 2 || m.Whitelist.ScriptDir != "/opt/paw-demo/scripts" {
		t.Errorf("被拒请求不该改白名单: v=%d %+v", m.WhitelistVersion, m.Whitelist)
	}

	// scriptDir 留空表示不配置。
	w = doConsoleBody(t, h, http.MethodPut, "/console/api/machines/host-a/whitelist", "boss", "secret",
		`{"read":["/rd"],"write":["/wr"],"scriptDir":""}`)
	if w.Code != http.StatusOK {
		t.Fatalf("清空 scriptDir 应当 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Whitelist.ScriptDir != "" {
		t.Errorf("scriptDir 应被清空: %q", res.Whitelist.ScriptDir)
	}
}
