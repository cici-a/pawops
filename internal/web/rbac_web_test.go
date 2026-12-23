package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"time"

	"paw/internal/core/auth"
	"paw/internal/core/passhash"
	"paw/internal/core/rbac"
	"paw/internal/core/store"
)

func doJSONReq(t *testing.T, h http.Handler, method, path string, body any, basicUser, basicPass string, cookie *http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	if cookie == nil && basicUser != "" {
		w, c := cachedLoginCookie(t, h, basicUser, basicPass)

		if c == nil {
			return w
		}
		cookie = c
	}
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("编码请求失败: %v", err)
		}
	}
	r := httptest.NewRequest(method, path, &buf)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func loginCookie(t *testing.T, h http.Handler, user, pass string) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	w := doJSONReq(t, h, http.MethodPost, "/console/api/auth/login",
		map[string]any{"userId": user, "password": pass}, "", "", nil)
	var c *http.Cookie
	for _, ck := range w.Result().Cookies() {
		if ck.Name == sessionCookieName {
			c = ck
		}
	}
	return w, c
}

type loginCacheKey struct {
	t    *testing.T
	user string
	pass string
}

var loginCookieCache sync.Map

// cachedLoginCookie 供测试辅助函数在同一个测试内复用管理员会话，避免每次请求都做一次 PBKDF2 登录。
func cachedLoginCookie(t *testing.T, h http.Handler, user, pass string) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	key := loginCacheKey{t: t, user: user, pass: pass}
	if v, ok := loginCookieCache.Load(key); ok {
		return nil, v.(*http.Cookie)
	}
	w, c := loginCookie(t, h, user, pass)
	if c != nil {
		loginCookieCache.Store(key, c)
	}
	return w, c
}

func TestLoginAccountsRolesAndTokens(t *testing.T) {
	_, st, h := consoleRig(t)

	w, adminCookie := loginCookie(t, h, "boss", "secret")
	if w.Code != http.StatusOK || adminCookie == nil {
		t.Fatalf("管理员登录失败: %d %s", w.Code, w.Body.String())
	}

	w = doJSONReq(t, h, http.MethodPost, "/console/api/roles",
		map[string]any{"name": "运维", "enabled": true,
			"perms": []string{"machines.query", "machines.edit", "db.query", "tokens.query", "tokens.edit"}}, "boss", "secret", nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("建角色失败: %d %s", w.Code, w.Body.String())
	}
	var roleResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &roleResp)
	roleID, _ := roleResp["id"].(string)
	if roleID == "" {
		t.Fatal("角色 id 为空")
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/roles",
		map[string]any{"name": "只读", "enabled": true, "perms": []string{"machines.query"}}, "boss", "secret", nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("建第二角色失败: %d %s", w.Code, w.Body.String())
	}
	var roleResp2 map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &roleResp2)
	roleID2, _ := roleResp2["id"].(string)

	w = doJSONReq(t, h, http.MethodPost, "/console/api/accounts",
		map[string]any{"userId": "alice", "name": "Alice", "roleIds": []string{roleID}, "password": "Passw0rd!234"},
		"boss", "secret", nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("建账号失败: %d %s", w.Code, w.Body.String())
	}

	w, aliceCookie := loginCookie(t, h, "alice", "Passw0rd!234")
	if w.Code != http.StatusOK || aliceCookie == nil {
		t.Fatalf("普通账号登录失败: %d %s", w.Code, w.Body.String())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte(`"mustChangePassword":true`)) {
		t.Fatalf("应返回 mustChangePassword=true: %s", w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines", nil, "", "", aliceCookie); w.Code != http.StatusForbidden {
		t.Fatalf("未改密前访问业务接口应 403，实际 %d", w.Code)
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/auth/change-password",
		map[string]any{"oldPassword": "Passw0rd!234", "newPassword": "NewPassw0rd!567"}, "", "", aliceCookie)
	if w.Code != http.StatusOK {
		t.Fatalf("改密失败: %d %s", w.Code, w.Body.String())
	}
	w, aliceCookie = loginCookie(t, h, "alice", "NewPassw0rd!567")
	if w.Code != http.StatusOK || aliceCookie == nil {
		t.Fatalf("新密码登录失败: %d %s", w.Code, w.Body.String())
	}

	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines", nil, "", "", aliceCookie); w.Code != http.StatusOK {
		t.Fatalf("机队查询应 200，实际 %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/accounts", nil, "", "", aliceCookie); w.Code != http.StatusForbidden {
		t.Fatalf("普通账号访问账号管理应 403，实际 %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/roles", nil, "", "", aliceCookie); w.Code != http.StatusForbidden {
		t.Fatalf("普通账号访问角色管理应 403，实际 %d", w.Code)
	}

	w = doJSONReq(t, h, http.MethodPost, "/console/api/tokens", map[string]any{}, "", "", aliceCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("建 token 失败: %d %s", w.Code, w.Body.String())
	}
	var tokResp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp)
	plain1, _ := tokResp["plaintext"].(string)
	tokID1, _ := tokResp["tokenId"].(string)
	if plain1 == "" || tokID1 == "" {
		t.Fatalf("token 响应缺字段: %s", w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/tokens/"+tokID1,
		map[string]any{"perms": []string{"fe.edit"}}, "", "", aliceCookie); w.Code != http.StatusForbidden {
		t.Fatalf("越权 token 权限应 403，实际 %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/tokens/"+tokID1,
		map[string]any{"perms": []string{"machines.query"}}, "", "", aliceCookie); w.Code != http.StatusOK {
		t.Fatalf("修改 token 权限失败: %d %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodPost, "/console/api/tokens", map[string]any{}, "", "", aliceCookie)
	if w.Code != http.StatusCreated {
		t.Fatalf("建第二个 token 失败: %d %s", w.Code, w.Body.String())
	}
	var tokResp2 map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &tokResp2)
	plain2, _ := tokResp2["plaintext"].(string)
	a, _ := auth.New(st)
	if _, err := a.Verify(context.Background(), plain1, nil); err == nil {
		t.Fatal("旧 token 应立即失效")
	}
	if _, err := a.Verify(context.Background(), plain2, nil); err != nil {
		t.Fatalf("新 token 应有效: %v", err)
	}

	// 多角色并集：绑定两个角色后权限取并集。
	w = doJSONReq(t, h, http.MethodPut, "/console/api/accounts/alice",
		map[string]any{"name": "Alice", "roleIds": []string{roleID, roleID2}}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("改多角色失败: %d %s", w.Code, w.Body.String())
	}
	var accView map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &accView)
	if ids, _ := accView["roleIds"].([]any); len(ids) != 2 {
		t.Fatalf("账号应返回两个角色: %s", w.Body.String())
	}
	perms, _ := st.EffectiveMenuPerms(context.Background(), "alice")
	if !rbac.Has(perms, "machines.edit") || !rbac.Has(perms, "db.query") {
		t.Fatalf("多角色并集未生效: %v", perms)
	}
	// 改绑为只读角色后，已有 token 的 ceiling 立即收缩。
	w = doJSONReq(t, h, http.MethodPut, "/console/api/accounts/alice",
		map[string]any{"name": "Alice", "roleIds": []string{roleID2}}, "boss", "secret", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("改绑角色失败: %d %s", w.Code, w.Body.String())
	}
	perms, _ = st.EffectiveMenuPerms(context.Background(), "alice")
	if len(perms) != 1 || perms[0] != "machines.query" {
		t.Fatalf("改绑后权限不对: %v", perms)
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines", nil, "", "", aliceCookie); w.Code != http.StatusOK {
		t.Fatalf("改绑后查询权限仍应可用: %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/machines/box/query-perms",
		map[string]any{"commands": []string{"du"}}, "", "", aliceCookie); w.Code != http.StatusForbidden {
		t.Fatalf("没有 machines.edit 后不应能编辑查询权限，实际 %d", w.Code)
	}

	// 缩减接口已移除。
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/accounts/alice/denies", nil, "boss", "secret", nil); w.Code != http.StatusNotFound {
		t.Fatalf("账号缩减接口应 404，实际 %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/account/denies", nil, "boss", "secret", nil); w.Code != http.StatusNotFound {
		t.Fatalf("本人缩减接口应 404，实际 %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/account/denies",
		map[string]any{"denies": []string{"machines.query"}}, "", "", aliceCookie); w.Code != http.StatusForbidden {
		t.Fatalf("普通账号调用已移除缩减接口应 403，实际 %d", w.Code)
	}

	// 禁用账号后会话失效。
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/accounts/alice",
		map[string]any{"name": "Alice", "roleIds": []string{roleID2}, "disabled": true}, "boss", "secret", nil); w.Code != http.StatusOK {
		t.Fatalf("禁用账号失败: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "", "", aliceCookie); w.Code != http.StatusUnauthorized {
		t.Fatalf("禁用账号后会话应失效，实际 %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodDelete, "/console/api/accounts/admin", nil, "boss", "secret", nil); w.Code != http.StatusBadRequest {
		t.Fatalf("内置管理员不可删除，实际 %d", w.Code)
	}
}

func TestMultiRoleUnionAndDisabledRole(t *testing.T) {
	_, st, h := consoleRig(t)
	ctx := context.Background()
	if err := st.CreateRole(ctx, "role_a", "机队只读", "", true, []string{"machines.query"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateRole(ctx, "role_b", "数据库只读", "", true, []string{"db.query"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAccount(ctx, "bob", "Bob", []string{"role_a", "role_b"}, mustHash(t, "Passw0rd!234"), false); err != nil {
		t.Fatal(err)
	}
	w, cookie := loginCookie(t, h, "bob", "Passw0rd!234")
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("登录失败: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines", nil, "", "", cookie); w.Code != http.StatusOK {
		t.Fatalf("机队查询应 200: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/db/sources", nil, "", "", cookie); w.Code != http.StatusOK {
		t.Fatalf("数据库数据源查询应 200: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/roles/role_a",
		map[string]any{"name": "机队只读", "enabled": false, "perms": []string{"machines.query"}}, "boss", "secret", nil); w.Code != http.StatusOK {
		t.Fatalf("禁用角色失败: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/machines", nil, "", "", cookie); w.Code != http.StatusForbidden {
		t.Fatalf("禁用 role_a 后机队查询应 403: %d", w.Code)
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/db/sources", nil, "", "", cookie); w.Code != http.StatusOK {
		t.Fatalf("仍有一个启用角色，数据库查询应 200: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodPut, "/console/api/roles/role_b",
		map[string]any{"name": "数据库只读", "enabled": false, "perms": []string{"db.query"}}, "boss", "secret", nil); w.Code != http.StatusOK {
		t.Fatalf("禁用 role_b 失败: %d %s", w.Code, w.Body.String())
	}
	if w := doJSONReq(t, h, http.MethodGet, "/console/api/db/sources", nil, "", "", cookie); w.Code != http.StatusUnauthorized {
		t.Fatalf("全部角色禁用后旧会话应失效: %d", w.Code)
	}
	w, _ = loginCookie(t, h, "bob", "Passw0rd!234")
	if w.Code != http.StatusForbidden {
		t.Fatalf("全部角色禁用后登录应 403，实际 %d %s", w.Code, w.Body.String())
	}
}

func TestAdminMeOmitsZeroLastLogin(t *testing.T) {
	_, st, h := consoleRig(t)
	plain, _, err := st.CreateSession(context.Background(), rbac.AdminUserID, time.Hour)
	if err != nil {
		t.Fatalf("CreateSession 失败: %v", err)
	}
	cookie := &http.Cookie{Name: sessionCookieName, Value: plain}
	w := doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("auth/me 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析 auth/me 失败: %v", err)
	}
	if s, _ := resp["createdAt"].(string); s == "" {
		t.Errorf("管理员 auth/me 应返回 createdAt: %s", w.Body.String())
	}
	if v, ok := resp["lastLoginAt"]; ok {
		t.Errorf("lastLoginAt 为零值时不应返回: %v", v)
	}
	if strings.Contains(w.Body.String(), "0001-01-01") {
		t.Errorf("auth/me 不应出现零时间字符串: %s", w.Body.String())
	}
}

func TestAdminMeIncludesProfileTimes(t *testing.T) {
	_, _, h := consoleRig(t)
	w, cookie := loginCookie(t, h, "boss", "secret")
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("管理员登录失败: %d %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("auth/me 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析 auth/me 失败: %v", err)
	}
	if s, _ := resp["createdAt"].(string); s == "" {
		t.Errorf("管理员 auth/me 应返回 createdAt: %s", w.Body.String())
	}
	if s, _ := resp["lastLoginAt"].(string); s == "" || strings.HasPrefix(s, "0001-01-01") {
		t.Errorf("管理员 auth/me 应返回真实 lastLoginAt: %s", w.Body.String())
	}
}

func sessionTokenHash(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

func sessionLastSeenAt(t *testing.T, st *store.Store, cookie *http.Cookie) string {
	t.Helper()
	var v string
	if err := st.DB().QueryRowContext(context.Background(),
		`SELECT last_seen_at FROM sessions WHERE token_hash = ?`, sessionTokenHash(cookie.Value)).Scan(&v); err != nil {
		t.Fatalf("查会话 last_seen_at 失败: %v", err)
	}
	return v
}

func setSessionLastSeenAt(t *testing.T, st *store.Store, cookie *http.Cookie, ts time.Time) {
	t.Helper()
	if _, err := st.DB().ExecContext(context.Background(),
		`UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?`,
		ts.UTC().Format(time.RFC3339), sessionTokenHash(cookie.Value)); err != nil {
		t.Fatalf("回填 last_seen_at 失败: %v", err)
	}
}

func doCookieReq(t *testing.T, h http.Handler, method, path string, cookie *http.Cookie, activity bool) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, path, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if activity {
		r.Header.Set("X-Paw-Activity", "1")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSessionActivityTouch(t *testing.T) {
	_, st, h := consoleRig(t)
	w, cookie := loginCookie(t, h, "boss", "secret")
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("管理员登录失败: %d %s", w.Code, w.Body.String())
	}
	old := time.Now().UTC().Add(-10 * time.Minute).Truncate(time.Second)
	oldStr := old.Format(time.RFC3339)

	// 普通 API 轮询不带活动头：不刷新 last_seen_at。
	setSessionLastSeenAt(t, st, cookie, old)
	if w := doCookieReq(t, h, http.MethodGet, "/console/api/auth/me", cookie, false); w.Code != http.StatusOK {
		t.Fatalf("auth/me 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := sessionLastSeenAt(t, st, cookie); got != oldStr {
		t.Errorf("无活动头的 API 请求不应刷新 last_seen_at: got=%q want=%q", got, oldStr)
	}

	// 带 X-Paw-Activity: 1 刷新。
	if w := doCookieReq(t, h, http.MethodGet, "/console/api/auth/me", cookie, true); w.Code != http.StatusOK {
		t.Fatalf("带活动头的 auth/me 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	if got := sessionLastSeenAt(t, st, cookie); got == oldStr {
		t.Errorf("带 X-Paw-Activity 的请求应刷新 last_seen_at，仍为 %q", got)
	}

	// 页面 GET 本身算活动。
	setSessionLastSeenAt(t, st, cookie, old)
	if w := doCookieReq(t, h, http.MethodGet, "/console/", cookie, false); w.Code != http.StatusOK {
		t.Fatalf("页面 GET 应 200，实际 %d", w.Code)
	}
	if got := sessionLastSeenAt(t, st, cookie); got == oldStr {
		t.Errorf("页面 GET 应刷新 last_seen_at，仍为 %q", got)
	}
}

func TestSessionIdleTimeoutWeb(t *testing.T) {
	_, st, h := consoleRig(t)

	// 空闲超过 4 小时：即使带活动头也先判空闲失败，返回 401 并吊销。
	_, cookie := loginCookie(t, h, "boss", "secret")
	if cookie == nil {
		t.Fatal("管理员登录失败")
	}
	setSessionLastSeenAt(t, st, cookie, time.Now().UTC().Add(-4*time.Hour-time.Minute))
	if w := doCookieReq(t, h, http.MethodGet, "/console/api/auth/me", cookie, true); w.Code != http.StatusUnauthorized {
		t.Fatalf("空闲超时后即使带 X-Paw-Activity 也应 401，实际 %d: %s", w.Code, w.Body.String())
	}
	var revokedAt string
	if err := st.DB().QueryRowContext(context.Background(),
		`SELECT COALESCE(revoked_at, '') FROM sessions WHERE token_hash = ?`, sessionTokenHash(cookie.Value)).Scan(&revokedAt); err != nil {
		t.Fatalf("查 revoked_at 失败: %v", err)
	}
	if revokedAt == "" {
		t.Error("空闲超时的会话应被吊销")
	}

	// 3h59m 未超时：无活动头仍有效。
	_, cookie2 := loginCookie(t, h, "boss", "secret")
	if cookie2 == nil {
		t.Fatal("管理员第二次登录失败")
	}
	setSessionLastSeenAt(t, st, cookie2, time.Now().UTC().Add(-3*time.Hour-59*time.Minute))
	if w := doCookieReq(t, h, http.MethodGet, "/console/api/auth/me", cookie2, false); w.Code != http.StatusOK {
		t.Fatalf("3h59m 未超时应仍有效，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestAdminMeIncludesSessionIdleSeconds(t *testing.T) {
	_, _, h := consoleRig(t)
	w, cookie := loginCookie(t, h, "boss", "secret")
	if w.Code != http.StatusOK || cookie == nil {
		t.Fatalf("管理员登录失败: %d %s", w.Code, w.Body.String())
	}
	w = doJSONReq(t, h, http.MethodGet, "/console/api/auth/me", nil, "", "", cookie)
	if w.Code != http.StatusOK {
		t.Fatalf("auth/me 应 200，实际 %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析 auth/me 失败: %v", err)
	}
	if got, _ := resp["sessionIdleSeconds"].(float64); int(got) != 14400 {
		t.Errorf("sessionIdleSeconds 应为 14400: %s", w.Body.String())
	}
}

func mustHash(t *testing.T, pw string) string {
	t.Helper()
	h, err := passhash.Hash(pw)
	if err != nil {
		t.Fatalf("hash 失败: %v", err)
	}
	return h
}
