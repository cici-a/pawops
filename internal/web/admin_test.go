package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"paw/internal/core/store"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func adminRig(t *testing.T) (*Admin, *store.Store) {
	t.Helper()

	st, err := store.Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}

	a, err := NewAdmin(st, "boss", sha256Hex("secret"))
	if err != nil {
		t.Fatalf("NewAdmin 失败: %v", err)
	}
	return a, st
}

func doAdmin(t *testing.T, h http.Handler, method, path string, body any, user, pass string) *httptest.ResponseRecorder {
	t.Helper()

	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, strings.NewReader(string(b)))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if user != "" {
		r.SetBasicAuth(user, pass)
	}

	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAdminRequiresAuth(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	for _, path := range []string{"/admin/users", "/admin/tokens"} {
		w := doAdmin(t, h, http.MethodGet, path, nil, "", "")
		if w.Code != http.StatusUnauthorized {
			t.Errorf("%s 未认证应当 401，实际 %d", path, w.Code)
		}
	}
}

func TestAdminRejectsWrongPassword(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	w := doAdmin(t, h, http.MethodGet, "/admin/users", nil, "boss", "wrong")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("口令不对应当 401，实际 %d", w.Code)
	}
}

// 用用户 token 当 Basic 凭据必须被拒：两条认证路径不混用。
func TestAdminRejectsTokenAsBasicAuth(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	w := doAdmin(t, h, http.MethodGet, "/admin/users", nil, "paw_TOKEN", "")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("token 当 Basic 口令应当 401，实际 %d", w.Code)
	}
}

func TestCreateUserThenIssueToken(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	w := doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read", "machine.list"},
	}, "boss", "secret")
	if w.Code != http.StatusCreated {
		t.Fatalf("建用户应当 201，实际 %d: %s", w.Code, w.Body.String())
	}

	w = doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "u1", "name": "日常", "scopes": []string{"fs.read"},
	}, "boss", "secret")
	if w.Code != http.StatusCreated {
		t.Fatalf("签 token 应当 201，实际 %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	plain, _ := resp["plaintext"].(string)
	if plain == "" {
		t.Fatalf("创建响应里应当带明文: %s", w.Body.String())
	}
	if !strings.HasPrefix(plain, "paw_") {
		t.Errorf("明文应当带 paw_ 前缀: %q", plain)
	}

	// 列表里不能再出现明文。
	w = doAdmin(t, h, http.MethodGet, "/admin/tokens", nil, "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("列 token 应当 200，实际 %d", w.Code)
	}
	if strings.Contains(w.Body.String(), plain) {
		t.Error("列表响应里不该出现 token 明文")
	}
}

// 用户上限不含的 scope 不能签发——这是权限边界，不是界面提示。
func TestIssueTokenRejectsScopeBeyondCeiling(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	w := doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "u1", "name": "越权", "scopes": []string{"exec.run"},
	}, "boss", "secret")

	if w.Code != http.StatusForbidden {
		t.Fatalf("超出用户上限应当 403，实际 %d: %s", w.Code, w.Body.String())
	}
}

func TestIssueTokenRejectsUnknownUser(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	w := doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "ghost", "name": "x", "scopes": []string{"fs.read"},
	}, "boss", "secret")
	if w.Code != http.StatusNotFound {
		t.Errorf("用户不存在应当 404，实际 %d", w.Code)
	}
}

func TestIssueTokenRejectsEmptyScopes(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	w := doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "u1", "name": "x", "scopes": []string{},
	}, "boss", "secret")
	if w.Code != http.StatusBadRequest {
		t.Errorf("空 scopes 应当 400，实际 %d", w.Code)
	}
}

func TestRevokeTokenEndpoint(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	w := doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "u1", "name": "x", "scopes": []string{"fs.read"},
	}, "boss", "secret")
	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	id, _ := resp["tokenId"].(string)

	w = doAdmin(t, h, http.MethodPost, "/admin/tokens/"+id+"/revoke", nil, "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("吊销应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	w = doAdmin(t, h, http.MethodGet, "/admin/tokens", nil, "boss", "secret")
	if !strings.Contains(w.Body.String(), `"revoked":true`) {
		t.Errorf("吊销后列表应当标 revoked:true: %s", w.Body.String())
	}
}

func TestAdminUnknownPath404(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	w := doAdmin(t, h, http.MethodGet, "/admin/nope", nil, "boss", "secret")
	if w.Code != http.StatusNotFound {
		t.Errorf("未知路径应当 404，实际 %d", w.Code)
	}
}

func TestIssueTokenDefaultsTo30Days(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	w := doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "u1", "name": "x", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	var resp map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &resp)
	if _, ok := resp["expiresAt"]; !ok {
		t.Errorf("没传 expiresAt 时应当自动补 30 天: %s", w.Body.String())
	}
}

func TestIssueTokenRejectsTooLongExpiry(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	w := doAdmin(t, h, http.MethodPost, "/admin/tokens", map[string]any{
		"userId": "u1", "name": "x", "scopes": []string{"fs.read"},
		"expiresAt": "2099-01-01T00:00:00Z",
	}, "boss", "secret")
	if w.Code != http.StatusBadRequest {
		t.Errorf("超过 365 天应当 400，实际 %d", w.Code)
	}
}

func TestUpdateUserScopes(t *testing.T) {
	a, _ := adminRig(t)
	h := a.Handler()

	doAdmin(t, h, http.MethodPost, "/admin/users", map[string]any{
		"userId": "u1", "name": "张三", "scopes": []string{"fs.read"},
	}, "boss", "secret")

	w := doAdmin(t, h, http.MethodPost, "/admin/users/u1/scopes", map[string]any{
		"scopes": []string{"fs.read", "machine.list"},
	}, "boss", "secret")
	if w.Code != http.StatusOK {
		t.Fatalf("改权限应当 200，实际 %d: %s", w.Code, w.Body.String())
	}

	w = doAdmin(t, h, http.MethodGet, "/admin/users", nil, "boss", "secret")
	if !strings.Contains(w.Body.String(), "machine.list") {
		t.Errorf("新权限没写进去: %s", w.Body.String())
	}
}
