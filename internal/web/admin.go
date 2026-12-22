// /admin 是用户与口令的管理端接口。
//
// 为什么这些不是 MCP 工具：签发 token、改用户权限上限、吊销 token 都是
// "让调用方扩大自己的能力"。模型能自己签发 token 就等于没有权限边界
// （AGENT.md 硬规则 3）。所以它们只在管理端，走 Basic Auth。
//
// 认证路径与 /mcp 完全分离：这里只认配置里的管理员口令，不认任何用户 token。
package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/store"
)

// Admin 是 /admin 的处理器。
type Admin struct {
	st     *store.Store
	user   string
	sha256 string
}

// NewAdmin 构造 Admin。缺依赖直接报错。
func NewAdmin(st *store.Store, adminUser, adminSHA256 string) (*Admin, error) {
	if st == nil {
		return nil, errors.New("web: 缺 Store")
	}
	if adminUser == "" {
		return nil, errors.New("web: 缺管理员用户名")
	}
	if _, err := hexDecode32(adminSHA256); err != nil {
		return nil, err
	}
	return &Admin{st: st, user: adminUser, sha256: adminSHA256}, nil
}

// Handler 返回挂载到 /admin/ 的处理器。
func (a *Admin) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.authorized(w, r) {
			return
		}
		if rejectCrossSite(w, r) {
			return
		}

		path := strings.TrimPrefix(r.URL.Path, "/admin")
		switch {
		case path == "/users":
			a.handleUsers(w, r)
		case strings.HasPrefix(path, "/users/") && strings.HasSuffix(path, "/scopes"):
			a.handleUserScopes(w, r, strings.TrimSuffix(strings.TrimPrefix(path, "/users/"), "/scopes"))
		case path == "/tokens":
			a.handleTokens(w, r)
		case strings.HasPrefix(path, "/tokens/") && strings.HasSuffix(path, "/revoke"):
			a.handleRevoke(w, r, strings.TrimSuffix(strings.TrimPrefix(path, "/tokens/"), "/revoke"))
		default:
			http.NotFound(w, r)
		}
	})
}

func (a *Admin) authorized(w http.ResponseWriter, r *http.Request) bool {
	u, pass, ok := r.BasicAuth()
	if ok && u == a.user && verifyAdminPassword(r.Context(), a.st, a.user, a.sha256, pass) {
		return true
	}
	w.Header().Set("WWW-Authenticate", `Basic realm="paw"`)
	http.Error(w, "需要管理端认证", http.StatusUnauthorized)
	return false
}

// ── 用户 ───────────────────────────────────

type createUserReq struct {
	UserID string   `json:"userId"`
	Name   string   `json:"name"`
	Scopes []string `json:"scopes"`
}

func (a *Admin) handleUsers(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		users, err := a.st.ListUsers(r.Context())
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "列用户失败")
			return
		}
		if users == nil {
			users = []store.User{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": users})

	case http.MethodPost:
		var req createUserReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		if strings.TrimSpace(req.UserID) == "" || strings.TrimSpace(req.Name) == "" {
			writeJSONError(w, http.StatusBadRequest, "userId 与 name 不能为空")
			return
		}
		if err := a.st.CreateUser(r.Context(), req.UserID, req.Name, req.Scopes); err != nil {
			writeJSONError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"userId": req.UserID, "name": req.Name, "scopes": req.Scopes})

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "只支持 GET 与 POST", http.StatusMethodNotAllowed)
	}
}

func (a *Admin) handleUserScopes(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	if strings.TrimSpace(id) == "" {
		writeJSONError(w, http.StatusBadRequest, "缺少 userId")
		return
	}

	var req struct {
		Scopes []string `json:"scopes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}

	if _, ok, err := a.st.UserByID(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "查用户失败")
		return
	} else if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("用户 %s 不存在", id))
		return
	}

	if err := a.st.SetUserScopes(r.Context(), id, req.Scopes); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "改权限失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"userId": id, "scopes": req.Scopes})
}

// ── 口令 ───────────────────────────────────

type createTokenReq struct {
	UserID    string   `json:"userId"`
	Name      string   `json:"name"`
	Scopes    []string `json:"scopes"`
	ExpiresAt string   `json:"expiresAt,omitempty"`
}

func (a *Admin) handleTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		userID := r.URL.Query().Get("userId")
		rows, err := a.st.ListTokens(r.Context(), userID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "列 token 失败")
			return
		}
		if rows == nil {
			rows = []store.TokenRow{}
		}
		// 列表里没有 hash，也没有明文——结构里就没有这两个字段。
		writeJSON(w, http.StatusOK, map[string]any{"tokens": rows})

	case http.MethodPost:
		a.issueToken(w, r)

	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "只支持 GET 与 POST", http.StatusMethodNotAllowed)
	}
}

func (a *Admin) issueToken(w http.ResponseWriter, r *http.Request) {
	var req createTokenReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if strings.TrimSpace(req.UserID) == "" || strings.TrimSpace(req.Name) == "" {
		writeJSONError(w, http.StatusBadRequest, "userId 与 name 不能为空")
		return
	}
	if len(req.Scopes) == 0 {
		writeJSONError(w, http.StatusBadRequest, "scopes 不能为空：没有权限的 token 什么都调不了")
		return
	}

	user, ok, err := a.st.UserByID(r.Context(), req.UserID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "查用户失败")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("用户 %s 不存在", req.UserID))
		return
	}
	if user.Disabled {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("用户 %s 已被禁用", req.UserID))
		return
	}
	if user.RoleID != "" {
		writeJSONError(w, http.StatusBadRequest, "该账号使用新角色权限模型，请在控制台口令菜单管理 token")
		return
	}

	// 签发的 scope 必须是用户上限的子集。这是权限边界的第一道：界面上
	// "勾不到"只是体验，服务端拒绝才是规则。
	ceiling := map[string]bool{}
	for _, s := range user.Scopes {
		ceiling[s] = true
	}
	for _, s := range req.Scopes {
		if !ceiling[s] {
			writeJSONError(w, http.StatusForbidden,
				fmt.Sprintf("scope %q 超出用户 %s 的权限上限", s, req.UserID))
			return
		}
	}

	// 过期时间：留空默认 30 天，最长 365 天。允许"永不过期"等于允许一个
	// 泄了就一直有效的凭据。
	expiresAt := time.Now().Add(defaultTokenTTL)
	if req.ExpiresAt != "" {
		t, err := time.Parse(time.RFC3339, req.ExpiresAt)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "expiresAt 不是合法 RFC3339")
			return
		}
		expiresAt = t
	}
	if expiresAt.After(time.Now().Add(maxTokenTTL)) {
		writeJSONError(w, http.StatusBadRequest, "expiresAt 超过 365 天上限")
		return
	}
	if !expiresAt.After(time.Now()) {
		writeJSONError(w, http.StatusBadRequest, "expiresAt 必须晚于当前时间")
		return
	}

	secret, err := auth.NewSecret("paw_")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "生成 token 失败")
		return
	}
	tokenID, err := newTokenID()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "生成 token id 失败")
		return
	}

	if err := a.st.CreateToken(r.Context(), tokenID, req.Name, secret.Display, secret.Hash,
		req.Scopes, req.UserID, expiresAt); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "存 token 失败")
		return
	}

	// 明文只在这里出现一次。之后任何接口都只能给 prefix。
	resp := map[string]any{
		"tokenId":   tokenID,
		"name":      req.Name,
		"prefix":    secret.Display,
		"userId":    req.UserID,
		"scopes":    req.Scopes,
		"plaintext": secret.Plain,
	}
	if !expiresAt.IsZero() {
		resp["expiresAt"] = expiresAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (a *Admin) handleRevoke(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "只支持 POST", http.StatusMethodNotAllowed)
		return
	}
	if strings.TrimSpace(id) == "" {
		writeJSONError(w, http.StatusBadRequest, "缺少 token id")
		return
	}
	if err := a.st.RevokeToken(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokenId": id, "revoked": true})
}

const (
	defaultTokenTTL = 30 * 24 * time.Hour
	maxTokenTTL     = 365 * 24 * time.Hour
)

func newTokenID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "tok_" + hex.EncodeToString(buf), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
