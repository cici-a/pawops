package web

import (
	"net/http"
	"strings"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/rbac"
	"paw/internal/core/store"
)

func (c *Console) handleMyTokens(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFrom(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "未登录")
		return
	}
	switch r.Method {
	case http.MethodGet:
		listUser := id.UserID
		if id.IsAdmin {
			listUser = ""
		}
		rows, err := c.st.ListTokens(r.Context(), listUser)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "列 token 失败")
			return
		}
		if id.IsAdmin {
			if users, uerr := c.st.ListUsers(r.Context()); uerr == nil {
				names := make(map[string]string, len(users))
				for _, u := range users {
					names[u.UserID] = u.Name
				}
				for i := range rows {
					rows[i].UserName = names[rows[i].UserID]
				}
			}
		}
		writeJSON(w, http.StatusOK, myTokenViews(rows))
	case http.MethodPost:
		var req struct {
			Name  string   `json:"name"`
			Perms []string `json:"perms"`
		}
		_ = decodeBody(w, r, &req)
		perms := req.Perms
		if len(perms) == 0 {
			perms = id.Perms
		}
		clean, ok := rbac.CleanPerms(perms)
		if !ok || len(clean) == 0 {
			writeJSONError(w, http.StatusBadRequest, "权限不能为空或含非法项")
			return
		}
		for _, p := range clean {
			if !rbac.Has(id.Perms, p) {
				writeJSONError(w, http.StatusForbidden, "不能授予超出当前账号最大权限的项: "+p)
				return
			}
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "mcp"
		}
		secret, err := auth.NewSecret("paw_")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "生成 token 失败")
			return
		}
		tokenID := randomID("tok_")
		expiresAt := time.Now().UTC().Add(365 * 24 * time.Hour)
		if err := c.st.CreateAccountToken(r.Context(), tokenID, name, secret.Display, secret.Hash, id.UserID, clean, expiresAt); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = c.auditWrite(r.Context(), "token.create", "", "创建 token "+tokenID+" 权限 "+strings.Join(clean, ","), "ok")
		writeJSON(w, http.StatusCreated, map[string]any{
			"tokenId": tokenID, "name": name, "prefix": secret.Display,
			"plaintext": secret.Plain, "perms": clean,
			"expiresAt": expiresAt.Format(time.RFC3339),
		})
	default:
		consoleMethodNotAllowed(w, "GET, POST")
	}
}

func (c *Console) handleMyTokenAction(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFrom(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "未登录")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/console/api/tokens/")
	tokenID := strings.Trim(strings.Split(path, "/")[0], "/")
	if tokenID == "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodPut:
		var req struct {
			Perms []string `json:"perms"`
		}
		if err := decodeBody(w, r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		clean, ok := rbac.CleanPerms(req.Perms)
		if !ok || len(clean) == 0 {
			writeJSONError(w, http.StatusBadRequest, "权限不能为空或含非法项")
			return
		}
		for _, p := range clean {
			if !rbac.Has(id.Perms, p) {
				writeJSONError(w, http.StatusForbidden, "不能授予超出当前账号最大权限的项: "+p)
				return
			}
		}
		if err := c.st.UpdateTokenPerms(r.Context(), tokenID, id.UserID, clean); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = c.auditWrite(r.Context(), "token.perms.set", "", "修改 token 权限 "+tokenID, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"tokenId": tokenID, "perms": clean})
	case http.MethodDelete:
		if err := c.st.RevokeUserToken(r.Context(), tokenID, id.UserID); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = c.auditWrite(r.Context(), "token.revoke", "", "吊销 token "+tokenID, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"tokenId": tokenID, "revoked": true})
	default:
		consoleMethodNotAllowed(w, "PUT, DELETE")
	}
}

// myTokenView 是 /console/api/tokens 的对外视图：不包含旧兼容字段 scopes，
// 只暴露当前菜单权限 perms；旧二进制回滚仍读取库里的 token_scopes。
type myTokenView struct {
	TokenID     string    `json:"tokenId"`
	Name        string    `json:"name"`
	Prefix      string    `json:"prefix"`
	UserID      string    `json:"userId"`
	UserName    string    `json:"userName,omitempty"`
	Perms       []string  `json:"perms"`
	PermVersion int       `json:"permVersion"`
	Legacy      bool      `json:"legacy"`
	CreatedAt   time.Time `json:"createdAt"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"`
	Revoked     bool      `json:"revoked"`
}

func myTokenViews(rows []store.TokenRow) []myTokenView {
	out := make([]myTokenView, 0, len(rows))
	for _, t := range rows {
		perms := t.Perms
		if perms == nil {
			perms = []string{}
		}
		out = append(out, myTokenView{
			TokenID: t.ID, Name: t.Name, Prefix: t.Prefix, UserID: t.UserID,
			UserName: t.UserName, Perms: perms, PermVersion: t.PermVersion,
			Legacy: t.Legacy, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, Revoked: t.Revoked,
		})
	}
	return out
}
