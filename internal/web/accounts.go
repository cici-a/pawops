package web

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"paw/internal/core/passhash"
	"paw/internal/core/rbac"
)

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

type accountRoleView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type accountView struct {
	UserID             string            `json:"userId"`
	Name               string            `json:"name"`
	RoleID             string            `json:"roleId"`
	RoleIDs            []string          `json:"roleIds"`
	Roles              []accountRoleView `json:"roles"`
	Disabled           bool              `json:"disabled"`
	MustChangePassword bool              `json:"mustChangePassword"`
	CreatedAt          string            `json:"createdAt,omitempty"`
	LastLoginAt        string            `json:"lastLoginAt,omitempty"`
	EffectivePerms     []string          `json:"effectivePerms"`
	IsAdmin            bool              `json:"isAdmin"`
}

func (c *Console) accountView(r *http.Request, userID string) (accountView, error) {
	u, ok, err := c.st.UserByID(r.Context(), userID)
	if err != nil {
		return accountView{}, err
	}
	if !ok {
		return accountView{}, errNotFound
	}
	roleIDs := u.RoleIDs
	if len(roleIDs) == 0 && u.RoleID != "" {
		roleIDs = []string{u.RoleID}
	}
	if roleIDs == nil {
		roleIDs = []string{}
	}
	roles := make([]accountRoleView, 0, len(roleIDs))
	for _, rid := range roleIDs {
		if role, ok, err := c.st.GetRole(r.Context(), rid); err == nil && ok {
			roles = append(roles, accountRoleView{ID: role.ID, Name: role.Name, Enabled: role.Enabled})
		}
	}
	perms, _ := c.st.EffectiveMenuPerms(r.Context(), userID)
	v := accountView{
		UserID: u.UserID, Name: u.Name, RoleID: u.RoleID, RoleIDs: roleIDs, Roles: roles,
		Disabled: u.Disabled, MustChangePassword: u.MustChangePassword,
		EffectivePerms: perms, IsAdmin: u.UserID == rbac.AdminUserID,
	}
	if !u.CreatedAt.IsZero() {
		v.CreatedAt = u.CreatedAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	if !u.LastLoginAt.IsZero() {
		v.LastLoginAt = u.LastLoginAt.UTC().Format("2006-01-02T15:04:05Z07:00")
	}
	return v, nil
}

var errNotFound = &httpError{code: http.StatusNotFound, msg: "资源不存在"}

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

// normalizeAccountRoleIDs 兼容旧字段 roleId，去重并保持非空。
func normalizeAccountRoleIDs(roleIDs []string, roleID string) []string {
	out := make([]string, 0, len(roleIDs)+1)
	seen := map[string]bool{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	for _, id := range roleIDs {
		add(id)
	}
	add(roleID)
	return out
}

func (c *Console) handleAccounts(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/console")
	rest := strings.TrimPrefix(path, "/api/accounts")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			users, err := c.st.ListUsers(r.Context())
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "列账号失败")
				return
			}
			out := make([]accountView, 0, len(users))
			for _, u := range users {
				v, err := c.accountView(r, u.UserID)
				if err != nil {
					writeJSONError(w, http.StatusInternalServerError, "读账号失败")
					return
				}
				out = append(out, v)
			}
			writeJSON(w, http.StatusOK, out)
		case http.MethodPost:
			var req struct {
				UserID   string   `json:"userId"`
				Name     string   `json:"name"`
				RoleID   string   `json:"roleId"`
				RoleIDs  []string `json:"roleIds"`
				Password string   `json:"password"`
			}
			if err := decodeBody(w, r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
				return
			}
			req.UserID = strings.TrimSpace(req.UserID)
			req.Name = strings.TrimSpace(req.Name)
			roleIDs := normalizeAccountRoleIDs(req.RoleIDs, req.RoleID)
			if req.UserID == "" || req.Name == "" || len(roleIDs) == 0 {
				writeJSONError(w, http.StatusBadRequest, "userId、name、roleIds 不能为空")
				return
			}
			temp := ""
			pw := req.Password
			if pw == "" {
				var err error
				temp, err = passhash.Generate()
				if err != nil {
					writeJSONError(w, http.StatusInternalServerError, "生成临时密码失败")
					return
				}
				pw = temp
			}
			if err := passhash.Validate(req.UserID, pw); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			hash, err := passhash.Hash(pw)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "生成密码哈希失败")
				return
			}
			if err := c.st.CreateAccount(r.Context(), req.UserID, req.Name, roleIDs, hash, true); err != nil {
				writeJSONError(w, http.StatusConflict, err.Error())
				return
			}
			_ = c.auditWrite(r.Context(), "account.create", "", "新增账号 "+req.UserID+" 角色 "+strings.Join(roleIDs, ","), "ok")
			resp := map[string]any{"userId": req.UserID, "mustChangePassword": true}
			if temp != "" {
				resp["tempPassword"] = temp
			}
			writeJSON(w, http.StatusCreated, resp)
		default:
			consoleMethodNotAllowed(w, "GET, POST")
		}
		return
	}

	parts := strings.Split(rest, "/")
	id := parts[0]
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "缺少账号 ID")
		return
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			v, err := c.accountView(r, id)
			if err != nil {
				writeJSONError(w, http.StatusNotFound, "账号不存在")
				return
			}
			writeJSON(w, http.StatusOK, v)
		case http.MethodPut:
			var req struct {
				Name               string   `json:"name"`
				RoleID             string   `json:"roleId"`
				RoleIDs            []string `json:"roleIds"`
				Disabled           *bool    `json:"disabled"`
				MustChangePassword *bool    `json:"mustChangePassword"`
			}
			if err := decodeBody(w, r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
				return
			}
			u, ok, err := c.st.UserByID(r.Context(), id)
			if err != nil || !ok {
				writeJSONError(w, http.StatusNotFound, "账号不存在")
				return
			}
			if id == rbac.AdminUserID {
				writeJSONError(w, http.StatusBadRequest, "内置管理员账号不可修改")
				return
			}
			name := strings.TrimSpace(req.Name)
			if name == "" {
				name = u.Name
			}
			roleIDs := normalizeAccountRoleIDs(req.RoleIDs, req.RoleID)
			if len(roleIDs) == 0 {
				roleIDs = u.RoleIDs
				if len(roleIDs) == 0 && u.RoleID != "" {
					roleIDs = []string{u.RoleID}
				}
			}
			must := u.MustChangePassword
			if req.MustChangePassword != nil {
				must = *req.MustChangePassword
			}
			if err := c.st.UpdateAccount(r.Context(), id, name, roleIDs, must); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			if req.Disabled != nil {
				if err := c.st.SetUserDisabled(r.Context(), id, *req.Disabled); err != nil {
					writeJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			_ = c.auditWrite(r.Context(), "account.update", "", "修改账号 "+id, "ok")
			v, _ := c.accountView(r, id)
			writeJSON(w, http.StatusOK, v)
		case http.MethodDelete:
			if err := c.st.DeleteAccount(r.Context(), id); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			_ = c.auditWrite(r.Context(), "account.delete", "", "删除账号 "+id, "ok")
			writeJSON(w, http.StatusOK, map[string]any{"userId": id, "deleted": true})
		default:
			consoleMethodNotAllowed(w, "GET, PUT, DELETE")
		}
		return
	}
	if len(parts) == 2 && parts[1] == "password" && r.Method == http.MethodPost {
		if id == rbac.AdminUserID {
			writeJSONError(w, http.StatusBadRequest, "内置管理员账号不可在此重置密码")
			return
		}
		var req struct {
			Password string `json:"password"`
		}
		_ = decodeBody(w, r, &req)
		if _, ok, _ := c.st.UserByID(r.Context(), id); !ok {
			writeJSONError(w, http.StatusNotFound, "账号不存在")
			return
		}
		temp := ""
		pw := req.Password
		if pw == "" {
			var err error
			temp, err = passhash.Generate()
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "生成临时密码失败")
				return
			}
			pw = temp
		}
		if err := passhash.Validate(id, pw); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := passhash.Hash(pw)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "生成密码哈希失败")
			return
		}
		if err := c.st.SetUserPassword(r.Context(), id, hash, true); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "初始化密码失败")
			return
		}
		_, _ = c.st.DB().ExecContext(r.Context(), `UPDATE tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
			nowUTCString(), id)
		_ = c.auditWrite(r.Context(), "account.password.reset", "", "初始化账号密码 "+id, "ok")
		resp := map[string]any{"userId": id, "mustChangePassword": true}
		if temp != "" {
			resp["tempPassword"] = temp
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	http.NotFound(w, r)
}

func (c *Console) handleRoles(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/console")
	rest := strings.TrimPrefix(path, "/api/roles")
	rest = strings.TrimPrefix(rest, "/")
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			roles, err := c.st.ListRoles(r.Context())
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "列角色失败")
				return
			}
			writeJSON(w, http.StatusOK, roles)
		case http.MethodPost:
			var req struct {
				ID          string   `json:"id"`
				Name        string   `json:"name"`
				Description string   `json:"description"`
				Enabled     *bool    `json:"enabled"`
				Perms       []string `json:"perms"`
			}
			if err := decodeBody(w, r, &req); err != nil {
				writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
				return
			}
			if strings.TrimSpace(req.Name) == "" {
				writeJSONError(w, http.StatusBadRequest, "角色名称不能为空")
				return
			}
			if strings.TrimSpace(req.ID) == "" {
				req.ID = randomID("role_")
			}
			enabled := true
			if req.Enabled != nil {
				enabled = *req.Enabled
			}
			if err := c.st.CreateRole(r.Context(), req.ID, strings.TrimSpace(req.Name), req.Description, enabled, req.Perms); err != nil {
				writeJSONError(w, http.StatusConflict, err.Error())
				return
			}
			_ = c.auditWrite(r.Context(), "role.create", "", "新增角色 "+req.Name, "ok")
			writeJSON(w, http.StatusCreated, map[string]any{"id": req.ID})
		default:
			consoleMethodNotAllowed(w, "GET, POST")
		}
		return
	}
	id := strings.Split(rest, "/")[0]
	if strings.Contains(id, "/") || id == "" {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		role, ok, err := c.st.GetRole(r.Context(), id)
		if err != nil || !ok {
			writeJSONError(w, http.StatusNotFound, "角色不存在")
			return
		}
		writeJSON(w, http.StatusOK, role)
	case http.MethodPut:
		var req struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Enabled     *bool    `json:"enabled"`
			Perms       []string `json:"perms"`
		}
		if err := decodeBody(w, r, &req); err != nil {
			writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
			return
		}
		old, ok, _ := c.st.GetRole(r.Context(), id)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "角色不存在")
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = old.Name
		}
		enabled := old.Enabled
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		if err := c.st.UpdateRole(r.Context(), id, name, req.Description, enabled, req.Perms); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = c.auditWrite(r.Context(), "role.update", "", "修改角色 "+id, "ok")
		role, _, _ := c.st.GetRole(r.Context(), id)
		writeJSON(w, http.StatusOK, role)
	case http.MethodDelete:
		if err := c.st.DeleteRole(r.Context(), id); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = c.auditWrite(r.Context(), "role.delete", "", "删除角色 "+id, "ok")
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "deleted": true})
	default:
		consoleMethodNotAllowed(w, "GET, PUT, DELETE")
	}
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v)
}

func nowUTCString() string { return time.Now().UTC().Format(time.RFC3339) }
