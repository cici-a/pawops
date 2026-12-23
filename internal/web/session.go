package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"paw/internal/core/passhash"
	"paw/internal/core/rbac"
	"paw/internal/core/store"
)

const sessionCookieName = "paw_session"

type identity struct {
	UserID     string
	IsAdmin    bool
	Perms      []string
	MustChange bool
}

type identityKey struct{}

func withIdentity(ctx context.Context, id identity) context.Context {
	return context.WithValue(ctx, identityKey{}, id)
}

func identityFrom(r *http.Request) (identity, bool) {
	id, ok := r.Context().Value(identityKey{}).(identity)
	return id, ok
}

// verifyAdminPassword 优先校验数据库里的新哈希，其次回退配置里的旧 SHA-256。
func verifyAdminPassword(ctx context.Context, st *store.Store, adminUser, cfgSHA, pass string) bool {
	if st != nil {
		if h, err := st.AdminPasswordHash(ctx, adminUser); err == nil && h != "" {
			return passhash.Verify(pass, h)
		}
	}
	sum := sha256.Sum256([]byte(pass))
	want, err := hexDecode32(cfgSHA)
	if err != nil {
		return false
	}
	if subtle.ConstantTimeCompare(sum[:], want[:]) != 1 {
		return false
	}
	if st != nil {
		if h, err := passhash.Hash(pass); err == nil {
			_ = st.SetAdminPasswordHash(ctx, adminUser, h)
		}
	}
	return true
}

func (c *Console) authenticate(r *http.Request) (identity, bool) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		userID, ok, err := c.st.SessionByHash(r.Context(), cookie.Value, isUserActivity(r))
		if err == nil && ok {
			if userID == rbac.AdminUserID || userID == c.user {
				return identity{UserID: c.user, IsAdmin: true, Perms: rbac.AllPerms()}, true
			}
			u, ok, err := c.st.UserByID(r.Context(), userID)
			if err == nil && ok && !u.Disabled {
				if hasEnabled, herr := c.st.UserHasEnabledRole(r.Context(), userID); herr == nil && hasEnabled {
					perms, perr := c.st.EffectiveMenuPerms(r.Context(), userID)
					if perr == nil {
						return identity{UserID: userID, Perms: perms, MustChange: u.MustChangePassword}, true
					}
				}
			}
		}
	}
	return identity{}, false
}

// isUserActivity 判断本次请求是否应刷新会话活跃时间：显式活动头或页面访问算活动，
// 普通 API 轮询不算。
func isUserActivity(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Header.Get("X-Paw-Activity") == "1" {
		return true
	}
	path := strings.TrimPrefix(r.URL.Path, "/console")
	if path == "/api" || strings.HasPrefix(path, "/api/") {
		return false
	}
	return true
}

func (c *Console) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	var req struct {
		UserID   string `json:"userId"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	req.UserID = strings.TrimSpace(req.UserID)
	if req.UserID == "" || req.Password == "" {
		writeJSONError(w, http.StatusBadRequest, "账号和密码不能为空")
		return
	}
	isAdmin := false
	if req.UserID == c.user && verifyAdminPassword(r.Context(), c.st, c.user, c.sha256, req.Password) {
		isAdmin = true
	} else {
		u, ok, err := c.st.UserByID(r.Context(), req.UserID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "查询账号失败")
			return
		}
		if !ok || u.Disabled || u.PasswordHash == "" || !passhash.Verify(req.Password, u.PasswordHash) {
			writeJSONError(w, http.StatusUnauthorized, "账号或密码错误")
			return
		}
		hasEnabled, err := c.st.UserHasEnabledRole(r.Context(), u.UserID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "查询账号角色失败")
			return
		}
		if !hasEnabled {
			writeJSONError(w, http.StatusForbidden, "账号没有可用角色")
			return
		}
		_, _ = c.st.DB().ExecContext(r.Context(), `UPDATE users SET last_login_at = ?, updated_at = ? WHERE user_id = ?`,
			time.Now().UTC().Format(time.RFC3339), time.Now().UTC().Format(time.RFC3339), req.UserID)
	}
	if isAdmin {
		now := time.Now().UTC().Format(time.RFC3339)
		_, _ = c.st.DB().ExecContext(r.Context(), `UPDATE users SET last_login_at = ?, updated_at = ? WHERE user_id = ?`,
			now, now, rbac.AdminUserID)
	}
	sessionUser := req.UserID
	if isAdmin {
		sessionUser = rbac.AdminUserID
	}
	plain, exp, err := c.st.CreateSession(r.Context(), sessionUser, 24*time.Hour)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "创建会话失败")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    plain,
		Path:     "/console",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		Expires:  exp,
		MaxAge:   int(time.Until(exp).Seconds()),
	})
	perms := rbac.AllPerms()
	mustChange := false
	if !isAdmin {
		perms, _ = c.st.EffectiveMenuPerms(r.Context(), req.UserID)
		if u, ok, _ := c.st.UserByID(r.Context(), req.UserID); ok {
			mustChange = u.MustChangePassword
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"userId": req.UserID, "isAdmin": isAdmin, "perms": perms, "mustChangePassword": mustChange,
	})
}

func (c *Console) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	if cookie, err := r.Cookie(sessionCookieName); err == nil && cookie.Value != "" {
		_ = c.st.RevokeSession(r.Context(), cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/console", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (c *Console) handleMe(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFrom(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "未登录")
		return
	}
	resp := map[string]any{
		"userId": id.UserID, "isAdmin": id.IsAdmin, "perms": id.Perms, "mustChangePassword": id.MustChange,
		"name": "", "roles": []string{}, "disabled": false,
		"diskUsage":          c.featureOn("diskusage"),
		"procScan":           c.featureOn("procscan"),
		"sessionIdleSeconds": int(store.SessionIdleTimeout / time.Second),
	}
	if id.IsAdmin {
		resp["name"] = "内置管理员"
		resp["roles"] = []string{"内置管理员"}
		if u, ok, err := c.st.UserByID(r.Context(), rbac.AdminUserID); err == nil && ok {
			if !u.CreatedAt.IsZero() {
				resp["createdAt"] = u.CreatedAt
			}
			if !u.LastLoginAt.IsZero() {
				resp["lastLoginAt"] = u.LastLoginAt
			}
		}
	} else if u, ok, err := c.st.UserByID(r.Context(), id.UserID); err == nil && ok {
		resp["name"] = u.Name
		resp["mustChangePassword"] = u.MustChangePassword
		resp["disabled"] = u.Disabled
		if !u.CreatedAt.IsZero() {
			resp["createdAt"] = u.CreatedAt
		}
		if !u.LastLoginAt.IsZero() {
			resp["lastLoginAt"] = u.LastLoginAt
		}
		ids := u.RoleIDs
		if len(ids) == 0 && u.RoleID != "" {
			ids = []string{u.RoleID}
		}
		names := []string{}
		if roles, rerr := c.st.ListRoles(r.Context()); rerr == nil {
			byID := map[string]string{}
			for _, role := range roles {
				byID[role.ID] = role.Name
			}
			for _, rid := range ids {
				if n, ok := byID[rid]; ok {
					names = append(names, n)
				} else {
					names = append(names, rid)
				}
			}
		}
		resp["roles"] = names
	}
	writeJSON(w, http.StatusOK, resp)
}

func (c *Console) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		consoleMethodNotAllowed(w, http.MethodPost)
		return
	}
	id, ok := identityFrom(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "未登录")
		return
	}
	var req struct {
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if err := passhash.Validate(id.UserID, req.NewPassword); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if id.IsAdmin {
		if !verifyAdminPassword(r.Context(), c.st, c.user, c.sha256, req.OldPassword) {
			writeJSONError(w, http.StatusBadRequest, "旧密码错误")
			return
		}
		h, err := passhash.Hash(req.NewPassword)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "生成密码哈希失败")
			return
		}
		if err := c.st.SetAdminPasswordHash(r.Context(), c.user, h); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "保存密码失败")
			return
		}
		_ = c.st.RevokeUserSessions(r.Context(), rbac.AdminUserID)
	} else {
		u, ok, err := c.st.UserByID(r.Context(), id.UserID)
		if err != nil || !ok {
			writeJSONError(w, http.StatusUnauthorized, "账号不存在")
			return
		}
		if u.PasswordHash == "" || !passhash.Verify(req.OldPassword, u.PasswordHash) {
			writeJSONError(w, http.StatusBadRequest, "旧密码错误")
			return
		}
		h, err := passhash.Hash(req.NewPassword)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "生成密码哈希失败")
			return
		}
		if err := c.st.SetUserPassword(r.Context(), id.UserID, h, false); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "保存密码失败")
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName, Value: "", Path: "/console", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relogin": true})
}

// routeRequirement 返回控制台接口所需的菜单权限。未登记的接口默认仅管理员可访问。
func routeRequirement(method, path string) (perm string, adminOnly bool, public bool) {
	switch {
	case path == "/api/auth/login" && method == http.MethodPost:
		return "", false, true
	case path == "/api/auth/logout", path == "/api/auth/me", path == "/api/auth/change-password":
		return "", false, false
	case path == "/api/accounts" || strings.HasPrefix(path, "/api/accounts/"):
		return "", true, false
	case path == "/api/roles" || strings.HasPrefix(path, "/api/roles/"):
		return "", true, false
	case path == "/api/deploy" || strings.HasPrefix(path, "/api/deploy/"):
		return "", true, false
	case path == "/api/tokens" || strings.HasPrefix(path, "/api/tokens/"):
		if method == http.MethodGet {
			return rbac.Perm("tokens", rbac.ActionQuery), false, false
		}
		return rbac.Perm("tokens", rbac.ActionEdit), false, false
	case path == "/api/approvals" || strings.HasPrefix(path, "/api/approvals/"):
		if method == http.MethodGet {
			return rbac.Perm("approvals", rbac.ActionQuery), false, false
		}
		return rbac.Perm("approvals", rbac.ActionEdit), false, false
	case path == "/api/machines" || strings.HasPrefix(path, "/api/machines/") || path == "/api/fleet/summary":
		if method == http.MethodGet {
			return rbac.Perm("machines", rbac.ActionQuery), false, false
		}
		return rbac.Perm("machines", rbac.ActionEdit), false, false
	case strings.HasPrefix(path, "/api/container/"):
		return rbac.Perm("container", rbac.ActionQuery), false, false
	case path == "/api/db/query" || path == "/api/db/explain":
		return rbac.Perm("db", rbac.ActionQuery), false, false
	case path == "/api/db/sources":
		if method == http.MethodGet {
			return rbac.Perm("db", rbac.ActionQuery), false, false
		}
		return rbac.Perm("db", rbac.ActionEdit), false, false
	case strings.HasPrefix(path, "/api/db/sources/"):
		if strings.HasSuffix(path, "/test") {
			return rbac.Perm("db", rbac.ActionEdit), false, false
		}
		if method == http.MethodGet {
			return rbac.Perm("db", rbac.ActionQuery), false, false
		}
		return rbac.Perm("db", rbac.ActionEdit), false, false
	case path == "/api/events":
		return rbac.Perm("events", rbac.ActionQuery), false, false
	case path == "/api/scripts":
		if method == http.MethodGet {
			return rbac.Perm("scripts", rbac.ActionQuery), false, false
		}
		return rbac.Perm("scripts", rbac.ActionEdit), false, false
	case path == "/api/scripts/meta" || path == "/api/scripts/run":
		return rbac.Perm("scripts", rbac.ActionEdit), false, false
	case path == "/api/files/settings" || path == "/api/files/backups" || path == "/api/files/download":
		return rbac.Perm("files", rbac.ActionQuery), false, false
	case path == "/api/files/upload" || path == "/api/files/restore":
		return rbac.Perm("files", rbac.ActionEdit), false, false
	case strings.HasPrefix(path, "/api/fe/"):
		if strings.HasSuffix(path, "/upload") || strings.HasSuffix(path, "/rollback") {
			return rbac.Perm("fe", rbac.ActionEdit), false, false
		}
		if method == http.MethodGet {
			return rbac.Perm("fe", rbac.ActionQuery), false, false
		}
		return rbac.Perm("fe", rbac.ActionEdit), false, false
	case strings.HasPrefix(path, "/api/be/"):
		if strings.HasSuffix(path, "/upload") || strings.HasSuffix(path, "/rollback") {
			return rbac.Perm("be", rbac.ActionEdit), false, false
		}
		if method == http.MethodGet {
			return rbac.Perm("be", rbac.ActionQuery), false, false
		}
		return rbac.Perm("be", rbac.ActionEdit), false, false
	case strings.HasPrefix(path, "/api/process/"):
		if (path == "/api/process/config" || path == "/api/process/batch/configs") && method == http.MethodGet {
			return rbac.Perm("processes", rbac.ActionQuery), false, false
		}
		return rbac.Perm("processes", rbac.ActionEdit), false, false
	}
	return "", true, false
}

func mustChangeAllowed(path string) bool {
	return path == "/api/auth/me" || path == "/api/auth/logout" || path == "/api/auth/change-password"
}
