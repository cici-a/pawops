package store_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/rbac"
	"paw/internal/core/store"
	_ "paw/internal/modules/all"
)

func openStoreForRBAC(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "paw.db"))
	if err != nil {
		t.Fatalf("Open 失败: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestRolesAccountsAndTokens(t *testing.T) {
	s := openStoreForRBAC(t)
	if err := s.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	ctx := context.Background()
	if err := s.CreateRole(ctx, "role_ops", "运维", "只读+编辑", true,
		[]string{"machines.query", "machines.edit", "db.query"}); err != nil {
		t.Fatalf("CreateRole 失败: %v", err)
	}
	if err := s.CreateRole(ctx, "role_db", "数据库", "查询+编辑", true,
		[]string{"db.query", "db.edit"}); err != nil {
		t.Fatalf("CreateRole 失败: %v", err)
	}
	if err := s.CreateAccount(ctx, "alice", "Alice", []string{"role_ops"}, strings.Repeat("a", 32), true); err != nil {
		t.Fatalf("CreateAccount 失败: %v", err)
	}
	perms, err := s.EffectiveMenuPerms(ctx, "alice")
	if err != nil || len(perms) != 3 {
		t.Fatalf("单角色权限不对: %v err=%v", perms, err)
	}
	if err := s.UpdateAccount(ctx, "alice", "Alice", []string{"role_ops", "role_db"}, true); err != nil {
		t.Fatalf("绑定多角色失败: %v", err)
	}
	roleIDs, err := s.UserRoleIDs(ctx, "alice")
	if err != nil || len(roleIDs) != 2 {
		t.Fatalf("多角色绑定不对: %v err=%v", roleIDs, err)
	}
	perms, _ = s.EffectiveMenuPerms(ctx, "alice")
	if len(perms) != 4 || !rbac.Has(perms, "machines.edit") || !rbac.Has(perms, "db.edit") {
		t.Fatalf("多角色并集不对: %v", perms)
	}
	if err := s.DeleteRole(ctx, "role_ops"); err == nil {
		t.Fatal("被账号引用的角色不应能删除")
	}

	sec1, _ := auth.NewSecret("paw_")
	exp := time.Now().Add(365 * 24 * time.Hour)
	if err := s.CreateAccountToken(ctx, "tok_1", "mcp", sec1.Display, sec1.Hash, "alice",
		[]string{"machines.query", "db.query"}, exp); err != nil {
		t.Fatalf("CreateAccountToken 失败: %v", err)
	}
	tok, ok, err := s.TokenByHash(ctx, sec1.Hash)
	if err != nil || !ok || tok.UserID != "alice" {
		t.Fatalf("TokenByHash 失败: ok=%v err=%v", ok, err)
	}
	hasScope := func(scopes []string, want string) bool {
		for _, sc := range scopes {
			if sc == want {
				return true
			}
		}
		return false
	}
	if !hasScope(tok.Scopes, "machine.list") || hasScope(tok.Scopes, "machine.query_perms_set") {
		t.Fatalf("token scopes 展开不对: %v", tok.Scopes)
	}
	if !hasScope(tok.Ceiling, "machine.list") || !hasScope(tok.Ceiling, "machine.query_perms_set") || !hasScope(tok.Ceiling, "db.query") {
		t.Fatalf("账号 ceiling 应为多角色并集展开: %v", tok.Ceiling)
	}

	sec2, _ := auth.NewSecret("paw_")
	if err := s.CreateAccountToken(ctx, "tok_2", "mcp", sec2.Display, sec2.Hash, "alice",
		[]string{"db.query"}, exp); err != nil {
		t.Fatalf("第二个 token 失败: %v", err)
	}
	if old, ok, _ := s.TokenByHash(ctx, sec1.Hash); ok && !old.Revoked {
		t.Fatal("新建 token 后旧 token 应当立即吊销")
	}
	if err := s.UpdateTokenPerms(ctx, "tok_2", "alice", []string{"machines.query"}); err != nil {
		t.Fatalf("UpdateTokenPerms 失败: %v", err)
	}
	perms2, _ := s.TokenPerms(ctx, "tok_2")
	if len(perms2) != 1 || perms2[0] != "machines.query" {
		t.Fatalf("token 权限修改不对: %v", perms2)
	}
	if err := s.UpdateTokenPerms(ctx, "tok_2", "bob", []string{"db.query"}); err == nil {
		t.Fatal("不能修改别人的 token")
	}
	if err := s.UpdateRole(ctx, "role_ops", "运维", "", false, []string{"machines.query"}); err != nil {
		t.Fatalf("禁用角色失败: %v", err)
	}
	perms, _ = s.EffectiveMenuPerms(ctx, "alice")
	if len(perms) != 2 || !rbac.Has(perms, "db.query") || !rbac.Has(perms, "db.edit") {
		t.Fatalf("禁用 role_ops 后应只保留 role_db 权限: %v", perms)
	}
	if ok, err := s.UserHasEnabledRole(ctx, "alice"); err != nil || !ok {
		t.Fatalf("仍有一个启用角色应可登录: ok=%v err=%v", ok, err)
	}
	if err := s.UpdateRole(ctx, "role_db", "数据库", "", false, []string{"db.query"}); err != nil {
		t.Fatalf("禁用 role_db 失败: %v", err)
	}
	perms, _ = s.EffectiveMenuPerms(ctx, "alice")
	if len(perms) != 0 {
		t.Fatalf("全部角色禁用后权限应为空: %v", perms)
	}
	if ok, err := s.UserHasEnabledRole(ctx, "alice"); err != nil || ok {
		t.Fatalf("全部角色禁用应不可登录: ok=%v err=%v", ok, err)
	}
	if err := s.SetUserDisabled(ctx, "alice", true); err != nil {
		t.Fatalf("禁用账号失败: %v", err)
	}
	if _, ok, _ := s.TokenByHash(ctx, sec2.Hash); ok {
		t.Fatal("账号禁用后 token 应失效")
	}
}

func TestLegacyUserScopesStillWork(t *testing.T) {
	s := openStoreForRBAC(t)
	if err := s.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	ctx := context.Background()
	if err := s.CreateUser(ctx, "legacy", "Legacy", []string{"machine.list", "db.query"}); err != nil {
		t.Fatalf("CreateUser 失败: %v", err)
	}
	perms, err := s.EffectiveMenuPerms(ctx, "legacy")
	if err != nil || len(perms) != 2 || !rbac.Has(perms, "machines.query") || !rbac.Has(perms, "db.query") {
		t.Fatalf("旧账号权限映射不对: %v err=%v", perms, err)
	}
	if ok, err := s.UserHasEnabledRole(ctx, "legacy"); err != nil || !ok {
		t.Fatalf("无角色旧账号应允许登录: ok=%v err=%v", ok, err)
	}
}

func TestSessionsAndAdminPassword(t *testing.T) {
	s := openStoreForRBAC(t)
	if err := s.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	ctx := context.Background()
	plain, exp, err := s.CreateSession(ctx, rbac.AdminUserID, time.Hour)
	if err != nil || !exp.After(time.Now()) {
		t.Fatalf("CreateSession 失败: %v", err)
	}
	uid, ok, err := s.SessionByHash(ctx, plain)
	if err != nil || !ok || uid != rbac.AdminUserID {
		t.Fatalf("SessionByHash 失败: uid=%q ok=%v err=%v", uid, ok, err)
	}
	if err := s.RevokeSession(ctx, plain); err != nil {
		t.Fatalf("RevokeSession 失败: %v", err)
	}
	if _, ok, _ := s.SessionByHash(ctx, plain); ok {
		t.Fatal("吊销后的会话应无效")
	}
	if err := s.SetAdminPasswordHash(ctx, rbac.AdminUserID, "pbkdf2-sha256$x$y$z"); err != nil {
		t.Fatalf("SetAdminPasswordHash 失败: %v", err)
	}
	if h, err := s.AdminPasswordHash(ctx, rbac.AdminUserID); err != nil || h == "" {
		t.Fatalf("AdminPasswordHash 失败: %q err=%v", h, err)
	}
}
