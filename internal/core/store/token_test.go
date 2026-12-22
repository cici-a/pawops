package store

import (
	"context"
	"testing"
	"time"

	"paw/internal/core/auth"
	"paw/internal/module"
)

func migrated(t *testing.T) *Store {
	t.Helper()
	s := openTemp(t)
	if err := s.Migrate(nil); err != nil {
		t.Fatalf("Migrate 失败: %v", err)
	}
	return s
}

// 测试里建一个用户，免得每个用例都重复这三行。
func mustUser(t *testing.T, s *Store, id string, scopes ...string) {
	t.Helper()
	if err := s.CreateUser(context.Background(), id, id, scopes); err != nil {
		t.Fatalf("建用户 %s 失败: %v", id, err)
	}
}

func TestTokenByHashRoundTrip(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read", "fs.range", "exec.run")

	sec, err := auth.NewSecret("paw_")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read", "exec.run"}, "u1", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateToken 失败: %v", err)
	}

	tok, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil {
		t.Fatalf("TokenByHash 失败: %v", err)
	}
	if !ok {
		t.Fatal("刚插入的 token 应当查得到")
	}

	if tok.ID != "t1" || tok.UserID != "u1" {
		t.Errorf("身份字段不对: %+v", tok)
	}
	if len(tok.Scopes) != 2 || tok.Scopes[1] != "fs.read" {
		t.Errorf("scopes 不对: %v", tok.Scopes)
	}
	if tok.Revoked {
		t.Error("刚插入的 token 不该是已吊销")
	}
	if tok.ExpiresAt.IsZero() {
		t.Error("应当带过期时间")
	}
}

// Ceiling 来自 user_scopes，不是 scope 本身。两者可以不同：
// 用户上限比 token 勾选的大是常态。
func TestTokenCeilingComesFromUserScopes(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read", "fs.range", "machine.list")

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	tok, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil || !ok {
		t.Fatalf("查 token 失败: ok=%v err=%v", ok, err)
	}
	if len(tok.Ceiling) != 3 {
		t.Fatalf("Ceiling 应当来自 user_scopes（3 项），实际 %v", tok.Ceiling)
	}
	if len(tok.Scopes) != 1 {
		t.Errorf("Scopes 应当只有 token 勾选的那 1 项，实际 %v", tok.Scopes)
	}
}

// 用户没有 user_scopes 记录时 Ceiling 是空的——全部拒绝，不拿 Scopes 兜底。
func TestTokenWithNoUserScopesHasEmptyCeiling(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1")

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	tok, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil || !ok {
		t.Fatalf("查 token 失败: ok=%v err=%v", ok, err)
	}
	if len(tok.Ceiling) != 0 {
		t.Errorf("没有 user_scopes 时 Ceiling 必须为空，实际 %v", tok.Ceiling)
	}
}

// 用户不存在 → token 无效。
func TestTokenOfMissingUserIsInvalid(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read"}, "ghost", time.Time{}); err != nil {
		t.Fatal(err)
	}

	_, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil {
		t.Fatalf("不该报错: %v", err)
	}
	if ok {
		t.Fatal("用户不存在时 token 应当无效")
	}
}

// 用户被禁用 → token 无效。
func TestTokenOfDisabledUserIsInvalid(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")
	if _, err := s.DB().Exec(`UPDATE users SET disabled_at = ? WHERE user_id = ?`,
		time.Now().UTC().Format(time.RFC3339), "u1"); err != nil {
		t.Fatal(err)
	}

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	_, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil {
		t.Fatalf("不该报错: %v", err)
	}
	if ok {
		t.Fatal("用户被禁用后 token 应当无效")
	}
}

func TestTokenByHashUnknown(t *testing.T) {
	s := migrated(t)

	_, ok, err := s.TokenByHash(context.Background(), "不存在的hash")
	if err != nil {
		t.Fatalf("不该报错: %v", err)
	}
	if ok {
		t.Fatal("不该查得到")
	}
}

func TestTokenWithoutExpiry(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	tok, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil || !ok {
		t.Fatalf("应当查得到: ok=%v err=%v", ok, err)
	}
	if !tok.ExpiresAt.IsZero() {
		t.Error("没设过期时间时应当是零值")
	}
}

func TestTokenRevoked(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash,
		[]string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	if _, err := s.DB().Exec(`UPDATE tokens SET revoked_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339), "t1"); err != nil {
		t.Fatal(err)
	}

	tok, ok, err := s.TokenByHash(ctx, sec.Hash)
	if err != nil || !ok {
		t.Fatalf("吊销后仍然应当查得到（由调用方判断）: ok=%v err=%v", ok, err)
	}
	if !tok.Revoked {
		t.Error("revoked_at 有值就应当是已吊销")
	}
}

func TestCreateTokenRejectsDuplicateHash(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")

	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "a", "x", sec.Display, sec.Hash, []string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, "b", "y", "paw_", sec.Hash, []string{"fs.read"}, "u1", time.Time{}); err == nil {
		t.Fatal("同一个 hash 插两次应当被 UNIQUE 约束拒掉")
	}
}

// ── 吊销与列表 ────────────────────────────────

func TestRevokeTokenOnlyAffectsOne(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")

	sec1, _ := auth.NewSecret("paw_")
	sec2, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "a", sec1.Display, sec1.Hash, []string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateToken(ctx, "t2", "b", sec2.Display, sec2.Hash, []string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	if err := s.RevokeToken(ctx, "t1"); err != nil {
		t.Fatalf("吊销失败: %v", err)
	}

	tok1, _, _ := s.TokenByHash(ctx, sec1.Hash)
	tok2, _, _ := s.TokenByHash(ctx, sec2.Hash)
	if !tok1.Revoked {
		t.Error("t1 应当已吊销")
	}
	if tok2.Revoked {
		t.Error("吊销 t1 不该影响 t2")
	}
}

func TestRevokeUnknownTokenErrors(t *testing.T) {
	s := migrated(t)

	if err := s.RevokeToken(context.Background(), "nope"); err == nil {
		t.Fatal("吊销不存在的 token 应当报错")
	}
}

func TestRevokeIsIdempotent(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")
	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "a", sec.Display, sec.Hash, []string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	if err := s.RevokeToken(ctx, "t1"); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeToken(ctx, "t1"); err != nil {
		t.Fatalf("重复吊销应当幂等: %v", err)
	}
}

func TestListTokensHasNoHash(t *testing.T) {
	s := migrated(t)
	ctx := context.Background()

	mustUser(t, s, "u1", "fs.read")
	sec, _ := auth.NewSecret("paw_")
	if err := s.CreateToken(ctx, "t1", "n", sec.Display, sec.Hash, []string{"fs.read"}, "u1", time.Time{}); err != nil {
		t.Fatal(err)
	}

	rows, err := s.ListTokens(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("应当有 1 条，实际 %d", len(rows))
	}
	if rows[0].Prefix != sec.Display {
		t.Errorf("prefix 不对: %q", rows[0].Prefix)
	}
	if len(rows[0].Scopes) != 1 || rows[0].Scopes[0] != "fs.read" {
		t.Errorf("scopes 不对: %v", rows[0].Scopes)
	}
}

// ── 迁移 ──────────────────────────────────────

// P1 的库升级到 P4：老 tokens.scopes JSON 要拆进 token_scopes，
// 而且 admin 必须拿到全权限——否则 bootstrap token 升级即全挂。
func TestMigrateBackfillsLegacyTokensAndAdmin(t *testing.T) {
	s := openTemp(t)

	// 先只跑到 P1 的表结构，手工插一条"老格式" token。
	if err := s.Migrate(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(
		`INSERT INTO tokens (id, name, prefix, hash, scopes, user_id, created_at)
		 VALUES ('old', 'bootstrap', 'paw_', 'hash-old', '["fs.read","machine.list"]', 'admin', ?)`,
		time.Now().UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}

	// 再跑一次带模块的迁移。
	mods := []*module.Module{
		{Name: "fs", SubPerms: []string{"read", "range"}},
		{Name: "machine", SubPerms: []string{"list"}},
	}
	if err := s.Migrate(mods); err != nil {
		t.Fatalf("第二次迁移失败: %v", err)
	}

	ctx := context.Background()

	// 1. token_scopes 从 JSON 补齐了
	scopes, err := s.tokenScopes(ctx, "old")
	if err != nil {
		t.Fatal(err)
	}
	if len(scopes) != 2 {
		t.Fatalf("旧 token 的 scopes 应当被拆成 2 条，实际 %v", scopes)
	}

	// 2. admin 有全权限
	admin, ok, err := s.UserByID(ctx, "admin")
	if err != nil || !ok {
		t.Fatalf("admin 用户应当被建出来: ok=%v err=%v", ok, err)
	}
	want := map[string]bool{"fs.read": true, "fs.range": true, "machine.list": true}
	if len(admin.Scopes) != len(want) {
		t.Fatalf("admin 应当有 %d 项全权限，实际 %v", len(want), admin.Scopes)
	}
	for _, sc := range admin.Scopes {
		if !want[sc] {
			t.Errorf("admin 多了不该有的权限 %q", sc)
		}
	}
}

// 迁移幂等：跑两次结果一样，不重复插入。
func TestMigrateIsIdempotentForUsers(t *testing.T) {
	s := openTemp(t)
	mods := []*module.Module{{Name: "fs", SubPerms: []string{"read"}}}

	if err := s.Migrate(mods); err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(mods); err != nil {
		t.Fatalf("第二次迁移失败: %v", err)
	}

	users, err := s.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].UserID != "admin" {
		t.Errorf("应当只有一个 admin 用户，实际 %+v", users)
	}
	if len(users[0].Scopes) != 1 {
		t.Errorf("权限不该重复，实际 %v", users[0].Scopes)
	}
}
