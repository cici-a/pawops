package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
)

type fakeStore struct {
	tok Token
	ok  bool
	err error
}

func (f fakeStore) TokenByHash(ctx context.Context, hash string) (Token, bool, error) {
	return f.tok, f.ok, f.err
}

func TestNewRejectsNilStore(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil store 应当报错")
	}
}

func TestHashIsDeterministicAndHex(t *testing.T) {
	a := Hash("paw_ABC")
	b := Hash("paw_ABC")
	if a != b {
		t.Fatal("同样的输入应当得到同样的 hash")
	}
	if len(a) != 64 {
		t.Errorf("SHA-256 十六进制应当是 64 字符，实际 %d", len(a))
	}
	if Hash("paw_ABD") == a {
		t.Fatal("不同输入不该撞 hash")
	}
}

func TestNewSecretFormat(t *testing.T) {
	seen := map[string]bool{}

	for i := 0; i < 20; i++ {
		s, err := NewSecret("paw_")
		if err != nil {
			t.Fatalf("NewSecret 失败: %v", err)
		}

		if !strings.HasPrefix(s.Plain, "paw_") {
			t.Errorf("明文应当带前缀: %q", s.Plain)
		}
		if len(s.Plain) <= len("paw_")+8 {
			t.Errorf("明文太短: %q", s.Plain)
		}
		if s.Hash != Hash(s.Plain) {
			t.Error("Hash 与明文对不上")
		}
		if !strings.HasPrefix(s.Plain, s.Display) {
			t.Errorf("Display 应当是明文的前缀: display=%q plain=%q", s.Display, s.Plain)
		}
		if len(s.Display) != len("paw_")+8 {
			t.Errorf("Display 应当是 前缀+8 位，实际 %q", s.Display)
		}
		if seen[s.Plain] {
			t.Fatal("生成了重复的密文")
		}
		seen[s.Plain] = true
	}
}

func TestVerifyOK(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	a, err := New(fakeStore{
		tok: Token{ID: "t1", UserID: "u1", Scopes: []string{"fs.read"}, Ceiling: []string{"fs.read"}, ExpiresAt: exp},
		ok:  true,
	})
	if err != nil {
		t.Fatalf("New 失败: %v", err)
	}

	ti, err := a.Verify(context.Background(), "paw_x", nil)
	if err != nil {
		t.Fatalf("应当通过: %v", err)
	}
	if ti.UserID != "u1" {
		t.Errorf("UserID = %q", ti.UserID)
	}
	if len(ti.Scopes) != 1 || ti.Scopes[0] != "fs.read" {
		t.Errorf("Scopes = %v", ti.Scopes)
	}
	if ti.Extra[extraTokenID] != "t1" {
		t.Errorf("Extra 里应当有 tokenId: %v", ti.Extra)
	}
}

func TestVerifyRejections(t *testing.T) {
	cases := map[string]fakeStore{
		"未知 token": {ok: false},
		"已吊销":      {ok: true, tok: Token{ID: "t1", Revoked: true}},
		"已过期":      {ok: true, tok: Token{ID: "t1", ExpiresAt: time.Now().Add(-time.Hour)}},
	}

	for name, fs := range cases {
		a, _ := New(fs)
		_, err := a.Verify(context.Background(), "paw_x", nil)
		if !errors.Is(err, mcpauth.ErrInvalidToken) {
			t.Errorf("%s 时应当返回 ErrInvalidToken，实际 %v", name, err)
		}
	}
}

func TestVerifyEmptyToken(t *testing.T) {
	a, _ := New(fakeStore{ok: true})

	if _, err := a.Verify(context.Background(), "   ", nil); !errors.Is(err, mcpauth.ErrInvalidToken) {
		t.Errorf("空 token 应当返回 ErrInvalidToken，实际 %v", err)
	}
}

func TestVerifyStoreErrorPropagates(t *testing.T) {
	boom := errors.New("数据库挂了")
	a, _ := New(fakeStore{err: boom})

	_, err := a.Verify(context.Background(), "paw_x", nil)
	if err == nil {
		t.Fatal("存储错误应当报出来")
	}
	if errors.Is(err, mcpauth.ErrInvalidToken) {
		t.Error("存储错误不该被当成 token 无效——那会掩盖真实故障")
	}
	if !strings.Contains(err.Error(), "数据库挂了") {
		t.Errorf("应当带上原因: %v", err)
	}
}

func TestPrincipalOf(t *testing.T) {
	ti := &mcpauth.TokenInfo{
		UserID: "u1",
		Scopes: []string{"fs.read", "exec.run"},
		Extra: map[string]any{
			extraTokenID: "t1",
			extraCeiling: []string{"fs.read"},
		},
	}

	p := PrincipalOf(ti)
	if p.UserID != "u1" || p.TokenID != "t1" {
		t.Errorf("身份不对: %+v", p)
	}
	if len(p.Scopes) != 2 {
		t.Errorf("Scopes 不对: %v", p.Scopes)
	}
	if len(p.Ceiling) != 1 || p.Ceiling[0] != "fs.read" {
		t.Errorf("Ceiling 不对: %v", p.Ceiling)
	}
}

func TestPrincipalOfMissingCeilingFailsClosed(t *testing.T) {
	ti := &mcpauth.TokenInfo{
		UserID: "u1",
		Scopes: []string{"exec.run"},
		Extra:  map[string]any{extraTokenID: "t1"},
	}

	p := PrincipalOf(ti)
	if p.Ceiling != nil {
		t.Errorf("缺上限时应当是空（全部拒绝），不能拿 Scopes 兜底，实际 %v", p.Ceiling)
	}
}

func TestPrincipalFromEmptyContext(t *testing.T) {
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("没有认证信息时应当返回 false")
	}
}

func TestPrincipalOfNil(t *testing.T) {
	if got := PrincipalOf(nil); got.UserID != "" || got.Scopes != nil {
		t.Errorf("nil 应当得到零值，实际 %+v", got)
	}
}

// 编译期确认 Authenticator 满足 SDK 的 TokenVerifier 形状。
var _ func(context.Context, string, *http.Request) (*mcpauth.TokenInfo, error) = (*Authenticator)(nil).Verify
