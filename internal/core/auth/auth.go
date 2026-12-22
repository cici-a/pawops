// Package auth 把 Bearer 换成已认证的调用者。
//
// 认证发生在 HTTP 中间件，不在 dispatch 里：dispatch 收的是 Principal，不再碰
// token。验两遍不仅浪费，还会让两处规则分叉——中间件放过、dispatch 拒掉，
// 或者反过来，都会让人查很久。
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"

	"paw/internal/core/dispatch"
)

// Token 是 tokens 表里的一行（不含密文）。
type Token struct {
	ID     string
	UserID string
	Scopes []string
	// Ceiling 是所属用户的权限上限。P1 没有 user_scopes 表，它等于 Scopes；
	// P4 加上之后由 store 从 user_scopes 查出来填这里。
	Ceiling   []string
	ExpiresAt time.Time // 零值表示不过期
	Revoked   bool
}

// Store 按 hash 查 token。
type Store interface {
	TokenByHash(ctx context.Context, hash string) (Token, bool, error)
}

// Authenticator 实现 SDK 的 auth.TokenVerifier。
type Authenticator struct {
	store Store
}

// New 构造 Authenticator。
func New(store Store) (*Authenticator, error) {
	if store == nil {
		return nil, errors.New("auth: 缺 Store")
	}
	return &Authenticator{store: store}, nil
}

// Hash 计算 token 密文的 SHA-256。库里只存它，明文不落盘。
func Hash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// Secret 是一次新签发的 token。
type Secret struct {
	// Plain 是完整密文，**只在签发时显示一次**。
	Plain string
	// Hash 落库。
	Hash string
	// Display 是前 8 位，用于在列表里认出是哪一个。
	Display string
}

// NewSecret 生成一个新的 token 密文。
func NewSecret(prefix string) (Secret, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return Secret{}, fmt.Errorf("auth: 生成随机数失败: %w", err)
	}

	body := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)
	plain := prefix + body

	display := plain
	if len(display) > len(prefix)+8 {
		display = display[:len(prefix)+8]
	}

	return Secret{Plain: plain, Hash: Hash(plain), Display: display}, nil
}

const (
	extraTokenID = "paw.tokenId"
	extraCeiling = "paw.ceiling"
)

// Verify 实现 SDK 的 auth.TokenVerifier。
//
// 失败一律返回 mcpauth.ErrInvalidToken：中间件据此回 401。区分"不存在"、
// "已吊销"、"已过期"对外只会泄露信息，细节进日志。
func (a *Authenticator) Verify(ctx context.Context, token string, req *http.Request) (*mcpauth.TokenInfo, error) {
	if strings.TrimSpace(token) == "" {
		return nil, mcpauth.ErrInvalidToken
	}

	tok, ok, err := a.store.TokenByHash(ctx, Hash(token))
	if err != nil {
		return nil, fmt.Errorf("auth: 查 token 失败: %w", err)
	}
	if !ok || tok.Revoked {
		return nil, mcpauth.ErrInvalidToken
	}
	if !tok.ExpiresAt.IsZero() && time.Now().After(tok.ExpiresAt) {
		return nil, mcpauth.ErrInvalidToken
	}

	return &mcpauth.TokenInfo{
		Scopes:     tok.Scopes,
		Expiration: tok.ExpiresAt,
		UserID:     tok.UserID,
		Extra: map[string]any{
			extraTokenID: tok.ID,
			extraCeiling: tok.Ceiling,
		},
	}, nil
}

// Middleware 返回包住 MCP handler 的中间件。
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return mcpauth.RequireBearerToken(a.Verify, &mcpauth.RequireBearerTokenOptions{
		// 不设全局 Scopes：scope 是逐工具判的。在这里设一个全局要求，会把
		// "这个 token 没有 exec.run" 变成 "这个 token 什么都调不了"。
		//
		// AllowMissingExpiration：我们允许不过期的 token（ExpiresAt 零值），
		// 中间件默认的严格模式会因为缺 Expiration 直接拒。
		AllowMissingExpiration: true,
		// 允许几秒时钟偏差，避免刚签发的 token 在慢一点的机器上被判过期。
		ClockSkew: 5 * time.Second,
	})(next)
}

// PrincipalFromContext 从请求上下文取已认证的调用者。
//
// 取不到就是取不到，不做任何兜底。给个空 Principal 反而危险——那等于用
// 一个"什么权限都没有"的身份继续往下跑，错误信息会指向闸门而不是认证。
func PrincipalFromContext(ctx context.Context) (dispatch.Principal, bool) {
	ti := mcpauth.TokenInfoFromContext(ctx)
	if ti == nil {
		return dispatch.Principal{}, false
	}
	return PrincipalOf(ti), true
}

// PrincipalOf 把 SDK 的 TokenInfo 映射成 dispatch 用的 Principal。
// 单独拆出来是为了能直接单测——SDK 没有提供往 ctx 里塞 TokenInfo 的公开方法。
func PrincipalOf(ti *mcpauth.TokenInfo) dispatch.Principal {
	if ti == nil {
		return dispatch.Principal{}
	}

	p := dispatch.Principal{
		UserID: ti.UserID,
		Scopes: ti.Scopes,
	}
	if v, ok := ti.Extra[extraTokenID].(string); ok {
		p.TokenID = v
	}
	if v, ok := ti.Extra[extraCeiling].([]string); ok {
		p.Ceiling = v
	}

	// Ceiling 缺失就是空——全部拒绝。不拿 Scopes 兜底：那会让"用户上限"
	// 这一层形同虚设，而它正是三重交集里唯一能拦住 token 越权的部分。
	return p
}
