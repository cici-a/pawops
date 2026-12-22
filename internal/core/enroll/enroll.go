// Package enroll 签发与兑换一次性注册凭据。
//
// 凭据一次性、默认 30 分钟过期、可绑定 machineId。绑不绑定是两种模式：
//   - 绑定：硬绑定，部署到别的机器直接拒
//   - 不绑定：首次使用时绑定 agent 自报的 machineId
//
// 不绑定的风险明说：拿到部署包的人就能用它注册一台机器。缓解是 TTL 短 +
// 一次性 + 部署包只有管理端能下载。要严格就在下载页填 machineId。
package enroll

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/store"
)

const (
	// TokenPrefix 是一次性凭据的前缀，便于在日志里一眼认出来。
	TokenPrefix = "paw_enroll_"
	// SecretPrefix 是长期 secret 的前缀。
	SecretPrefix = "paw_"
	// DefaultTTL 是一次性凭据的默认有效期。
	DefaultTTL = 30 * time.Minute
	// MaxTTL 是有效期上限，超过按上限算——过长的凭据等于常驻后门。
	MaxTTL = 24 * time.Hour
)

var (
	// ErrInvalidToken 表示凭据不存在、已用过或已过期。
	//
	// 三种情况刻意不区分：对外区分等于告诉攻击者"这个凭据存在，只是过期了"。
	ErrInvalidToken = errors.New("注册凭据无效、已用过或已过期")
	// ErrMissingMachineID 表示 agent 没上报 machineId。
	ErrMissingMachineID = errors.New("缺少 machineId：agent 必须上报自己的身份")
	// ErrMachineMismatch 表示自报的 machineId 与凭据绑定的不符。
	ErrMachineMismatch = errors.New("machineId 与凭据绑定的不一致")
	// ErrMachineExists 表示未绑定凭据试图覆盖已登记的 machineId。
	ErrMachineExists = errors.New("machineId 已存在，未绑定凭据不能覆盖已有机器")
)

// Issued 是一次签发的结果。Plain **只返回这一次**。
type Issued struct {
	Plain     string
	ExpiresAt time.Time
	MachineID string // 空表示不绑定，首次使用时确定
}

// Redeemed 是兑换成功的结果。
type Redeemed struct {
	MachineID string
	Secret    string // 长期 secret 明文，只返回这一次
}

// Issuer 签发与兑换凭据。
type Issuer struct {
	store *store.Store
}

// New 构造 Issuer。
func New(s *store.Store) (*Issuer, error) {
	if s == nil {
		return nil, errors.New("enroll: 缺 store")
	}
	return &Issuer{store: s}, nil
}

// Issue 签发一条一次性凭据。machineID 可空。
func (i *Issuer) Issue(ctx context.Context, machineID string, ttl time.Duration) (Issued, error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}

	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return Issued{}, fmt.Errorf("enroll: 生成随机数失败: %w", err)
	}
	plain := TokenPrefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(buf)

	machineID = strings.TrimSpace(machineID)
	expiresAt := time.Now().Add(ttl).UTC().Truncate(time.Second)

	if err := i.store.CreateEnrollToken(ctx, auth.Hash(plain), machineID, expiresAt); err != nil {
		return Issued{}, err
	}

	return Issued{Plain: plain, ExpiresAt: expiresAt, MachineID: machineID}, nil
}

// Redeem 用一次性凭据换长期 secret，并登记机器。
func (i *Issuer) Redeem(ctx context.Context, plain, claimedID, platform, agentVersion string, capabilities []string) (Redeemed, error) {
	plain = strings.TrimSpace(plain)
	claimedID = strings.TrimSpace(claimedID)

	if plain == "" {
		return Redeemed{}, ErrInvalidToken
	}
	if claimedID == "" {
		return Redeemed{}, ErrMissingMachineID
	}

	boundID, ok, err := i.store.RedeemEnrollToken(ctx, auth.Hash(plain), time.Now())
	if err != nil {
		return Redeemed{}, err
	}
	if !ok {
		return Redeemed{}, ErrInvalidToken
	}

	// 凭据已经在这一步被占用（used_at 落库）。绑定不符时凭据作废——这是
	// 有意的：一个跑错机器的部署包不该留下还能重试的凭据。
	if boundID != "" && boundID != claimedID {
		return Redeemed{}, fmt.Errorf("%w：凭据绑定 %s，agent 自报 %s", ErrMachineMismatch, boundID, claimedID)
	}
	// 未绑定凭据只能注册新机器：否则拿到部署包的人可以自报已有 machineId，
	// 覆盖该机器的 secret 并接管任务流。已有机器的重置必须由管理端签发绑定凭据。
	if boundID == "" {
		if _, exists, err := i.store.MachineByID(ctx, claimedID); err != nil {
			return Redeemed{}, err
		} else if exists {
			return Redeemed{}, fmt.Errorf("%w：%s", ErrMachineExists, claimedID)
		}
	}

	secret, err := auth.NewSecret(SecretPrefix)
	if err != nil {
		return Redeemed{}, err
	}

	source := "self"
	if boundID != "" {
		source = "declared"
	}

	row := store.MachineRow{
		ID:           claimedID,
		IDSource:     source,
		Platform:     platform,
		AgentVersion: agentVersion,
		Capabilities: capabilities,
	}
	if err := i.store.EnrollMachine(ctx, row, secret.Hash); err != nil {
		return Redeemed{}, err
	}

	return Redeemed{MachineID: claimedID, Secret: secret.Plain}, nil
}
