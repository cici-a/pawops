// Package dbcrypto 负责数据库数据源密码的静态加密（AES-256-GCM）。
//
// 密钥来源：paw-cp.json 的 db_key，或环境变量 PAW_CP_DB_KEY。
// 支持 64 位十六进制或标准 base64 编码的 32 字节密钥；没有密钥时拒绝保存
// 数据源，绝不静默明文落库。
package dbcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const Prefix = "v1:"

var (
	ErrNoKey      = errors.New("未配置数据库加密密钥（paw-cp.json 的 db_key 或环境变量 PAW_CP_DB_KEY）")
	ErrInvalidKey = errors.New("数据库加密密钥格式不对：需要 32 字节，写成 64 位十六进制或 base64")
	ErrDecrypt    = errors.New("数据源密码解密失败")
)

// ParseKey 解析密钥。空字符串返回 ErrNoKey；格式错误返回 ErrInvalidKey。
func ParseKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrNoKey
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, ErrInvalidKey
}

// GenerateKey 生成 64 位十六进制的新密钥，供 paw-cp init 写进配置。
func GenerateKey() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("生成数据库加密密钥失败: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// Encrypt 加密明文密码，返回 v1:<base64(nonce+ciphertext)>。
func Encrypt(key []byte, plaintext string) (string, error) {
	if len(key) != 32 {
		return "", ErrInvalidKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("初始化数据库加密失败: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("初始化数据库加密失败: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("生成加密随机数失败: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return Prefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt 解密密文。
func Decrypt(key []byte, ciphertext string) (string, error) {
	if len(key) != 32 {
		return "", ErrInvalidKey
	}
	if !strings.HasPrefix(ciphertext, Prefix) {
		return "", ErrDecrypt
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(ciphertext, Prefix))
	if err != nil {
		return "", ErrDecrypt
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", ErrDecrypt
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", ErrDecrypt
	}
	if len(raw) < gcm.NonceSize() {
		return "", ErrDecrypt
	}
	nonce, sealed := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return "", ErrDecrypt
	}
	return string(plain), nil
}
