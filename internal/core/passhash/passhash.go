// Package passhash 提供密码策略与 PBKDF2-HMAC-SHA256 加盐哈希。
//
// 只使用标准库：不引入新的运行时或 cgo 依赖。
package passhash

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

const (
	MinLength   = 12
	iterations  = 210000
	saltBytes   = 16
	keyBytes    = 32
	prefix      = "pbkdf2-sha256"
	tempCharset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*"
)

// Validate 检查密码是否满足安全要求：至少 12 位、至少三类字符、不含用户名、
// 不是常见弱口令。用户名可以为空。
func Validate(userID, password string) error {
	if len([]rune(password)) < MinLength {
		return fmt.Errorf("密码至少 %d 位", MinLength)
	}
	var upper, lower, digit, symbol bool
	for _, r := range password {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsPunct(r) || unicode.IsSymbol(r):
			symbol = true
		case unicode.IsSpace(r):
			return errors.New("密码不能包含空白字符")
		}
	}
	classes := 0
	for _, ok := range []bool{upper, lower, digit, symbol} {
		if ok {
			classes++
		}
	}
	if classes < 3 {
		return errors.New("密码至少包含大写字母、小写字母、数字、符号中的三类")
	}
	if userID != "" && strings.Contains(strings.ToLower(password), strings.ToLower(userID)) {
		return errors.New("密码不能包含用户名")
	}
	weak := map[string]bool{
		"password": true, "123456": true, "12345678": true, "qwerty": true,
		"admin": true, "admin123": true, "letmein": true, "welcome": true,
	}
	if weak[strings.ToLower(password)] {
		return errors.New("密码过于常见，请更换")
	}
	return nil
}

// Hash 生成 pbkdf2-sha256$iterations$salt$hash 格式的哈希。
func Hash(password string) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成密码盐失败: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, keyBytes)
	if err != nil {
		return "", fmt.Errorf("计算密码哈希失败: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s", prefix, iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify 校验明文密码与哈希是否匹配。格式非法一律返回 false。
func Verify(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != prefix {
		return false
	}
	var iter int
	if _, err := fmt.Sscanf(parts[1], "%d", &iter); err != nil || iter <= 0 || iter > 10000000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) == 0 {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Generate 生成一个满足密码策略的随机临时密码。
func Generate() (string, error) {
	const length = 16
	out := make([]byte, 0, length)
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(tempCharset))))
		if err != nil {
			return "", fmt.Errorf("生成临时密码失败: %w", err)
		}
		out = append(out, tempCharset[n.Int64()])
	}
	pw := string(out)
	if err := Validate("", pw); err != nil {
		// 极小概率没凑够三类字符，重试。
		return Generate()
	}
	return pw, nil
}
