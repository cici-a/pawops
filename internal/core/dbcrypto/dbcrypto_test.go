package dbcrypto

import (
	"strings"
	"testing"
)

func TestEncryptDecryptAndParseKey(t *testing.T) {
	hexKey, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseKey(hexKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("key 长度 %d", len(key))
	}
	ct, err := Encrypt(key, "s3cret-密码")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, Prefix) || strings.Contains(ct, "s3cret") {
		t.Fatalf("密文格式不对: %q", ct)
	}
	pt, err := Decrypt(key, ct)
	if err != nil || pt != "s3cret-密码" {
		t.Fatalf("解密失败: %q err=%v", pt, err)
	}
	if _, err := Decrypt(key, "v1:not-base64"); err == nil {
		t.Error("坏密文应解密失败")
	}
	other, _ := GenerateKey()
	otherKey, _ := ParseKey(other)
	if _, err := Decrypt(otherKey, ct); err == nil {
		t.Error("换密钥应解密失败")
	}
	if _, err := ParseKey(""); err != ErrNoKey {
		t.Errorf("空密钥应 ErrNoKey，实际 %v", err)
	}
	if _, err := ParseKey("bad"); err != ErrInvalidKey {
		t.Errorf("坏密钥应 ErrInvalidKey，实际 %v", err)
	}
}
