package passhash

import "testing"

func TestPolicyAndHash(t *testing.T) {
	if err := Validate("alice", "short"); err == nil {
		t.Fatal("短密码应当被拒")
	}
	if err := Validate("alice", "alllowercase123!"); err != nil {
		t.Fatalf("三类字符 12 位以上应当通过: %v", err)
	}
	if err := Validate("alice", "AliceIsHere123!"); err == nil {
		t.Fatal("包含用户名应当被拒")
	}
	if err := Validate("", "password"); err == nil {
		t.Fatal("弱口令应当被拒")
	}
	h, err := Hash("AliceIsHere123!")
	if err != nil {
		t.Fatalf("Hash 失败: %v", err)
	}
	if h == "AliceIsHere123!" || !Verify("AliceIsHere123!", h) {
		t.Fatal("哈希验证失败")
	}
	if Verify("WrongPass123!", h) {
		t.Fatal("错误密码不应通过")
	}
	pw, err := Generate()
	if err != nil || Validate("", pw) != nil {
		t.Fatalf("临时密码不满足策略: %q err=%v", pw, err)
	}
}
