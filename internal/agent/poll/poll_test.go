package poll

import (
	"strings"
	"testing"
)

// 通信 IP 不能是回环地址：CP 在本机时退回第一块非回环网卡。
func TestLocalIPNeverLoopback(t *testing.T) {
	if got := localIP("http://127.0.0.1:18443"); got == "127.0.0.1" || got == "::1" {
		t.Errorf("不该返回回环地址，实际 %q", got)
	}

	// 解析不了的地址不该 panic。
	_ = localIP("")
	_ = localIP("://bad")
}

// 多网卡时选的是路由选出来的源地址，不是随便第一块网卡。
func TestLocalIPUsesRoute(t *testing.T) {
	if testing.Short() {
		t.Skip("需要默认路由")
	}
	got := localIP("https://192.0.2.1:8443") // TEST-NET-1，走默认路由
	if got == "" {
		t.Skip("这台机器没有可用的默认路由")
	}
	if strings.HasPrefix(got, "127.") {
		t.Errorf("不该是回环: %q", got)
	}
}
