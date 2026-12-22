package guard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"paw/internal/module"
)

// mkTree 建一棵测试目录树，返回根。
func mkTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "log"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"log/app.log", "logs/secret.log", "log/sub/inner.log"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func whitelist(roots ...string) module.Whitelist {
	return module.Whitelist{Read: roots}
}

func TestResolveAllowsInsideRoot(t *testing.T) {
	root := mkTree(t)
	g := New(whitelist(filepath.Join(root, "log")))

	got, err := g.Resolve(filepath.Join(root, "log", "app.log"), Read)
	if err != nil {
		t.Fatalf("白名单内的文件应当放行: %v", err)
	}
	if !strings.HasSuffix(got, "app.log") {
		t.Errorf("返回值应当是真实路径，实际 %q", got)
	}
}

func TestResolveAllowsRootItself(t *testing.T) {
	root := mkTree(t)
	g := New(whitelist(filepath.Join(root, "log")))

	if _, err := g.Resolve(filepath.Join(root, "log"), Read); err != nil {
		t.Errorf("根目录本身应当放行: %v", err)
	}
}

// 这条是防回归：根 /x/log 不能匹配 /x/logs/secret。裸 HasPrefix 会放过它。
func TestResolveRejectsSiblingWithSharedPrefix(t *testing.T) {
	root := mkTree(t)
	g := New(whitelist(filepath.Join(root, "log")))

	_, err := g.Resolve(filepath.Join(root, "logs", "secret.log"), Read)
	if err == nil {
		t.Fatal("logs/ 与 log 只差一个字符，但它是白名单外的目录，必须拒")
	}
	if !strings.Contains(err.Error(), "第 5 步") {
		t.Errorf("应当卡在白名单边界判定，实际: %v", err)
	}
}

func TestResolveRejectsRelative(t *testing.T) {
	root := mkTree(t)
	g := New(whitelist(root))

	_, err := g.Resolve("log/app.log", Read)
	if err == nil {
		t.Fatal("相对路径必须拒")
	}
	if !strings.Contains(err.Error(), "第 1 步") {
		t.Errorf("应当卡在绝对路径判定，实际: %v", err)
	}
}

// ".." 一律拒，即使折叠之后落在白名单内。折叠会让日志里看不出调用方想干什么。
func TestResolveRejectsDotDotEvenIfInside(t *testing.T) {
	root := mkTree(t)
	g := New(whitelist(filepath.Join(root, "log")))

	// 手工拼字面量 ".."：filepath.Join 会把 ".." 折叠掉，那样根本测不到第 2 步。
	sep := string(filepath.Separator)
	p := filepath.Join(root, "log", "sub") + sep + ".." + sep + "app.log"
	_, err := g.Resolve(p, Read)
	if err == nil {
		t.Fatal("含 .. 的路径必须拒，不做折叠")
	}
	if !strings.Contains(err.Error(), "第 2 步") {
		t.Errorf("应当卡在 .. 判定，实际: %v", err)
	}
}

func TestResolveRejectsDotDotEscape(t *testing.T) {
	root := mkTree(t)
	g := New(whitelist(filepath.Join(root, "log")))

	sep := string(filepath.Separator)
	p := filepath.Join(root, "log") + sep + ".." + sep + "logs" + sep + "secret.log"
	if _, err := g.Resolve(p, Read); err == nil {
		t.Fatal("越界路径必须拒")
	}
}

// 白名单写了 /root/log，而 /root/log 指向别处时，不解析符号链接等于把那处放开了。
func TestResolveRejectsSymlinkEscape(t *testing.T) {
	root := mkTree(t)
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(root, "log", "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("这个平台建不了符号链接，跳过: %v", err)
	}

	g := New(whitelist(filepath.Join(root, "log")))
	if _, err := g.Resolve(filepath.Join(link, "secret.txt"), Read); err == nil {
		t.Fatal("符号链接指向白名单外，必须拒")
	}
}

func TestResolveDenyMatchesOriginalAndRealPath(t *testing.T) {
	root := mkTree(t)

	// 规则写的是真实文件名。调用方拿符号链接名来访问，也必须被拦。
	g := New(module.Whitelist{
		Read: []string{filepath.Join(root, "log")},
		Deny: []string{"app.log"},
	})

	if _, err := g.Resolve(filepath.Join(root, "log", "app.log"), Read); err == nil {
		t.Fatal("denyPaths 命中的文件必须拒")
	}

	// 白名单内的正常文件不受影响。
	if _, err := g.Resolve(filepath.Join(root, "log", "sub", "inner.log"), Read); err != nil {
		t.Errorf("没命中 deny 的文件应当放行: %v", err)
	}
}

func TestResolveSkipsBadRoots(t *testing.T) {
	root := mkTree(t)
	sep := string(filepath.Separator)

	g := New(module.Whitelist{
		Read: []string{
			"relative/root",                         // 不是绝对路径
			filepath.Join(root, "nope"),             // 不存在
			filepath.Join(root, "log") + sep + "..", // 含 ..
			filepath.Join(root, "log"),              // 唯一有效的根
		},
	})

	if len(g.Roots(Read)) != 1 {
		t.Fatalf("只有 1 个根有效，实际 %d: %v", len(g.Roots(Read)), g.Roots(Read))
	}
	if _, err := g.Resolve(filepath.Join(root, "log", "app.log"), Read); err != nil {
		t.Errorf("有效根应当仍然生效: %v", err)
	}
}

func TestResolveNoRootsDeniesEverything(t *testing.T) {
	root := mkTree(t)
	g := New(module.Whitelist{})

	if _, err := g.Resolve(filepath.Join(root, "log", "app.log"), Read); err == nil {
		t.Fatal("没有白名单根时应当全部拒绝，而不是全部放行")
	}
}

// 第 7 步：硬链接逃逸。只在 Linux 上验证——非 Linux 的 nlink 恒为 1。
func TestResolveRejectsHardlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("硬链接数只在 Linux 上可读，这个平台上第 7 步不生效")
	}

	root := mkTree(t)
	outside := filepath.Join(root, "outside.txt")
	if err := os.WriteFile(outside, []byte("s"), 0o644); err != nil {
		t.Fatal(err)
	}

	inside := filepath.Join(root, "log", "linked.log")
	if err := os.Link(outside, inside); err != nil {
		t.Skipf("建不了硬链接，跳过: %v", err)
	}

	g := New(whitelist(filepath.Join(root, "log")))
	if _, err := g.Resolve(inside, Read); err == nil {
		t.Fatal("nlink > 1 的文件必须拒")
	}
}

func TestModeSelectsRoots(t *testing.T) {
	root := mkTree(t)
	g := New(module.Whitelist{
		Read:  []string{filepath.Join(root, "log")},
		Write: []string{filepath.Join(root, "logs")},
	})

	p := filepath.Join(root, "logs", "secret.log")
	if _, err := g.Resolve(p, Read); err == nil {
		t.Error("logs 不在 read 白名单里，Read 模式应当拒")
	}
	if _, err := g.Resolve(p, Write); err != nil {
		t.Errorf("logs 在 write 白名单里，Write 模式应当放行: %v", err)
	}
}

// 白名单根本身是指向敏感目录的符号链接时，不能把目标目录变成允许根。
func TestNormalizeRootsSkipsSymlinkToProtectedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 没有 /etc")
	}
	root := t.TempDir()
	link := filepath.Join(root, "app")
	if err := os.Symlink("/etc", link); err != nil {
		t.Skipf("建不了符号链接，跳过: %v", err)
	}
	g := New(whitelist(link))
	if len(g.Roots(Read)) != 0 {
		t.Fatalf("指向 /etc 的符号链接根应当被跳过，实际 %v", g.Roots(Read))
	}
	if _, err := g.Resolve(filepath.Join(link, "passwd"), Read); err == nil {
		t.Fatal("不能通过符号链接根读 /etc/passwd")
	}
}
