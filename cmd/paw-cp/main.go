// Command paw-cp 是控制面：MCP 服务端 + agent 通道 + 部署页。
//
// 三个子命令：
//
//	init    生成配置、建库、写 bootstrap token（明文只打印一次）
//	serve   起服务
//	enroll  签发一次性注册凭据（没有浏览器时用）
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"paw/internal/core/auth"
	"paw/internal/core/config"
	"paw/internal/core/dbcrypto"
	"paw/internal/core/enroll"
	"paw/internal/core/store"
	"paw/internal/module"

	// 引入全部模块，触发它们的 init() 注册。
	_ "paw/internal/modules/all"
)

// Version 在构建时用 -ldflags 覆盖。
var Version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "init":
		err = runInit(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "enroll":
		err = runEnroll(os.Args[2:])
	case "version", "-version", "--version":
		fmt.Println(Version)
		return
	case "help", "-h", "--help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "未知子命令 %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "paw-cp: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `paw-cp — Paw 运维控制面

用法:
  paw-cp init    -config ./paw-cp.json [-db ./paw-cp.db] [-listen :8443]
  paw-cp serve   -config ./paw-cp.json
  paw-cp enroll  -config ./paw-cp.json [-machine-id 主机名] [-ttl 30m]
  paw-cp version

init 会打印 admin 口令与 bootstrap token 的明文，各只出现这一次。
`)
}

// ── init ──────────────────────────────────

func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	configPath := fs.String("config", "./paw-cp.json", "配置文件输出路径")
	dbPath := fs.String("db", "./paw-cp.db", "SQLite 数据库路径")
	listen := fs.String("listen", ":8443", "监听地址")
	_ = fs.Parse(args)

	// 不覆盖已有配置：里面的 admin 口令 hash 与库里的 bootstrap token 是配套的，
	// 覆盖配置文件会让已经发出去的 token 全部对不上。
	if _, err := os.Stat(*configPath); err == nil {
		return fmt.Errorf("%s 已存在，不覆盖；要重建请先手动删除", *configPath)
	}

	adminSecret, err := auth.NewSecret("")
	if err != nil {
		return err
	}
	dbKey, err := dbcrypto.GenerateKey()
	if err != nil {
		return err
	}

	cfg := &config.Config{
		Listen:            *listen,
		DB:                *dbPath,
		Admin:             config.Admin{User: "admin", PasswordSHA256: adminSecret.Hash},
		PackagesDir:       config.DefaultPackagesDir,
		DBKey:             dbKey,
		PollWait:          config.Duration(config.DefaultPollWait),
		HeartbeatInterval: config.Duration(config.DefaultHeartbeatInterval),
		TaskDeadline:      config.Duration(config.DefaultTaskDeadline),
	}

	if err := writeConfig(*configPath, cfg); err != nil {
		return err
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	if err := st.Migrate(module.All()); err != nil {
		return err
	}

	// bootstrap token 只写进 tokens 表，不写配置——两处各存一份 hash，
	// 改了其中一处就会出现"永远登不上"。
	ctx := context.Background()
	token, err := auth.NewSecret("paw_")
	if err != nil {
		return err
	}
	tokenID, err := newID("tok_")
	if err != nil {
		return err
	}
	scopes := allScopes()
	if err := st.CreateToken(ctx, tokenID, "bootstrap", token.Display, token.Hash,
		scopes, "admin", time.Time{}); err != nil {
		return err
	}

	fmt.Printf(`初始化完成。

配置文件   %s
数据库     %s
监听       %s

admin 用户名   %s
admin 口令     %s
bootstrap token %s

这三项**只显示这一次**。token 覆盖全部 %d 个子权限：
  %v

下一步：
  1. 把配置里的 tls.cert / tls.key 填上（/deploy 没有 TLS 会拒绝出包）
  2. paw-cp serve -config %s
`,
		*configPath, *dbPath, *listen,
		cfg.Admin.User, adminSecret.Plain, token.Plain,
		len(scopes), scopes,
		*configPath)

	return nil
}

func writeConfig(path string, cfg *config.Config) error {
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化配置失败: %w", err)
	}
	b = append(b, '\n')

	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("建目录 %s 失败: %w", dir, err)
		}
	}
	// 0600：配置里有 admin 口令的 hash。
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return fmt.Errorf("写配置 %s 失败: %w", path, err)
	}
	return nil
}

// allScopes 收集全部模块的全部子权限，bootstrap token 用它拿到全权。
func allScopes() []string {
	var out []string
	for _, m := range module.All() {
		for _, p := range m.SubPerms {
			out = append(out, m.Name+"."+p)
		}
	}
	sort.Strings(out)
	return out
}

// ── enroll ────────────────────────────────

func runEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	configPath := fs.String("config", "./paw-cp.json", "配置文件路径")
	machineID := fs.String("machine-id", "", "绑定到指定 machineId；留空则首次使用时自报")
	ttl := fs.Duration("ttl", enroll.DefaultTTL, "有效期")
	_ = fs.Parse(args)

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	st, err := store.Open(cfg.DB)
	if err != nil {
		return err
	}
	defer st.Close()

	issuer, err := enroll.New(st)
	if err != nil {
		return err
	}

	issued, err := issuer.Issue(context.Background(), *machineID, *ttl)
	if err != nil {
		return err
	}

	bind := "首次使用时自报"
	if issued.MachineID != "" {
		bind = issued.MachineID
	}

	fmt.Printf(`一次性注册凭据（只显示这一次）

  %s

有效期至  %s
绑定      %s

用法：填进 start.sh 的 PAW_ENROLL，或写进 agent.json 的 enrollToken。
凭据用过即失效；agent 注册成功后会把 agent.json 里的凭据抹掉。
`, issued.Plain, issued.ExpiresAt.Format(time.RFC3339), bind)

	return nil
}

func newID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成 id 失败: %w", err)
	}
	return prefix + hex.EncodeToString(buf), nil
}

// newFlagSet 统一子命令的用法输出，免得每个子命令各写一套。
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "用法: paw-cp %s [选项]\n\n选项:\n", name)
		fs.PrintDefaults()
	}
	return fs
}
