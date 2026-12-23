package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"

	"paw/internal/core/approval"
	"paw/internal/core/audit"
	"paw/internal/core/auth"
	"paw/internal/core/config"
	"paw/internal/core/dbquery"
	"paw/internal/core/dispatch"
	"paw/internal/core/enroll"
	"paw/internal/core/masking"
	"paw/internal/core/metricstore"
	"paw/internal/core/passhash"
	"paw/internal/core/querycmd"
	"paw/internal/core/rbac"
	"paw/internal/core/store"
	"paw/internal/core/transport"
	"paw/internal/module"
	"paw/internal/modules/all"
	"paw/internal/web"
)

func runServe(args []string) error {
	fs := newFlagSet("serve")
	configPath := fs.String("config", "./paw-cp.json", "配置文件路径")
	resetPwFile := fs.String("reset-admin-password-file", "", "从文件读取新密码并重置管理员口令（文件权限建议 0600）")
	_ = fs.Parse(args)

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	resetHash := ""
	if strings.TrimSpace(*resetPwFile) != "" {
		raw, err := os.ReadFile(*resetPwFile)
		if err != nil {
			return fmt.Errorf("读取管理员新密码文件失败: %w", err)
		}
		pw := strings.TrimSpace(string(raw))
		if err := passhash.Validate(cfg.Admin.User, pw); err != nil {
			return fmt.Errorf("管理员新密码不符合安全要求: %w", err)
		}
		h, err := passhash.Hash(pw)
		if err != nil {
			return err
		}
		resetHash = h
		sum := sha256.Sum256([]byte(pw))
		cfg.Admin.PasswordSHA256 = hex.EncodeToString(sum[:])
		if err := writeConfig(*configPath, cfg); err != nil {
			return fmt.Errorf("写回管理员密码配置失败: %w", err)
		}
		log.Printf("已重置管理员口令并更新 %s（不打印密码）", *configPath)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	handler, cleanup, err := build(ctx, cfg, resetHash)
	if err != nil {
		return err
	}
	defer cleanup()

	addr := listenAddr(cfg)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		// 不设 WriteTimeout：长轮询最多挂 25 秒，MCP 的响应也可能很慢，
		// 写超时会把这些正常请求砍掉。
		IdleTimeout: 120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		scheme := "http"
		if cfg.TLS.Enabled() {
			scheme = "https"
			log.Printf("监听 %s://%s（TLS 已启用）", scheme, addr)
			errCh <- srv.ListenAndServeTLS(cfg.TLS.Cert, cfg.TLS.Key)
			return
		}
		log.Printf("监听 %s://%s（未启用 TLS）", scheme, addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	log.Print("收到停止信号，正在关闭")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("关闭超时: %w", err)
	}
	return nil
}

// listenAddr 在未启用 TLS 时把监听地址压到 127.0.0.1。
//
// 部署包里有一次性注册凭据，明文传输等于把凭据摊在网上。压到本机后由反代
// 终止 TLS 是允许的，但监听在 0.0.0.0 上明文对外不是。
func listenAddr(cfg *config.Config) string {
	if cfg.TLS.Enabled() {
		return cfg.Listen
	}

	_, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return cfg.Listen
	}
	// 未启用 TLS 时无论配置了哪个 host 都只监听回环：明文监听在非回环地址上
	// 会把 Bearer token、Basic Auth 与注册凭据暴露到网络。对外一律走反代 TLS。
	addr := net.JoinHostPort("127.0.0.1", port)
	if addr != cfg.Listen {
		log.Printf("未配置 TLS，监听地址由 %s 改为 %s（对外请用反代终止 TLS）", cfg.Listen, addr)
	}
	return addr
}

// build 装配全部依赖，返回 HTTP handler 与清理函数。
func build(ctx context.Context, cfg *config.Config, adminResetHash string) (http.Handler, func(), error) {
	st, err := store.Open(cfg.DB)
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { _ = st.Close() }

	if err := st.Migrate(module.All()); err != nil {
		cleanup()
		return nil, nil, err
	}
	if err := rbac.ValidateCatalog(); err != nil {
		cleanup()
		return nil, nil, err
	}
	if adminResetHash != "" {
		if err := st.SetAdminPasswordHash(ctx, cfg.Admin.User, adminResetHash); err != nil {
			cleanup()
			return nil, nil, err
		}
	}

	// 给需要存储的模块注入依赖。漏了这步，machine.list 会在第一次调用时报
	// "未配置存储"——所有单测都用假实现，抓不到这种装配遗漏。
	all.Wire(st)

	issuer, err := enroll.New(st)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	recorder, err := audit.New(st)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	// agent 通道。它同时是 dispatch 的 TaskRunner——PlaneAgent 工具的调用在这里
	// 落成任务、等节点回结果。
	ms := metricstore.New(st)

	tasks, err := transport.New(transport.Config{
		Store:     st,
		Enroll:    issuer,
		Metrics:   ms,
		PollWait:  cfg.PollWait.Value(),
		Heartbeat: cfg.HeartbeatInterval.Value(),
	})
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	tasks.StartJanitor(ctx, 30*time.Second)

	// 指标滚动与清理：每小时一次。1 分钟桶超过 7 天滚成 5 分钟桶，
	// 5 分钟桶超过 90 天删除。
	go metricsJanitor(ctx, ms)

	ap, err := approval.New(st)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	// 审批过期清理：没人操作时也要把超时的 pending/approved 单转成 expired。
	go approvalJanitor(ctx, ap)

	dispatcher, err := dispatch.New(dispatch.Config{
		Machines:  machineFacts{st: st},
		Tasks:     tasks,
		Auditor:   recorder,
		Masker:    masking.New(),
		Approvals: approvalAdapter{ap: ap},
		Deadline:  cfg.TaskDeadline.Value(),
		FeatureOn: cfg.FeatureOn,
	})
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	// operation 要回调 dispatch，script / machine / file 要调 transport，这些对象建好之后
	// 才能注入。
	dbSvc, err := dbquery.NewService(st, cfg.DatabaseKey())
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	all.WireRuntime(st, ap, dispatcher, tasks, dbSvc)

	mcpHandler, err := mountMCP(dispatcher, cfg.FeatureOn)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	authn, err := auth.New(st)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	// 认证在中间件，不在 dispatch：dispatch 收的是已认证的 Principal。
	//
	// Scopes 必须留空——SDK 的 Scopes 是全局要求，设了它会把"这个 token 没有
	// exec.run"变成"这个 token 什么都调不了"。逐工具的 scope 判定在 dispatch。
	authed := mcpauth.RequireBearerToken(authn.Verify, &mcpauth.RequireBearerTokenOptions{
		// 我们的 token 允许不过期，而 SDK 默认要求 TokenInfo 必须带 Expiration。
		AllowMissingExpiration: true,
		// 集群内机器时钟可能有秒级漂移，5 秒容差足够，再大就是给过期 token 续命。
		ClockSkew: 5 * time.Second,
	})

	deploy, err := web.NewDeploy(web.Config{
		Enroll:      issuer,
		Port:        externalPort(cfg),
		TLSEnabled:  cfg.PublicTLS(),
		CertPath:    cfg.ExternalCert(),
		PackagesDir: cfg.PackagesDir,
		Version:     Version,
		PublicURL:   cfg.Public.URL,
	})
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	admin, err := web.NewAdmin(st, cfg.Admin.User, cfg.Admin.PasswordSHA256)
	if err != nil {
		cleanup()
		return nil, nil, err
	}

	console, err := web.NewConsole(st, cfg.Admin.User, cfg.Admin.PasswordSHA256, tasks, dbSvc, deploy)
	if err != nil {
		cleanup()
		return nil, nil, err
	}
	console.SetFeatures(cfg.Features)
	mux := http.NewServeMux()
	mux.Handle("/mcp", authed(mcpHandler))
	mux.Handle("/admin/", admin.Handler())
	mux.Handle("/console", console.Handler())
	mux.Handle("/console/", console.Handler())
	mux.Handle("/v1/", tasks.Handler())
	mux.HandleFunc("/deploy", deployRedirect)
	mux.HandleFunc("/deploy/", deployRedirect)
	mux.HandleFunc("/", index)

	log.Printf("已注册 %d 个工具，%d 个模块", countTools(), len(module.All()))
	return mux, cleanup, nil
}

func countTools() int {
	n := 0
	for _, m := range module.All() {
		n += len(m.Tools)
	}
	return n
}

func index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, `paw-cp %s

  POST /mcp        MCP 服务端（Bearer token）
  POST /v1/enroll  agent 注册
  GET  /v1/poll    agent 长轮询
  POST /v1/result  agent 回报结果
  POST /v1/heartbeat  agent 心跳
  GET  /console    管理控制台（客户端部署在 #deploy，仅管理员）
`, Version)
}

func deployRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/console#deploy", http.StatusFound)
}

// machineFacts 把 store 适配成 dispatch.MachineLookup。
//
// 适配器放在 cmd 而不是 store：store 不该 import dispatch，否则存储层就绑死
// 在调度层上了。
type machineFacts struct{ st *store.Store }

func (m machineFacts) Facts(ctx context.Context, machineID string) (dispatch.MachineFacts, error) {
	row, ok, err := m.st.MachineByID(ctx, machineID)
	if err != nil {
		return dispatch.MachineFacts{}, err
	}
	if !ok {
		return dispatch.MachineFacts{}, fmt.Errorf("机器 %s 未注册，先用 machine.list 看有哪些", machineID)
	}
	return dispatch.MachineFacts{
		Capabilities: row.Capabilities,
		Whitelist:    row.Whitelist,
		QueryPerms:   querycmd.Effective(row.QueryPerms),
	}, nil
}

// 编译期确认 store 与 transport 满足 dispatch 的接口，改签名时立刻报错。
var (
	_ dispatch.MachineLookup = machineFacts{}
	_ dispatch.TaskRunner    = (*transport.Server)(nil)
	_ dispatch.Auditor       = (*audit.Recorder)(nil)
	_ dispatch.Masker        = (*masking.Masker)(nil)
	_                        = os.Getpid
)

// metricsJanitor 周期性滚动与清理指标桶。
func metricsJanitor(ctx context.Context, ms *metricstore.MetricStore) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			if n, err := ms.Rollup(ctx, now); err != nil {
				log.Printf("指标滚动失败: %v", err)
			} else if n > 0 {
				log.Printf("已滚动 %d 条 1 分钟桶", n)
			}
			if n, err := ms.Prune(ctx, now); err != nil {
				log.Printf("指标清理失败: %v", err)
			} else if n > 0 {
				log.Printf("已清理 %d 条过期指标", n)
			}
		}
	}
}

// approvalJanitor 周期性清理过期未决审批单，避免列表长期停在 pending。
func approvalJanitor(ctx context.Context, ap *approval.Store) {
	expire := func() {
		if n, err := ap.Expire(ctx, time.Now()); err != nil {
			log.Printf("审批过期清理失败: %v", err)
		} else if n > 0 {
			log.Printf("已清理 %d 张过期审批单", n)
		}
	}
	expire()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			expire()
		}
	}
}

// approvalAdapter 把 approval.Store 适配成 dispatch.Approvals。
type approvalAdapter struct{ ap *approval.Store }

func (a approvalAdapter) Create(ctx context.Context, req dispatch.ApprovalRequest) (string, error) {
	return a.ap.Create(ctx, approval.Request{
		TokenID:   req.TokenID,
		UserID:    req.UserID,
		MachineID: req.MachineID,
		Tool:      req.Tool,
		Args:      req.Args,
		TTL:       req.TTL,
	})
}

func (a approvalAdapter) Get(ctx context.Context, id string) (dispatch.Approval, bool, error) {
	v, ok, err := a.ap.Get(ctx, id)
	if err != nil || !ok {
		return dispatch.Approval{}, ok, err
	}
	return dispatch.Approval{
		ID:        v.ID,
		UserID:    v.UserID,
		Tool:      v.Tool,
		Args:      v.Args,
		State:     string(v.State),
		ExpiresAt: v.ExpiresAt,
	}, true, nil
}

func (a approvalAdapter) Claim(ctx context.Context, id string) (bool, error) {
	return a.ap.Claim(ctx, id)
}

func (a approvalAdapter) Finish(ctx context.Context, id string, ok bool, result string) error {
	return a.ap.Finish(ctx, id, ok, result)
}

// externalPort 是部署包与部署页该显示的端口。
//
// 反代终止 TLS 时，agent 连的是反代的端口（public.url 里的那个），不是
// CP 自己监听的端口——写错的话部署出来的 agent 会连不上。
func externalPort(cfg *config.Config) string {
	if cfg.Public.URL != "" {
		if u, err := url.Parse(cfg.Public.URL); err == nil && u.Port() != "" {
			return u.Port()
		}
		if u, err := url.Parse(cfg.Public.URL); err == nil && u.Scheme == "https" {
			return "443"
		}
	}
	return cfg.Port()
}
